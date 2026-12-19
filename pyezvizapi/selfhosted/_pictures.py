"""Connection-bound selected alarm pictures. No cloud or storage client."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
from functools import partial
import json
import re
import secrets
import zlib

from pyezvizapi._shared.image_crypto import decrypt_image_block
from pyezvizapi.devices.camera_events import CameraEvent, CameraEventType, event_time
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk.jpeg import baseline_jpeg

from . import _events, _picture_tags, codec
from ._settings import parse_camera_json

UPLOAD_TIMEOUT = 12.0
REPORT_TIMEOUT = 30.0
# Upload policy is independent of the smaller LAN capture command buffer.
MAX_JPEG_BYTES = 10 * 1024 * 1024
MAX_FORM_BYTES = 11 * 1024 * 1024
# Keep the narrower, tested exception for non-JPEG bytes after the end marker.
_MAX_ALIGNED_BYTES = 2 * 1024 * 1024
_BUCKET = "local-alarms"
_CLOUD_TYPE = 31
_LIFECYCLE = 7
_FILE_HEADER = (
    b'Content-Disposition: form-data; name="file"; filename="pic"\r\n'
    b"Content-Type: application/octet-stream"
)


@dataclass(frozen=True, slots=True)
class AlarmPicture:
    """An original, unpadded JPEG paired with its matching DAS alarm report."""

    event: CameraEvent
    file_id: str = field(repr=False)
    jpeg: bytes = field(repr=False)
    # Keep identity and three-argument construction independent of wire diagnostics.
    # The receiver always supplies both dimensions from the JPEG frame header.
    width: int | None = field(default=None, kw_only=True, compare=False)
    height: int | None = field(default=None, kw_only=True, compare=False)
    alignment_bytes: int = field(default=0, kw_only=True, compare=False)
    declared_length: int | None = field(default=None, kw_only=True, compare=False)


def _pack(data: object) -> bytes:
    return json.dumps(data, separators=(",", ":")).encode("ascii")


def _fields(body: bytes, boundary: bytes) -> dict[str, bytes]:
    """Read only the observed camera parts following the one-use key."""
    delimiter = b"\r\n--" + boundary
    end = delimiter + b"--\r\n"
    if not body.endswith(end):
        raise ValueError("Missing final boundary")
    # Limit the number of splits even if the file contains boundary lookalikes.
    parts = body[: -len(end)].split(delimiter + b"\r\n", 12)
    if parts[0] or len(parts) not in (11, 12):
        raise ValueError("Unexpected picture form")
    fields: dict[str, bytes] = {}
    for part in parts[1:]:
        offset = part.find(b"\r\n\r\n", 0, 260)
        if offset < 0:
            raise ValueError("Invalid picture part")
        header, value = part[:offset], part[offset + 4 :]
        if header == _FILE_HEADER:
            name = "file"
        else:
            match = re.fullmatch(rb'Content-Disposition: form-data; name="x:([a-z]{1,15})"', header)
            if not match or len(value) > 8192:
                raise ValueError("Invalid picture field")
            name = match[1].decode("ascii")
        if name in fields:
            raise ValueError("Duplicate picture field")
        fields[name] = value
    return fields


def _person_fields(data: dict[str, object], event_id: str) -> bool:
    """Accept the compact or the complete neutral grant-bound person profile."""
    base = {"devSerial", "channel", "channelType", "status", "alarmType", "alarmId", "timestamp"}
    fields = data.keys() - {"capturePictures"}
    if fields == base:
        return True
    extra = {
        "customFlags",
        "customInfo",
        "customType",
        "describe",
        "location",
        "recordState",
        "recordUrl",
        "relationId",
    }
    return (
        fields == base | extra
        and all(data[k] == "" for k in ("customInfo", "customType", "location", "relationId"))
        and all(type(data[k]) is int and data[k] == 0 for k in ("customFlags", "recordState"))
        and data["describe"] == "SmartHumanDet"
        # This is a file reference, never a URL to dereference.
        and data["recordUrl"] == event_id + "-2-1"
    )


def _picture_event(
    data: dict[str, object], serial: str, event_id: str, kind: CameraEventType
) -> CameraEvent | None:
    """Validate a grant-bound alarm, not an unsolicited person alarm-ID convention."""
    if kind == "motion":
        event = _events.alarm_report(data, serial)
        return event if event and event.channel == 1 and event.alarm_ref == event_id else None
    if (
        kind != "person"
        or not _person_fields(data, event_id)
        or data["devSerial"] != serial
        or data["alarmType"] != "SmartHumanDet"
        or data["alarmId"] != event_id
        or any(
            type(data[k]) is not int or data[k] != 1 for k in ("channel", "channelType", "status")
        )
        or (stamp := event_time(data["timestamp"], separator="T")) is None
    ):
        return None
    return CameraEvent(serial, 1, "person", "alarm_report", stamp, event_id)


def _decode(
    body: bytes,
    boundary: bytes,
    serial: str,
    event_id: str,
    password: str,
    *,
    event_type: CameraEventType = "motion",
) -> AlarmPicture:
    """Validate bindings before decrypting the exact image record, off the event loop."""
    fields = _fields(body, boundary)
    file_id = event_id + "-2-1"
    blob = fields.pop("file", b"")
    label = fields.pop("checksum", b"")
    metadata = fields.pop("businessbox", b"")
    # x:length is optional and may count alignment bytes. Never slice to it.
    hint = fields.pop("length", b"")
    declared = int(hint) if re.fullmatch(rb"[0-9]{1,10}", hint) else None
    if fields != {
        "crypt": b"3",
        "type": b"JPEG",
        "tinyvideo": b"0",
        "fileid": file_id.encode(),
        "bucket": _BUCKET.encode(),
        "cloudtype": str(_CLOUD_TYPE).encode(),
        "lifecycle": str(_LIFECYCLE).encode(),
    }:
        raise ValueError("Unexpected picture attributes")
    data = parse_camera_json(base64.b64decode(metadata, validate=True).decode("utf-8"))
    if not isinstance(data, dict) or "capturePictures" in data:
        raise ValueError("Invalid picture metadata")
    event = _picture_event(data, serial, event_id, event_type)
    if event is None:
        raise ValueError("Unrelated picture metadata")
    if not 64 <= len(blob) <= MAX_JPEG_BYTES + 64 or not secrets.compare_digest(label, blob[16:48]):
        raise ValueError("Invalid encrypted picture")
    raw = decrypt_image_block(blob, password)
    jpeg, width, height = baseline_jpeg(raw, max_bytes=MAX_JPEG_BYTES, standalone=True)
    tail = raw[len(jpeg) :]
    if tail and (
        len(raw) > _MAX_ALIGNED_BYTES
        or any(marker in tail for marker in (b"\xff\xd8", b"\xff\xd9"))
    ):
        raise ValueError("Unexpected JPEG alignment")
    return AlarmPicture(
        event,
        file_id,
        jpeg,
        width=width,
        height=height,
        alignment_bytes=len(tail),
        declared_length=declared,
    )


def _matches(data: dict[str, object], file_id: str) -> bool:
    pictures = data.get("capturePictures")
    if not isinstance(pictures, list) or len(pictures) != 1:
        return False
    item = pictures[0]
    return (
        isinstance(item, dict)
        and item.get("fileid") == file_id
        and item.get("type") == "JPEG"
        and type(item.get("crypt")) is int
        and item["crypt"] == 1
        and type(item.get("tinyvideo")) is int
        and item["tinyvideo"] == 0
    )


class PictureUpload:
    """One connection-owned slot. Retiring the link also invalidates in-flight work."""

    def __init__(
        self, serial: str, event_id: str, *, event_type: CameraEventType = "motion"
    ) -> None:
        _events.wire_event_type(event_type)
        self.serial = serial
        self.event_id = event_id
        self.event_type: CameraEventType = event_type
        self._ticket = secrets.token_hex(16)
        self._picture: AlarmPicture | None = None
        self._checksum = b""
        self._tag_profile = False
        self._timer = asyncio.get_running_loop().call_later(UPLOAD_TIMEOUT, self.close)

    @property
    def active(self) -> bool:
        return (
            not self._timer.cancelled() and asyncio.get_running_loop().time() < self._timer.when()
        )

    def close(self) -> None:
        self._timer.cancel()
        self._ticket = ""
        self._picture = None
        self._checksum = b""
        self._tag_profile = False

    def reply(self, hostname: str, key: bytes, sequence: int) -> bytes:
        """Mirror the 4103 sequence. The ticket goes only in the first form field."""
        info = {
            "bucket": _BUCKET,
            "businessType": 1,
            "channel": 1,
            "cloudType": _CLOUD_TYPE,
            "devSerial": self.serial,
            "eventId": self.event_id,
            "eventType": _events.wire_event_type(self.event_type),
            "fileSizeLimit": MAX_JPEG_BYTES,
            "lifeCycle": _LIFECYCLE,
            "protocolType": 0,
            "uploadPictureUrlInfos": [
                {
                    "fields": {"key": self._ticket},
                    "fileId": self.event_id + "-2-1",
                    "type": "jpg",
                    "url": f"https://{hostname}",
                }
            ],
        }
        envelope = _pack({"responseJson": _pack(info).decode("ascii"), "resultCode": 10000})
        return codec.encode_publish(
            f"/{self.serial}/2000/4104",
            key,
            sequence,
            base64.b64encode(zlib.compress(envelope)),
            version="2.0",
        )

    def claim(self, ticket: bytes) -> bool:
        """Consume before reading the file or yielding to a competing POST."""
        if (
            not self.active
            or not self._ticket
            or not secrets.compare_digest(ticket, self._ticket.encode())
        ):
            return False
        self._ticket = ""
        return True

    async def accept(
        self, reader: asyncio.StreamReader, size: int, boundary: bytes, password: str
    ) -> bool:
        """The original deadline covers both the body read and validation."""
        try:
            async with asyncio.timeout_at(self._timer.when()):
                body = await reader.readexactly(size)
                if not self.active:
                    return False
                decode = (
                    partial(_decode, event_type=self.event_type)
                    if self.event_type == "person"
                    else _decode
                )

                def bound() -> tuple[AlarmPicture, bytes, bool]:
                    picture = decode(body, boundary, self.serial, self.event_id, password)
                    # Retain only an already validated label, never a credential.
                    # The immutable form is parsed again; decryption runs once.
                    fields = _fields(body, boundary)
                    metadata = parse_camera_json(
                        base64.b64decode(fields["businessbox"], validate=True).decode("utf-8")
                    )
                    tagged = (
                        self.event_type == "person"
                        and isinstance(metadata, dict)
                        and "recordUrl" in metadata
                    )
                    return picture, fields["checksum"], tagged

                picture, checksum, tagged = await asyncio.to_thread(bound)
            if not self.active:
                return False
            self._timer.cancel()
            self._timer = asyncio.get_running_loop().call_later(REPORT_TIMEOUT, self.close)
            self._picture = picture
            self._checksum = checksum
            self._tag_profile = tagged
            return True
        except (TimeoutError, ValueError, PyEzvizError):
            return False
        finally:
            # The ticket is spent, even on EOF or cancellation. Only a validated
            # picture should block the next motion while awaiting its report.
            if self._picture is None:
                self.close()

    def report_event(self, data: dict[str, object]) -> CameraEvent | None:
        """Only a validated pending person JPEG can qualify its exact report."""
        picture = self._picture
        if self.event_type != "person" or picture is None or not self.active:
            return None
        event = _picture_event(data, self.serial, self.event_id, self.event_type)
        return event if event == picture.event and _matches(data, picture.file_id) else None

    def confirm(self, event: CameraEvent, data: dict[str, object]) -> AlarmPicture | None:
        """Compare the entire normalized alarm, including camera wall time, and the picture."""
        picture = self._picture
        if (
            picture is None
            or not self.active
            or picture.event != event
            or not _matches(data, picture.file_id)
        ):
            return None
        self.close()
        return picture

    def confirm_tag(self, publish: codec.DevicePublish) -> AlarmPicture | None:
        """Match an actual named receipt; never manufacture a legacy alarm report."""
        picture = self._picture
        if (
            picture is None
            or self.event_type != "person"
            or not self._tag_profile
            or not self.active
            or picture.event.timestamp is None
            or not _picture_tags.matches(
                publish,
                serial=self.serial,
                file_id=picture.file_id,
                checksum=self._checksum,
                stamp=picture.event.timestamp,
            )
        ):
            return None
        self.close()
        return picture
