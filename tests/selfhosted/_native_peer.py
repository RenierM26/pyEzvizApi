"""Invented native upload messages; no production identifiers or captured media."""

from __future__ import annotations

import asyncio
import json
import struct

from pyezvizapi.push.longlink import codec as client
from pyezvizapi.selfhosted import codec
from pyezvizapi.selfhosted._native_upload import CALLBACK, UploadWindow

from ._ecdh_peer import DEVICE_ID
from ._peer import SERIAL, FakePlug, _mqtt_string, _read

NOW = 1_700_000_000_000
BUCKET = NOW // 5000
BOUNDARY = b"synthetic-boundary"
ORIGIN = "https://relay.fixture.invalid"
HEADER = struct.pack("<4sIHHHBBII16x", b"IMKH", 0x101, 2, 5, 0x2001, 1, 16, 16000, 32000)
BLOB = HEADER + b"synthetic, not playable"


def request(**changes):
    return {
        "devId": SERIAL,
        "checksum": "synthetic",
        "requestTime": NOW,
        "storageMode": 0,
        "returnMode": 1,
        "version": 1,
        "sliceLength": 5,
        "sliceNum": 7,
        "channel": 1,
        "tzoffset": 0,
        **changes,
    }


def new_window(parent, **kwargs):
    parent.chmod(0o700)
    return UploadWindow(parent, SERIAL, DEVICE_ID, ORIGIN, wall=lambda: NOW / 1000, **kwargs)


def grant(window, sequence=1, **changes):
    return json.loads(json.loads(window.request(sequence, request(**changes)))["responseJson"])


def metadata(window, bucket, blob=BLOB, **changes):
    return {
        "segid": window.seg,
        "storagemode": 0,
        "index": bucket % 720,
        "crypt": 1,
        "begintime": bucket * 5000,
        "endtime": bucket * 5000 + 4000,
        "eventtime": -1,
        "slicelength": 5,
        "filesize": len(blob),
        "checksum": "synthetic",
        "tzoffset": 0,
        **changes,
    }


def form(ticket, meta, blob=BLOB, *, boundary=BOUNDARY):
    fields = [("ticket", ticket), *(("x:" + k, meta[k]) for k in CALLBACK)]
    result = b""
    for key, value in fields:
        result += (
            b"--"
            + boundary
            + f'\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode()
        )
    return (
        result
        + b"--"
        + boundary
        + b'\r\nContent-Disposition: form-data; name="file"; filename="record"\r\n'
        + b"Content-Type: application/octet-stream\r\n\r\n"
        + blob
        + b"\r\n--"
        + boundary
        + b"--\r\n"
    )


def report(meta, **changes):
    return {**meta, "devid": SERIAL, "channel": 1, "cloudtype": 4, "extjson": "{}", **changes}


async def fill(window, bucket, *, sequence=2, blob=BLOB, **changes):
    meta = metadata(window, bucket, blob, **changes)
    body = form(window.slots[bucket].ticket, meta, blob)
    await window.ingest(body, BOUNDARY)
    normalized = dict(meta)
    normalized["eventtime"] = max(normalized["eventtime"], -1)
    window.confirm(sequence, report(normalized))
    return meta


def publish(topic, data, *, sequence=1, **metadata_changes):
    return codec.DevicePublish(
        topic,
        0,
        None,
        sequence,
        {"CmdVer": "v1.0.0", "MsgType": 1, **metadata_changes},
        json.dumps(data).encode(),
    )


async def send(camera: FakePlug, topic, data, *, sequence=1):
    """Independent MQTT client envelope, not the receiver's reply encoder."""
    assert camera.writer and camera.session_key
    meta = json.dumps({"CmdVer": "v1.0.0", "MsgType": 1, "Seq": sequence}).encode()
    raw = struct.pack(">H", len(meta)) + meta + json.dumps(data).encode()
    body = _mqtt_string(topic.encode()) + client.encrypt(camera.session_key, raw)
    camera.writer.write(client.header(3, len(body)) + body)
    await camera.writer.drain()


async def barrier(camera: FakePlug):
    """A PINGRESP proves all prior MQTT reports on this link were processed."""
    assert camera.writer and camera.reader
    camera.writer.write(b"\xc0\x00")
    await camera.writer.drain()
    assert await asyncio.wait_for(_read(camera.reader), 2) == (0xD0, b"")


def http(body, *, host=b"relay.fixture.invalid", extra=b""):
    return (
        b"POST / HTTP/1.1\r\nHost: "
        + host
        + b"\r\nContent-Type: multipart/form-data; boundary="
        + BOUNDARY
        + b"\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n"
        + extra
        + b"\r\n"
        + body
    )
