"""Exact named H80x receipt for an already validated, grant-bound person JPEG."""

from __future__ import annotations

from datetime import datetime, timedelta
import re
import secrets

from ._settings import parse_camera_json
from .codec import DevicePublish

_UUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
_STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}[+-][0-9]{2}:[0-5][0-9]"


def topic(serial: str) -> str:
    return f"/iot/{serial}/global/1-global/model/event/report/IntelligentTag/IntelligentTag"


def _object(value: object, fields: set[str]) -> dict[str, object] | None:
    return value if isinstance(value, dict) and value.keys() == fields else None


def _time(value: object) -> datetime | None:
    if not isinstance(value, str) or re.fullmatch(_STAMP, value) is None:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _times(basic: dict[str, object], tag: dict[str, object], stamp: datetime) -> bool:
    sent, start, end = (_time(basic["dateTime"]), _time(tag["startTime"]), _time(tag["endTime"]))
    if sent is None or start is None or end is None or stamp.tzinfo is not None:
        return False
    # These are declarations from the same camera, not an inferred motion start.
    # The JPEG's wall clock has whole-second precision; named clocks have an offset.
    return (
        sent == start
        and sent.utcoffset() == start.utcoffset() == end.utcoffset()
        and timedelta(0) <= end - start <= timedelta(minutes=1)
        and start.replace(tzinfo=None, microsecond=0)
        <= stamp
        <= end.replace(tzinfo=None, microsecond=0)
    )


def _picture(value: object, file_id: str, checksum: bytes) -> bool:
    if not isinstance(value, list) or len(value) != 1:
        return False
    data = _object(value[0], {"bucket", "checksum", "cloudtype", "crypt", "fileid", "lifecycle"})
    if data is None:
        return False
    digest = data["checksum"]
    return (
        data["fileid"] == file_id
        and data["bucket"] == "local-alarms"
        and all(
            type(data[k]) is int and data[k] == v
            for k, v in (("cloudtype", 31), ("crypt", 1), ("lifecycle", 7))
        )
        and isinstance(digest, str)
        and re.fullmatch(r"[0-9a-f]{32}", digest) is not None
        and secrets.compare_digest(digest.encode("ascii"), checksum)
    )


def _body(value: object, file_id: str, checksum: bytes, stamp: datetime) -> bool:
    data = _object(value, {"basic", "intelligentTag", "serviceInfo"})
    if data is None:
        return False
    basic = _object(data["basic"], {"UUID", "dateTime"})
    tag = _object(
        data["intelligentTag"],
        {"startTime", "endTime", "pictures", "storageID", "storageType", "tags"},
    )
    service = _object(data["serviceInfo"], {"AIFilter", "confLevel", "recheck"})
    if basic is None or tag is None or service is None:
        return False
    uid, storage = basic["UUID"], tag["storageID"]
    return (
        isinstance(uid, str)
        and re.fullmatch(_UUID, uid) is not None
        and all(type(x) is int and x == 0 for x in service.values())
        and tag["storageType"] == "local"
        and isinstance(storage, str)
        and 0 < len(storage) <= 64
        and storage.isascii()
        and storage.isprintable()
        and tag["tags"] == [{"type": "human"}]
        and _picture(tag["pictures"], file_id, checksum)
        and _times(basic, tag, stamp)
    )


def matches(
    publish: DevicePublish, *, serial: str, file_id: str, checksum: bytes, stamp: datetime
) -> bool:
    if (
        publish.topic != topic(serial)
        or type(publish.sequence) is not int
        or publish.metadata.keys() != {"Seq"}
        or type(publish.metadata["Seq"]) is not int
        or publish.metadata["Seq"] != publish.sequence
    ):
        return False
    try:
        data = parse_camera_json(publish.body.decode("utf-8"))
    except ValueError:
        return False
    return _body(data, file_id, checksum, stamp)
