"""Recognize camera DAS observations independently of picture permissions."""

from __future__ import annotations

from pyezvizapi.devices.camera_events import (
    CameraEvent,
    event_channel,
    event_time,
    motion_reference,
)

from ._settings import parse_camera_json
from .codec import DevicePublish

UPLOAD_REQUEST = "/2000/4103"
ALARM_REPORT = "/2000/4101"
EVENT_TOPICS = frozenset({UPLOAD_REQUEST, ALARM_REPORT})


def _one(value: object) -> bool:
    return type(value) is int and value == 1


def camera_event(publish: DevicePublish, serial: str) -> CameraEvent | None:
    """Extract the public observation without retaining the wire metadata."""
    parsed = parse_event(publish, serial)
    return parsed[0] if parsed else None


def parse_event(
    publish: DevicePublish, serial: str
) -> tuple[CameraEvent, dict[str, object]] | None:
    """Recognize only the observed motion forms on this camera's current connection."""
    if (
        publish.topic not in EVENT_TOPICS
        or publish.sequence is None
        or not _one(publish.metadata.get("MsgType"))
        or publish.metadata.get("CmdVer") != "v1.0.0"
    ):
        return None
    try:
        data = parse_camera_json(publish.body.decode("utf-8"))
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    if publish.topic == UPLOAD_REQUEST:
        if (
            data.get("devSerial") != serial
            or (channel := event_channel(data.get("channel"))) is None
            or data.keys()
            != {"devSerial", "channel", "businessType", "eventType", "picNum", "returnMode"}
            or data["eventType"] != "motiondetect"
            or not all(_one(data[key]) for key in ("businessType", "picNum", "returnMode"))
        ):
            return None
        return CameraEvent(serial, channel, "motion", "upload_request"), data

    event = alarm_report(data, serial)
    return (event, data) if event else None


def alarm_report(data: dict[str, object], serial: str) -> CameraEvent | None:
    if data.get("devSerial") != serial or (channel := event_channel(data.get("channel"))) is None:
        return None
    # A report stands alone. Neither a nearby request nor a picture is required.
    reference = motion_reference(data.get("alarmId"), serial, channel)
    stamp = event_time(data.get("timestamp"), separator="T")
    if (
        data.get("alarmType") != "motiondetect"
        or not _one(data.get("channelType"))
        or not _one(data.get("status"))
        or reference is None
        or stamp is None
    ):
        return None
    return CameraEvent(
        serial, channel, "motion", "alarm_report", timestamp=stamp, alarm_ref=reference
    )
