"""Recognize camera DAS observations independently of picture permissions."""

from __future__ import annotations

from collections.abc import Callable

from pyezvizapi.devices.camera_events import (
    CameraEvent,
    CameraEventType,
    event_channel,
    event_time,
    motion_reference,
)

from ._settings import parse_camera_json
from .codec import DevicePublish

UPLOAD_REQUEST = "/2000/4103"
PICTURE_REQUEST = "/2000/20747"
ALARM_REPORT = "/2000/4101"
EVENT_TOPICS = frozenset({UPLOAD_REQUEST, PICTURE_REQUEST, ALARM_REPORT})


def _one(value: object) -> bool:
    return type(value) is int and value == 1


def camera_event(publish: DevicePublish, serial: str) -> CameraEvent | None:
    """Extract the public observation without retaining the wire metadata."""
    parsed = parse_event(publish, serial)
    return parsed[0] if parsed else None


def event_payload(publish: DevicePublish) -> dict[str, object] | None:
    """Apply the same request-envelope and bounded JSON checks to every event."""
    if (
        publish.topic not in EVENT_TOPICS
        or type(publish.sequence) is not int
        or not _one(publish.metadata.get("MsgType"))
        or publish.metadata.get("CmdVer") != "v1.0.0"
    ):
        return None
    try:
        data = parse_camera_json(publish.body.decode("utf-8"))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def parse_event(
    publish: DevicePublish,
    serial: str,
    *,
    pending_report: Callable[[dict[str, object]], CameraEvent | None] | None = None,
) -> tuple[CameraEvent, dict[str, object]] | None:
    """Recognize observed requests; do not infer unsolicited person-report layouts."""
    data = event_payload(publish)
    if data is None:
        return None
    if publish.topic == UPLOAD_REQUEST:
        event = _upload_request(data, serial)
    elif publish.topic == PICTURE_REQUEST:
        event = _picture_request(data, serial)
    else:
        event = alarm_report(data, serial)
        if event is None and pending_report is not None:
            event = pending_report(data)
    return (event, data) if event else None


def _request_kind(data: dict[str, object], fields: set[str], label: str) -> CameraEventType | None:
    if data.keys() == fields and data[label] == "motiondetect":
        return "motion"
    if (
        data.keys() == fields | {"feature"}
        and data[label] == "SmartHumanDet"
        and type(data["feature"]) is int
        and data["feature"] == 0
        and _one(data["channel"])
    ):
        return "person"
    return None


def _upload_request(data: dict[str, object], serial: str) -> CameraEvent | None:
    fields = {"devSerial", "channel", "businessType", "eventType", "picNum", "returnMode"}
    kind = _request_kind(data, fields, "eventType")
    if (
        kind is None
        or data["devSerial"] != serial
        or (channel := event_channel(data["channel"])) is None
        or not all(_one(data[key]) for key in ("businessType", "picNum", "returnMode"))
    ):
        return None
    return CameraEvent(serial, channel, kind, "upload_request")


def _picture_request(data: dict[str, object], serial: str) -> CameraEvent | None:
    fields = {"devSerial", "channel", "alarmType", "cloudEnable", "alarmEnable"}
    kind = _request_kind(data, fields, "alarmType")
    if (
        kind is None
        or data["devSerial"] != serial
        or not _one(data["channel"])
        or not _one(data["alarmEnable"])
        # This field is opaque, not a boolean recording-state report.
        or type(data["cloudEnable"]) is not int
    ):
        return None
    return CameraEvent(serial, 1, kind, "picture_request")


def wire_event_type(kind: CameraEventType) -> str:
    if kind == "motion":
        return "motiondetect"
    if kind == "person":
        return "SmartHumanDet"
    raise ValueError("Unsupported picture event type")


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
