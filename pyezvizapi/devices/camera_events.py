"""Camera observations shared by device MQTT and decoded account notifications."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
import re
from typing import Literal

type CameraEventType = Literal["motion", "person"]


def validate_event_types(value: frozenset[CameraEventType]) -> None:
    """Validate an immutable local event selection without coercing wire labels."""
    if not isinstance(value, frozenset) or any(
        type(kind) is not str or kind not in ("motion", "person") for kind in value
    ):
        raise ValueError("Expected a frozenset of motion/person event types")


@dataclass(frozen=True, slots=True)
class CameraEvent:
    """One observation, not a unique incident or a change in motion state.

    A timestamp is camera wall time without a known timezone. The alarm reference
    is a DAS alarmId or a push file_id, never the push message ID.
    """

    serial: str = field(repr=False)
    channel: int
    event_type: CameraEventType
    source: Literal["upload_request", "picture_request", "alarm_report", "channel99"]
    timestamp: datetime | None = field(default=None, repr=False)
    alarm_ref: str | None = field(default=None, repr=False)
    message_id: str | None = field(default=None, repr=False)

    @property
    def provisional(self) -> bool:
        """A picture request, not an alarm report or permission to receive an upload."""
        return self.source in ("upload_request", "picture_request")


def event_channel(value: object) -> int | None:
    """Require an explicit positive camera channel, not a switch's global index."""
    return value if type(value) is int and 1 <= value <= 255 else None


def motion_reference(value: object, serial: str, channel: int) -> str | None:
    """Accept only the observed base reference, not an image ID or URL."""
    if not isinstance(value, str) or not re.fullmatch(
        rf"[0-9]{{14}}-{re.escape(serial)}-{channel}-10002", value
    ):
        return None
    try:
        datetime.strptime(value[:14], "%Y%m%d%H%M%S")
    except ValueError:
        return None
    return value


def event_time(value: object, *, separator: Literal["T", " "]) -> datetime | None:
    """Parse the observed local timestamps without guessing UTC or receipt time."""
    if not isinstance(value, str) or not re.fullmatch(
        rf"[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}{separator}[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}", value
    ):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def normalize_camera_event(payload: Mapping[str, object]) -> CameraEvent | None:
    """Read motion from an SDK-decoded family-1 push, never the localized alert."""
    ext = payload.get("ext")
    if not isinstance(ext, Mapping) or "x-type" in ext or "calling_type" in ext:
        return None
    serial = ext.get("device_serial")
    channel = event_channel(ext.get("channel_no"))
    family, code = ext.get("channel_type"), ext.get("alert_type_code")
    if (
        not isinstance(serial, str)
        or not re.fullmatch(r"[A-Za-z0-9]{1,32}", serial)
        or ext.get("deviceSerial", serial) != serial
        or payload.get("deviceSerial", serial) != serial
        or channel is None
        or type(family) is not int
        or family != 1
        or type(code) is not int
        or code != 10002
    ):
        return None
    message_id = ext.get("msgId")
    return CameraEvent(
        serial=serial,
        channel=channel,
        event_type="motion",
        source="channel99",
        timestamp=event_time(ext.get("time"), separator=" "),
        alarm_ref=motion_reference(ext.get("file_id"), serial, channel),
        message_id=message_id
        if isinstance(message_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,512}", message_id)
        else None,
    )
