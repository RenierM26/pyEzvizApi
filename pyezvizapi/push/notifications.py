"""Pure EZVIZ notification decoding, independent of MQTT lifecycle and credentials.

Android AnalyzePushMessageManager dispatches JSON ext, CSV alarms (1),
leave messages (2), device messages (3), system messages (4) and calls (14). Historical
alarm names remain compatibility aliases, not a shared positional schema.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import suppress
from copy import deepcopy
from dataclasses import dataclass, field
import json
import re
from typing import Any, Final, Literal

from pyezvizapi.constants import (
    ANDROID_PROFILE,
    MAINLAND_CHANNEL99_PROFILE,
    Channel99Profile,
    DeviceSwitchType,
)
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.push._structure import value_type

# Field names in the comma-separated ``ext`` payload from EZVIZ.
EXT_FIELD_NAMES: Final[tuple[str, ...]] = (
    "channel_type",
    "time",
    "device_serial",
    "channel_no",
    "alert_type_code",
    "default_pic_url",
    "media_url_alt1",
    "media_url_alt2",
    "resource_type",
    "status_flag",
    "file_id",
    "is_encrypted",
    "picChecksum",
    "is_dev_video",
    "metadata",
    "msgId",
    "image",
    "device_name",
    "reserved",
    "sequence_number",
)

# Fields that should be converted to ``int`` if present.
EXT_INT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "channel_type",
        "channel_no",
        "alert_type_code",
        "resource_type",
        "status_flag",
        "is_encrypted",
        "is_dev_video",
        "sequence_number",
    }
)


_CALL_FIELDS: Final[tuple[str, ...]] = (
    "channel_type",
    "time",
    "device_serial",
    "channel_no",
    "calling_type",
    "calling_id",
    "calling_status",
    "image",
    "is_encrypted",
    "picChecksum",
    "analysis_type",
    "analysis_result",
    "reserved",
    "alarm_name",
    "reserved_alt",
    "custom_info",
)
_CALL_INT_FIELDS = frozenset(
    {
        "channel_type",
        "channel_no",
        "calling_type",
        "calling_status",
        "is_encrypted",
        "analysis_type",
    }
)


def _fields(parts: list[str], names: tuple[str, ...], integers: frozenset[str]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for index, name in enumerate(names):
        value: Any = parts[index] if index < len(parts) else None
        if value is not None and name in integers:
            with suppress(ValueError):
                value = int(value)
        result[name] = value
    return result


def _device_message(parts: list[str], *, mainland: bool) -> dict[str, Any]:
    """Decode family 3 without assigning alarm semantics to a device update."""
    # Retain the original string discriminator and raw tail even for short messages.
    result: dict[str, Any] = {"channel_type": parts[0], "raw_fields": parts[1:]}
    if (
        len(parts) < (5 if mainland else 4)
        or not re.fullmatch(r"[0-9]{1,10}", parts[1])
        or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", parts[3])
    ):
        return result
    # International Android reads slot 4 only with >5 fields after Java
    # split(",") discards trailing empties. -1 denotes an unknown channel.
    channel = parts[4] if mainland or any(parts[5:]) else "-1"
    if not re.fullmatch(r"-1|[0-9]{0,10}", channel):
        return result
    result.update(
        device_event_code=int(parts[1]),
        time=parts[2],
        device_serial=parts[3],
        channel_no=int(channel) if channel else None,
    )
    # Slot 5 can be private customer data; never use it as a fallback for
    # the international subtype, even when the text happens to be numeric.
    fields = ((5, "subType"), (7, "calling_type")) if mainland else ((6, "subType"),)
    for index, name in fields:
        if len(parts) > index and re.fullmatch(r"[0-9]{1,10}", parts[index]):
            result[name] = int(parts[index])
    return result


def _unsigned_code(value: object) -> int | None:
    """Accept nonnegative Android integer codes, including digit strings and zero."""
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value):
        value = int(value)
    return value if type(value) is int and 0 <= value < 2**31 else None


def _leave_message(parts: list[str]) -> dict[str, Any]:
    """Read the common Android family-2 fields without promoting a leave ID to msgId."""
    result: dict[str, Any] = {"channel_type": parts[0], "raw_fields": parts[1:]}
    # Both parsers read slot 5 after checking only five fields. Require the
    # ID itself, including when the final field would vanish in Java split.
    if len(parts) < 6 or not parts[5].strip() or not re.fullmatch(r"[A-Za-z0-9]{1,32}", parts[2]):
        return result
    channel = -1 if parts[3] in ("", "-1") else _unsigned_code(parts[3])
    code = _unsigned_code(parts[4])
    if channel is None or code is None:
        return result
    result.update(
        time=parts[1],
        device_serial=parts[2],
        channel_no=channel,
        leave_event_code=code,
        leave_id=parts[5],
    )
    for index, name in ((6, "leave_length"), (11, "subType")):
        if len(parts) > index and (value := _unsigned_code(parts[index])) is not None:
            result[name] = value
    return result


def _metadata_value(fields: list[str], name: str, *, position: int | None = None) -> str | None:
    """Read a unique key, requiring exact case and position on mainland."""
    result = None
    expected = name.lower()
    for index, part in enumerate(fields):
        key, sep, value = part.partition("=")
        if key.lower() != expected:
            continue
        if not sep or result is not None:
            return None
        if position is not None and (index != position or key != name):
            return None
        result = value
    return result


def _system_message(parts: list[str], *, mainland: bool) -> dict[str, Any]:
    """Attribute family 4 only with an explicit, unambiguous slot-14 dev field."""
    result: dict[str, Any] = {"channel_type": parts[0], "raw_fields": parts[1:]}
    if len(parts) <= 14 or not parts[14]:
        return result
    code = _unsigned_code(parts[1])
    fields = parts[14].split("|")
    # Mainland checks for a substring and then reads a positional value.
    # Require the actual key too: another field can contain the text "dev".
    serial = _metadata_value(fields, "dev", position=1 if mainland else None)
    if code is None or not serial or not re.fullmatch(r"[A-Za-z0-9]{1,32}", serial):
        return result
    result.update(device_serial=serial, system_event_code=code)
    if (subtype := _unsigned_code(parts[13])) is not None:
        result["subType"] = subtype
    if mainland:
        if (smart := _unsigned_code(_metadata_value(fields, "smartType", position=3))) is not None:
            result["smart_type"] = smart
    elif (kind := _unsigned_code(_metadata_value(fields, "type"))) is not None:
        # International Android uses this as a display override. Keep both codes.
        result["metadata_type"] = kind
    return result


def _decode_ext(value: str, profile: Channel99Profile) -> dict[str, Any]:
    if value.lstrip().startswith("{"):
        # The app also dispatches JSON control/event ext objects; never split
        # them into CSV alarm slots or infer an alarm from an x-type/title.
        return json.loads(value)
    return _decode_csv(value.split(","), profile)


def _decode_csv(parts: list[str], profile: Channel99Profile) -> dict[str, Any]:
    mainland = profile is MAINLAND_CHANNEL99_PROFILE
    if parts[0] == "1":
        result = _fields(parts, EXT_FIELD_NAMES, EXT_INT_FIELDS)
        # International Android reads customerType at 8 and subType at 19.
        # Keep the old resource_type/sequence_number aliases.
        if len(parts) > 8:
            result["customerType"] = parts[8]
        if len(parts) > 19:
            result["subType"] = result["sequence_number"]
        if mainland:
            # Only mainland createAlarmLogInfo identifies slot 10 as an alarm ID.
            for index, alias in (
                (10, "alarmId"),
                (13, "analysisType"),
                (14, "analysisResult"),
                (15, "alarmFileId"),
            ):
                if len(parts) > index:
                    result[alias] = result[EXT_FIELD_NAMES[index]]
        return result
    if parts[0] == "2" and (mainland or profile is ANDROID_PROFILE):
        return _leave_message(parts)
    if parts[0] == "3" and (mainland or profile is ANDROID_PROFILE):
        return _device_message(parts, mainland=mainland)
    if parts[0] == "4" and (mainland or profile is ANDROID_PROFILE):
        return _system_message(parts, mainland=mainland)
    if parts[0] == "14":
        result = _fields(parts, _CALL_FIELDS, _CALL_INT_FIELDS)
        if mainland:
            # Preserve the raw reserved_alt alias, but never borrow slot 15.
            result["custom_info"] = result["reserved_alt"]
        if isinstance(result["time"], str):
            result["time"] = result["time"].replace("+", " ")
        # calling_id is NOT an alarm msgId; calling_type is NOT an alarmType.
        return result
    return {"channel_type": parts[0], "raw_fields": parts[1:]}


def decode_notification(
    payload: bytes, *, profile: Channel99Profile = ANDROID_PROFILE
) -> dict[str, Any]:
    """Decode one JSON notification; malformed input never controls a worker.

    The caller selects the layout (international by default), never the payload.
    Both a mapping ext and a JSON-encoded ext object are retained as objects.
    Unknown CSV families stay opaque rather than acquiring camera alarm fields.
    """
    try:
        data = json.loads(payload.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Notification must be an object")
        if isinstance(data.get("ext"), str):
            data["ext"] = _decode_ext(data["ext"], profile)
    except (ValueError, RecursionError) as error:
        raise PyEzvizError("Unable to decode MQTT message") from error
    return data


def _diagnostic_code(value: Any) -> int | None:
    """Report only small numeric codes, never arbitrary wire strings."""
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,5}", value):
        value = int(value)
    return value if type(value) is int and 0 <= value <= 65535 else None


_Summary = dict[str, str | int | bool | None]
_LOCK_MEMBERS = ("door", "lock", "signal")
_KNOWN_KINDS = ("devStatus", "userDevEvent", "lmsEvent", "imEvent")


def _serial_problem(payload: Mapping[str, Any], ext: Mapping[str, Any]) -> str | None:
    """An envelope serial may corroborate ext, never supply a missing identity."""
    if "device_serial" not in ext and "deviceSerial" not in ext:
        return "no_ext_serial"
    serial = ext.get("device_serial", ext.get("deviceSerial"))
    identifiers = (serial, ext.get("deviceSerial", serial), payload.get("deviceSerial", serial))
    if any(not isinstance(item, str) or not item.strip() for item in identifiers):
        return "empty_or_invalid"
    if any(item != serial for item in identifiers):
        return "conflicting_identifiers"
    return None


def _unattributed_structure(ext: Mapping[str, Any]) -> _Summary:
    """Only allowlisted routing hints, never event details from an unknown device."""
    result: _Summary = {}
    if "channel_type" in ext:
        family = _diagnostic_code(ext["channel_type"])
        result["channel_type"] = family if family in (1, 2, 3, 4, 10, 11, 14, 22) else "other"
    tail = ext.get("raw_fields")
    if isinstance(tail, list):
        result["opaque_tail_length"] = min(len(tail), 32)
        if (
            result.get("channel_type") == 4
            and len(tail) >= 14
            and _unsigned_code(tail[0]) is not None
            and isinstance(tail[13], str)
        ):
            # raw_fields omits the family. Never emit the values or arbitrary keys.
            metadata = tail[13]
            keys = {part.partition("=")[0].lower() for part in metadata.split("|") if "=" in part}
            result["has_system_metadata"] = bool(metadata)
            result["has_dev_key"] = "dev" in keys
            result["has_smart_type_key"] = "smarttype" in keys
    if "x-type" in ext:
        kind = ext["x-type"]
        result["x-type"] = kind if kind in _KNOWN_KINDS else "other"
    return result


def _unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Ambiguous status object")
    return result


def _invalid_constant(_: str) -> None:
    raise ValueError("Nonstandard JSON constant")


def _lock_members(value: object) -> Mapping[str, Any] | None:
    """Android reads optString("value") then parses that text as one object."""
    if isinstance(value, str):
        if len(value) > 65536 or not value.lstrip().startswith("{"):
            return None
        try:
            value = json.loads(
                value, object_pairs_hook=_unique_members, parse_constant=_invalid_constant
            )
        except (ValueError, RecursionError):
            return None
    return value if isinstance(value, Mapping) else None


def _status_structure(ext: Mapping[str, Any]) -> _Summary:
    """Describe candidate properties on a matched device without naming arbitrary keys."""
    version = ext.get("version")
    result: _Summary = {
        "version": version if version in ("v3", "v4") else "other",
        "has_domain": "domain" in ext,
        "has_local_index": "localIndex" in ext,
        "lock_status_key": ext.get("key") == "lock_status",
        "lock_feature": ext.get("domain") == "DoorLockCtrl" and ext.get("key") == "DoorLockStatus",
        "value_type": value_type(ext, "value"),
    }
    value = ext.get("value")
    if result["lock_status_key"] and version == "v3" and "domain" not in ext:
        value = _lock_members(value)
    if isinstance(value, Mapping):
        for member in _LOCK_MEMBERS:
            result[f"{member}_type"] = value_type(value, member)
    return result


def summarize_notification(
    payload: Mapping[str, Any], *, target_serial: str, include_structure: bool = False
) -> _Summary:
    """Summarize a decoded callback for a local event test, without logging it.

    Match the device before projecting event codes. Opt in to routing hints for
    unattributed messages and property shapes for matching devices. Never return
    identifiers, free text, timestamps, property values, media or raw fields.
    """
    ext = payload.get("ext")
    if not isinstance(ext, Mapping):
        problem: str | None = "invalid_ext" if "ext" in payload else "missing_ext"
        ext = {}
    else:
        problem = _serial_problem(payload, ext)
    if problem is not None:
        result: _Summary = {"target": "unattributed"}
        if include_structure:
            result["reason"] = problem
            result["outer_serial_present"] = "deviceSerial" in payload
            result.update(_unattributed_structure(ext))
        return result
    if ext.get("device_serial", ext.get("deviceSerial")) != target_serial:
        return {"target": "other_device"}

    if "x-type" in ext:
        result = {"target": "match"}
        kind = ext["x-type"]
        result["x-type"] = (
            kind if kind == "devStatus" or (include_structure and kind in _KNOWN_KINDS) else "other"
        )
        if include_structure and kind == "devStatus":
            result.update(_status_structure(ext))
        return result
    return _csv_summary(ext, include_structure=include_structure)


def _csv_summary(ext: Mapping[str, Any], *, include_structure: bool) -> _Summary:
    """Project only bounded codes for a previously matched device."""
    family = _diagnostic_code(ext.get("channel_type"))
    result: _Summary = {"target": "match", "channel_type": family}
    if family == 1:
        result["alert_type_code"] = _diagnostic_code(ext.get("alert_type_code"))
        result["subType"] = _diagnostic_code(ext.get("subType"))
        result["has_msg_id"] = bool(ext.get("msgId"))
        result["has_file_id"] = bool(ext.get("file_id"))
        if include_structure and "analysisType" in ext:
            result["analysis_type"] = _diagnostic_code(ext["analysisType"])
    elif family == 2 and include_structure:
        result["leave_event_code"] = _diagnostic_code(ext.get("leave_event_code"))
        result["subType"] = _diagnostic_code(ext.get("subType"))
    elif family == 3:
        result["device_event_code"] = _diagnostic_code(ext.get("device_event_code"))
        result["calling_type"] = _diagnostic_code(ext.get("calling_type"))
    elif family == 4 and include_structure:
        for key in ("system_event_code", "subType", "smart_type", "metadata_type"):
            result[key] = _diagnostic_code(ext.get(key))
    elif family == 14:
        for key in ("calling_type", "calling_status", "analysis_type"):
            result[key] = _diagnostic_code(ext.get(key))
        result["has_calling_id"] = bool(ext.get("calling_id"))
    return result


@dataclass(frozen=True)
class DeviceStatusEvent:
    """One reported property, with no implied setting semantics or write result."""

    serial: str = field(repr=False)
    channel: int
    key: str = field(repr=False)
    value: object = field(repr=False)
    message_server_time: int | None = None
    push_time: int | None = None
    version: str | None = field(default=None, repr=False)
    domain: str | None = field(default=None, repr=False)
    timestamp: int | None = field(default=None, repr=False)

    @property
    def property_id(self) -> tuple[str, int, str | None, str]:
        """Identify a property across updates, including its optional feature domain."""
        return self.serial, self.channel, self.domain, self.key

    @property
    def switch_id(self) -> int | None:
        """Return an unqualified switch ID, even if the SDK has no name for it."""
        if self.domain is not None:
            return None
        # Bound the decimal conversion just as for localIndex. Avoid aliases
        # such as switch_03 or Unicode digits matching a known switch.
        match = re.fullmatch(r"switch_([1-9][0-9]{0,9})", self.key)
        return int(match[1]) if match else None

    @property
    def switch_type(self) -> DeviceSwitchType | None:
        """Look up the ID without inferring support, delivery or a boolean value."""
        switch_id = self.switch_id
        if switch_id is None:
            return None
        try:
            return DeviceSwitchType(switch_id)
        except ValueError:
            return None


def normalize_device_status_event(payload: Mapping[str, Any]) -> DeviceStatusEvent | None:
    """Extract a devStatus property from a decoded notification, including unknown keys.

    Preserve JSON types (including explicit null) and snapshot mutable values.
    Reject ambiguous identities and values too deep to copy. Times are
    optional and reported in wire units, without coercion.
    """
    ext = payload.get("ext")
    if not isinstance(ext, Mapping) or ext.get("x-type") != "devStatus":
        return None
    serial, index, key = ext.get("deviceSerial"), ext.get("localIndex"), ext.get("key")
    if (
        not isinstance(serial, str)
        or not re.fullmatch(r"[A-Za-z0-9]{1,32}", serial)
        or _serial_problem(payload, ext) is not None
    ):
        return None
    if (
        not isinstance(index, str)
        or not re.fullmatch(r"0|[1-9][0-9]{0,9}", index)
        or not isinstance(key, str)
        or not key.strip()
        or "value" not in ext
    ):
        return None
    # The domain is part of the identity, not optional metadata we can
    # silently drop: that would turn a malformed feature into a legacy switch.
    domain = ext.get("domain")
    if "domain" in ext and (not isinstance(domain, str) or not domain.strip()):
        return None
    try:
        value = deepcopy(ext["value"])
    except RecursionError:
        # Decoding JSON uses less stack than copying its nested containers.
        return None
    server_time, push_time = ext.get("messageServerTime"), payload.get("pushTime")
    version, timestamp = ext.get("version"), ext.get("timestamp")
    return DeviceStatusEvent(
        serial=serial,
        channel=int(index),
        key=key,
        value=value,
        message_server_time=server_time if type(server_time) is int else None,
        push_time=push_time if type(push_time) is int else None,
        version=version if isinstance(version, str) else None,
        domain=domain,
        timestamp=timestamp if type(timestamp) is int else None,
    )


@dataclass(frozen=True)
class LockStatusEvent:
    """Independent v3 status codes, not booleans or a complete device snapshot."""

    serial: str = field(repr=False)
    channel: int
    door: int | None = field(default=None, repr=False)
    lock: int | None = field(default=None, repr=False)
    signal: int | None = field(default=None, repr=False)


def normalize_lock_status_event(payload: Mapping[str, Any]) -> LockStatusEvent | None:
    """Extract the v3 lock_status members read by Android PushDeviceControl.

    A missing or invalid member is unknown. Do not infer a physical state,
    merge earlier reports or apply this layout to domain-qualified features.
    """
    event = normalize_device_status_event(payload)
    if (
        event is None
        or event.version != "v3"
        or event.domain is not None
        or event.key != "lock_status"
    ):
        return None
    members = _lock_members(event.value)
    if members is None:
        return None
    door, lock, signal = (_unsigned_code(members.get(key)) for key in _LOCK_MEMBERS)
    if door is None and lock is None and signal is None:
        return None
    return LockStatusEvent(event.serial, event.channel, door, lock, signal)


@dataclass(frozen=True)
class StatusLedEvent:
    """Cloud push report for the device-wide status LED, not a command result."""

    serial: str = field(repr=False)
    enabled: bool = field(repr=False)
    channel: Literal[0] = 0


@dataclass(frozen=True)
class SwitchStatusEvent:
    """Boolean report for a known switch, not a capability or write result."""

    serial: str = field(repr=False)
    switch_type: DeviceSwitchType
    enabled: bool = field(repr=False)
    channel: int = 0


def normalize_switch_status_event(payload: Mapping[str, Any]) -> SwitchStatusEvent | None:
    """Recognize boolean reports for any DeviceSwitchType on the reported channel.

    Use normalize_device_status_event for unknown IDs and non-boolean values.
    """
    event = normalize_device_status_event(payload)
    if event is None or not isinstance(event.value, bool):
        return None
    switch_type = event.switch_type
    if switch_type is None:
        return None
    return SwitchStatusEvent(event.serial, switch_type, event.value, event.channel)


def normalize_status_led_event(payload: Mapping[str, Any]) -> StatusLedEvent | None:
    """Recognize the device-wide switch-3 report observed on the Air Husky and H9c."""
    event = normalize_switch_status_event(payload)
    if event is None or event.channel != 0 or event.switch_type is not DeviceSwitchType.LIGHT:
        return None
    return StatusLedEvent(event.serial, event.enabled)


@dataclass(frozen=True)
class DefenceSettingEvent:
    """Reported binary defence setting, not a motion event or DND state."""

    serial: str = field(repr=False)
    enabled: bool = field(repr=False)
    channel: Literal[0] = 0


def normalize_defence_setting_event(payload: Mapping[str, Any]) -> DefenceSettingEvent | None:
    """Recognize the binary device-wide defence update observed on the Air Husky."""
    event = normalize_device_status_event(payload)
    if event is None or event.channel != 0 or event.domain is not None:
        return None
    if event.key != "defence_setting" or not isinstance(event.value, Mapping):
        return None
    status = event.value.get("status")
    if type(status) is not int or status not in (0, 1):
        return None
    return DefenceSettingEvent(event.serial, bool(status))
