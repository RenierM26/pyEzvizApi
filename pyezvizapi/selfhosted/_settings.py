"""Strict XML and JSON codecs for the opt-in camera switch and settings profiles."""

from __future__ import annotations

from base64 import b64decode, b64encode
from collections.abc import Mapping
from dataclasses import dataclass, field
import json
import re
import struct
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

from pyezvizapi.constants import SoundMode

_DISALLOWED_XML = (b"<!", b"\0")
# Match the decimal bound used by Channel-99 DeviceStatusEvent.switch_id.
MAX_SWITCH_ID = 9_999_999_999
SENSITIVITY_SET = (1100, 18781)
SENSITIVITY_SET_REPLY = (1100, 18782)
SENSITIVITY_QUERY = (1100, 18783)
SENSITIVITY_REPLY = (1100, 18784)
SENSITIVITY_REPORT = (1100, 12336)
TONE_SET = (2000, 13331)
TONE_REPLY = (2000, 13332)
TONE_REPORT = (2000, 13333)
AREA_QUERY = (2000, 19201)
AREA_REPLY = (2000, 19202)
AREA_SET = (2000, 19203)
AREA_SET_REPLY = (2000, 19204)
PICTURE_SET = (1001, 18829)
PICTURE_REPLY = (3100, 18830)
WDR_STATUS = (3100, "inverse_mode")
IMAGE_STATUS = (3100, "image_para")
DAY_NIGHT_STATUS = (3100, "device_ICR_DSS")
PICTURE_STATUSES = frozenset({WDR_STATUS, IMAGE_STATUS, DAY_NIGHT_STATUS})
_AREA_WIDTH = 22
_AREA_HEIGHT = 18
REPLIES = (
    SENSITIVITY_SET_REPLY,
    SENSITIVITY_REPLY,
    TONE_REPLY,
    AREA_REPLY,
    AREA_SET_REPLY,
    PICTURE_REPLY,
)
# The base 1100 switch route still uses the shared switch handler.
SWITCH_DOMAINS = frozenset({1100, 2000, 3100, 3200, 3600, 3999})
EXTRA_SWITCH_REPORTS = {(domain, 12355) for domain in SWITCH_DOMAINS if domain != 1100}
SHADOW_REPORT = (1002, 10)
STORAGE_REPORT = (1100, 12339)
AUTO_ONLINE_REPORT = (1100, 12315)
DEFENCE_REPORT = (2000, 12343)
_PLAN_TYPES = {1100: {"4"}, 2000: {"2", "5", "7", "8", "11"}, 3200: {"1"}}
PLAN_REPORTS = {(domain, 12366) for domain in _PLAN_TYPES}
_Week = tuple[tuple[tuple[str, str], ...], ...]
_Disk = Mapping[str, int | None]
SettingValue = int | Mapping[str, int | str | _Week | tuple[_Disk, ...]]
_DATES = ("Date",) * 7
_CLOCK = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]"
_SHORT_CLOCK = r"(?:[01]?[0-9]|2[0-3]):[0-5]?[0-9]"
# Only observed, integer-valued Status shapes. An empty set denotes a scalar.
_STATUS_FIELDS: dict[tuple[int, str], set[str]] = {
    (1100, "ChimeMusic"): {"doorbell", "pir", "volume"},
    (2000, "Alarm_DetectHumanCar"): {"type"},
    (2000, "Alarm_Light"): {"luminance"},
    (2000, "CustomVoice_Volume"): {"microphone_volume", "volume"},
    (3100, "Auto_night_vision"): set(),
    (3100, "NightVision_Model"): {"duration", "graphicType", "luminance"},
    (3100, "display_mode"): {"mode"},
    IMAGE_STATUS: {"brightness", "contrast", "saturation", "sharpness"},
    WDR_STATUS: {"enable", "mode", "position"},
    (3100, "video_para"): {"MainEncode", "SubEncode", "channel"},
    (3200, "Record_Mode"): {"mode"},
    (3300, "talkMode"): {"mode"},
    (3999, "Battery_WorkStatus"): {"KeepAlive", "WorkTime"},
    (3999, "ICR"): set(),
    (3999, "Route_LinkageStatus"): set(),
}
STATUS_REPORTS = {(domain, 12382) for domain, _ in _STATUS_FIELDS}
REPORTS = (
    EXTRA_SWITCH_REPORTS
    | STATUS_REPORTS
    | PLAN_REPORTS
    | {
        SENSITIVITY_REPORT,
        TONE_REPORT,
        SHADOW_REPORT,
        STORAGE_REPORT,
        AUTO_ONLINE_REPORT,
        DEFENCE_REPORT,
    }
)


def _request(operation_code: str, fields: str) -> str:
    # Not the printed verification code. Never retain this on the session.
    if not isinstance(operation_code, str) or not re.fullmatch(r"[!-~]{1,128}", operation_code):
        raise ValueError("Expected a nonempty printable operation code")
    return (
        '<?xml version="1.0" encoding="utf-8"?><Request>'
        f"<OperationCode>{escape(operation_code)}</OperationCode>{fields}</Request>"
    )


@dataclass(frozen=True)
class MotionDetectionArea:
    """Channel 1 motion grid. Cells are zero-based (row, column) pairs."""

    width: int
    height: int
    selected_cells: frozenset[tuple[int, int]] = field(repr=False)


def _area_target(subserial: str) -> str:
    return f"<DevSerial>{escape(subserial)}</DevSerial><Channel>1</Channel>"


def area_request(operation_code: str, subserial: str) -> str:
    """Unlike the sensitivity query, the area query names the device and channel."""
    return _request(operation_code, _area_target(subserial))


def area_set_request(operation_code: str, subserial: str, area: MotionDetectionArea) -> str:
    """Encode a nonempty replacement for the observed channel-1 grid."""
    if (
        not isinstance(area, MotionDetectionArea)
        or type(area.width) is not int
        or type(area.height) is not int
        or (area.width, area.height) != (_AREA_WIDTH, _AREA_HEIGHT)
    ):
        raise ValueError("Expected a 22-by-18 motion grid")
    if not isinstance(area.selected_cells, frozenset) or not area.selected_cells:
        raise ValueError("Expected a nonempty frozen set of motion cells")

    rows = [0] * area.height
    for cell in area.selected_cells:
        if (
            not isinstance(cell, tuple)
            or len(cell) != 2
            or type(cell[0]) is not int
            or type(cell[1]) is not int
            or not 0 <= cell[0] < area.height
            or not 0 <= cell[1] < area.width
        ):
            raise ValueError("Invalid motion grid cell")
        row, column = cell
        rows[row] |= 1 << column

    data = b64encode(struct.pack(f">{area.height}I", *rows)).decode("ascii")
    # Both observed writes kept the editor's space after 15 Base64 groups.
    # Read replies instead carry 96 uninterrupted characters.
    return _request(
        operation_code,
        f'{_area_target(subserial)}<Resolution width="{area.width}" height="{area.height}"/>'
        f"<Data>{data[:60]} {data[60:]}</Data>",
    )


def sensitivity_request(operation_code: str) -> str:
    """The observed query does not include a channel selector."""
    return _request(operation_code, "")


def sensitivity_set_request(operation_code: str, level: int) -> str:
    """Use the channel-1, type-0 wire scale, never the zero-based LAN code."""
    if type(level) is not int or not 1 <= level <= 6:
        raise ValueError("Expected an integer sensitivity level from 1 to 6")
    return _request(operation_code, f'<Algorithm Channel="1" Type="0" Value="{level}" />')


def wdr_value(enabled: bool) -> dict[str, int]:
    """The observed WDR configuration, not manual backlight compensation."""
    return {"mode": 0, "enable": int(enabled), "position": 0}


def _picture_request(operation_code: str, key: tuple[int, str], value: str) -> str:
    return _request(operation_code, f"<Type>{key[1]}</Type><Value>{value}</Value>")


def image_request(
    operation_code: str, *, brightness: int, contrast: int, saturation: int, sharpness: int
) -> str:
    """Send all four levels by name. Omitted fields can reset to zero."""
    levels = {
        "brightness": brightness,
        "contrast": contrast,
        "saturation": saturation,
        "sharpness": sharpness,
    }
    if not all(type(v) is int and 0 <= v <= 100 for v in levels.values()):
        raise ValueError("Expected integer image levels from 0 to 100")
    value = json.dumps(levels, separators=(",", ":"))
    return _picture_request(operation_code, IMAGE_STATUS, value)


def day_night_request(operation_code: str, sensitivity: int) -> str:
    """The automatic-mode request has spaces, unlike the image command."""
    if type(sensitivity) is not int or sensitivity not in (1, 2, 3):
        raise ValueError("Expected integer day/night sensitivity from 1 to 3")
    value = json.dumps({"mode": 0, "sensitivity": sensitivity})
    return _picture_request(operation_code, DAY_NIGHT_STATUS, value)


def wdr_request(operation_code: str, enabled: bool) -> str:
    """Encode only the neutral-position inverse_mode command."""
    if type(enabled) is not bool:
        raise ValueError("Expected a boolean WDR value")
    value = json.dumps(wdr_value(enabled), separators=(",", ":"))
    return _picture_request(operation_code, WDR_STATUS, value)


def tone_request(operation_code: str, mode: SoundMode) -> str:
    """Build only the two observed alarm sound commands, never playback."""
    if mode is not SoundMode.SOFT and mode is not SoundMode.SILENT:
        raise ValueError("Expected SoundMode.SOFT or SoundMode.SILENT")
    return _request(
        operation_code, f'<Enable>1</Enable><Sound Type="{mode.value}" VoiceIndex="0"/>'
    )


def _xml(body: bytes, root_name: str) -> ET.Element:
    raw = body.rstrip(b"\0")
    if len(raw) > 4096 or any(marker in raw for marker in _DISALLOWED_XML):
        raise ValueError("Invalid camera payload")
    root = ET.fromstring(raw.decode("utf-8"))
    if root.tag != root_name or root.attrib:
        raise ValueError("Unexpected camera root")
    return root


def _children(parent: ET.Element, *tags: str) -> None:
    if (
        tuple(el.tag for el in parent) != tags
        or (parent.text or "").strip()
        or any((el.tail or "").strip() for el in parent)
    ):
        raise ValueError("Unexpected camera fields")


def _text(node: ET.Element) -> str:
    if len(node) or node.attrib:
        raise ValueError("Expected scalar field")
    return (node.text or "").strip()


def _level(node: ET.Element, selector: str) -> int:
    value = node.get("Value", "")
    if (
        len(node)
        or (node.text or "").strip()
        or node.attrib != {"Channel": "1", selector: "0", "Value": value}
        or value not in ("1", "2", "3", "4", "5", "6")
    ):
        raise ValueError("Expected channel 1 type 0 sensitivity")
    return int(value)


def _response(body: bytes) -> tuple[ET.Element, int]:
    root = _xml(body, "Response")
    if not len(root) or root[0].tag != "Result":
        raise ValueError("Missing camera result")
    raw = _text(root[0])
    if not re.fullmatch(r"-?[0-9]{1,10}", raw):
        raise ValueError("Invalid camera result")
    return root, int(raw)


def parse_area_reply(body: bytes) -> tuple[int, MotionDetectionArea | None]:
    """Decode only the observed camera MQTT motion-grid reply."""
    root, result = _response(body)
    if result:
        _children(root, "Result")
        return result, None

    _children(root, "Result", "Resolution", "Data")
    resolution = root[1]
    width, height = _AREA_WIDTH, _AREA_HEIGHT
    if (
        resolution.attrib != {"width": str(width), "height": str(height)}
        or len(resolution)
        or (resolution.text or "").strip()
    ):
        raise ValueError("Unsupported motion grid resolution")

    # Each row is a big-endian 32-bit word, column zero in the low bit.
    encoded = _text(root[2])
    if len(encoded) != 96:
        raise ValueError("Invalid motion grid length")
    data = b64decode(encoded, validate=True)
    if len(data) != height * 4:
        raise ValueError("Invalid motion grid data")
    rows = struct.unpack(f">{height}I", data)
    if any(mask >> width for mask in rows):
        raise ValueError("Unexpected bits outside the motion grid")
    selected = frozenset(
        (row, column)
        for row, mask in enumerate(rows)
        for column in range(width)
        if mask & (1 << column)
    )
    return result, MotionDetectionArea(width, height, selected)


def parse_reply(body: bytes, *, sensitivity: bool) -> tuple[int, int | None]:
    """Return the result and, on a successful query only, the wire level."""
    root, result = _response(body)
    if result or not sensitivity:
        _children(root, "Result")
        return result, None
    _children(root, "Result", "Algorithm")
    return result, _level(root[1], "Type")


def parse_switch_report(
    body: bytes, subserial: str, *, extra_domain: int | None = None
) -> dict[int, bool]:
    """Read channel-0 boolean switches from a report, never from an echoed write."""
    root = _xml(body, "Request")
    if extra_domain is not None:
        # Only the special module omitted the outer Type in the observed reports.
        tags = () if extra_domain == 3999 else ("Type",)
        _children(root, "DevSerial", "Authorization", *tags, "Params")
        if _text(root[1]):
            raise ValueError("Unexpected switch authorization")
        _children(root[-1], *("Switch" for _ in root[-1]))
    fields = {child.tag: child for child in root}
    if len(fields) != len(root) or fields.keys() - {"DevSerial", "Authorization", "Type", "Params"}:
        raise ValueError("Unexpected switch report fields")
    if "DevSerial" in fields and _text(fields["DevSerial"]) != subserial:
        raise ValueError("Unexpected switch report serial")
    if "Type" in fields and _text(fields["Type"]) != "SWITCHENABLE":
        raise ValueError("Unexpected switch report type")
    params = fields.get("Params")
    if params is None or params.attrib:
        raise ValueError("Missing switch parameters")

    changes: dict[int, bool] = {}
    for item in params.findall("Switch"):
        kind = item.get("Type", "")
        enable = item.get("Enable")
        if (
            (extra_domain is not None and item.attrib.keys() != {"Channel", "Type", "Enable"})
            or item.get("Channel") != "0"
            or not re.fullmatch(r"[1-9][0-9]{0,9}", kind)
            or enable not in ("0", "1")
            or len(item)
            or (item.text or "").strip()
        ):
            continue
        switch_id = int(kind)
        enabled = enable == "1"
        if switch_id in changes and changes[switch_id] != enabled:
            raise ValueError("Conflicting switch report")
        changes[switch_id] = enabled
    return changes


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Repeated camera status field")
    return fields


def _json_value(raw: str) -> object:
    if len(raw) > 4096:
        raise ValueError("Oversized camera status")
    try:
        return json.loads(raw, object_pairs_hook=_unique_fields)
    except RecursionError:
        raise ValueError("Excessively nested camera status") from None


def _day_night(raw: str) -> dict[str, int | str]:
    value = _json_value(raw)
    if (
        not isinstance(value, dict)
        or value.keys() != {"mode", "sensitivity", "autoTimeBegin", "autoTimeEnd"}
        or type(value["mode"]) is not int
        or type(value["sensitivity"]) is not int
    ):
        raise ValueError("Unexpected day/night settings")
    for key in ("autoTimeBegin", "autoTimeEnd"):
        clock = value[key]
        if not isinstance(clock, str) or not re.fullmatch(_CLOCK, clock):
            raise ValueError("Invalid day/night time")
    return value


def _decimal(value: str, *, signed: bool = False) -> int:
    if not re.fullmatch(r"-?[0-9]{1,10}" if signed else r"[0-9]{1,10}", value):
        raise ValueError("Invalid camera numeric field")
    return int(value)


def _voice_count(raw: str) -> int:
    """The Husky checks three slots. Keep no voice labels, URLs or timestamps."""
    items = _json_value(raw)
    if not isinstance(items, list) or len(items) > 3:
        raise ValueError("Invalid custom voice list")
    indices: set[int] = set()
    for item in items:
        if (
            not isinstance(item, dict)
            or item.keys() != {"index", "name", "url", "status", "createtime"}
            or not all(isinstance(value, str) for value in item.values())
        ):
            raise ValueError("Invalid custom voice entry")
        index = _decimal(item["index"])
        if index in indices:
            raise ValueError("Repeated custom voice index")
        indices.add(index)
        _decimal(item["status"], signed=True)
        _decimal(item["createtime"], signed=True)
    return len(items)


def parse_status_report(body: bytes, subserial: str, domain: int) -> tuple[str, SettingValue]:
    """Read a known Status attribute pair, not arbitrary device-supplied JSON."""
    root = _xml(body, "Request")
    _children(root, "DevSerial", "Authorization", "Status")
    status = root[2]
    if (
        _text(root[0]) != subserial
        or _text(root[1])
        or len(status)
        or (status.text or "").strip()
        or status.attrib.keys() != {"Type", "Value"}
    ):
        raise ValueError("Invalid camera status")
    name = status.attrib["Type"]
    if (domain, name) == DAY_NIGHT_STATUS:
        return name, _day_night(status.attrib["Value"])
    if (domain, name) == (3999, "CustomVoice"):
        return name, {"count": _voice_count(status.attrib["Value"])}
    fields = _STATUS_FIELDS.get((domain, name))
    if fields is None:
        raise ValueError("Unknown camera status")
    value = _json_value(status.attrib["Value"])
    if not fields and type(value) is int:
        return name, value
    if (
        fields
        and isinstance(value, dict)
        and value.keys() == fields
        and all(type(v) is int for v in value.values())
    ):
        return name, value
    raise ValueError("Unexpected camera status value")


def parse_alarm_span(body: bytes) -> int:
    """Extract the device's channel-0 AlarmSpan, not a cloud notification interval."""
    report = _json_value(body.rstrip(b"\0").decode("utf-8"))
    if (
        not isinstance(report, dict)
        or report.keys() != {"BusiID", "Type", "Flag", "Version", "Value"}
        or type(report["BusiID"]) is not int
        or report["BusiID"] != 2000
        or report["Type"] != "AlarmSpan"
        or type(report["Flag"]) is not int
        or type(report["Version"]) is not int
    ):
        raise ValueError("Unexpected camera shadow report")
    values = report["Value"]
    if not isinstance(values, list) or len(values) != 1:
        raise ValueError("Expected one AlarmSpan value")
    entry = values[0]
    if (
        not isinstance(entry, dict)
        or entry.keys() != {"channel", "span"}
        or type(entry["channel"]) is not int
        or entry["channel"] != 0
        or not isinstance(entry["span"], str)
        or not re.fullmatch(r"[0-9]{1,10}", entry["span"])
    ):
        raise ValueError("Invalid AlarmSpan value")
    return int(entry["span"])


def _flag(value: str) -> bool:
    if value not in ("0", "1"):
        raise ValueError("Invalid camera flag")
    return value == "1"


def _disk(node: ET.Element, index: int) -> _Disk:
    _children(node)
    fields = {"Index", "Type", "Capacity", "Status", "FirstRecordTime", "HealthLevel"}
    # Never retain CID or FirstRecordTime, even on a valid report.
    if node.attrib.keys() - {"CID"} != fields or _decimal(node.attrib["Index"]) != index:
        raise ValueError("Unexpected storage entry")
    health = _decimal(node.attrib["HealthLevel"], signed=True)
    if health < -1:
        raise ValueError("Invalid storage health")
    return {
        "Index": index,
        "Type": _decimal(node.attrib["Type"], signed=True),
        "Capacity": _decimal(node.attrib["Capacity"], signed=True),
        "Status": _decimal(node.attrib["Status"], signed=True),
        "HealthLevel": None if health == -1 else health,
    }


def _storage(root: ET.Element, subserial: str) -> SettingValue:
    _children(root, "DevSerial", "Authorization", "Type", "Params")
    if (
        _text(root[0]) != subserial
        or _text(root[1])
        or _text(root[2]) != "STORAGE"
        or root[3].attrib
    ):
        raise ValueError("Unexpected storage report")
    params = root[3]
    # At most 16 entries, followed by the formatting rate (wire spelling).
    if not 1 <= len(params) <= 17:
        raise ValueError("Unexpected storage entry count")
    _children(params, *(("Storage",) * (len(params) - 1)), "FormatingRate")
    rate = _text(params[-1])
    if not re.fullmatch(r"[0-9]{1,2}|100", rate):
        raise ValueError("Invalid storage progress")
    disks = tuple(_disk(node, i) for i, node in enumerate(params[:-1], 1))
    if disks:
        return {"FormatingRate": int(rate), "Storage": disks}
    # Progress alone says nothing about the presence or absence of a card.
    return {"FormatingRate": int(rate)}


def _auto_online(root: ET.Element, subserial: str) -> SettingValue:
    if len(root) < 3 or _text(root[0]) or _text(root[1]) != subserial:
        raise ValueError("Unexpected auto-online report")
    enabled = _flag(_text(root[2]))
    _children(root, "Authorization", "DevSerial", "Enable", *(_DATES if enabled else ()))
    if enabled:
        return {"Enable": 1, "Date": _week(root[3:], kind="AutoOnline")}
    return {"Enable": 0}


def _defence(root: ET.Element, subserial: str) -> dict[str, int]:
    _children(root, "DevSerial", "Type", "Params")
    if _text(root[0]) != subserial or _text(root[1]) != "DEFENCE" or root[2].attrib:
        raise ValueError("Unexpected defence report")
    _children(root[2], "Defence")
    node = root[2][0]
    status = node.get("Status", "")
    if (
        len(node)
        or (node.text or "").strip()
        or node.attrib != {"Type": "Global", "Actor": "D", "Channel": "0", "Status": status}
    ):
        raise ValueError("Expected global defence on channel 0")
    return {"Status": int(_flag(status))}


def parse_setting(
    topic: tuple[int, int], body: bytes, subserial: str
) -> tuple[tuple[int, str], SettingValue]:
    """Keep current state reports separate from schedules and command replies."""
    domain, _ = topic
    if topic == SHADOW_REPORT:
        return (2000, "AlarmSpan"), parse_alarm_span(body)
    if topic in STATUS_REPORTS:
        name, value = parse_status_report(body, subserial, domain)
        return (domain, name), value
    root = _xml(body, "Request")
    if topic == STORAGE_REPORT:
        return (domain, "STORAGE"), _storage(root, subserial)
    if topic == DEFENCE_REPORT:
        return (domain, "DEFENCE"), _defence(root, subserial)
    if topic == AUTO_ONLINE_REPORT:
        return (domain, "AutoOnline"), _auto_online(root, subserial)
    raise ValueError("Unknown settings report")


@dataclass(frozen=True)
class DevicePlan:
    """Device-scope plan. Days use wire weekday indices and retain all B/E pairs."""

    enabled: bool
    force: bool | None
    event_type: int | None
    days: _Week = field(repr=False)
    # Plan 7 only. Mirrors days[weekday][slot] without retaining the voice text.
    voice_indices: tuple[tuple[int, ...], ...] | None = field(default=None, repr=False)


def _voice_index(slot: ET.Element) -> int:
    match = re.fullmatch(r"index:([0-9]{1,10}) content:.*", slot.attrib["EventArg"])
    if not match:
        raise ValueError("Invalid plan voice reference")
    return int(match[1])


def _week(dates: list[ET.Element], *, kind: str) -> _Week:
    """Decode seven ordered dates. The sender omits unused slots, not dates."""
    limit = 8 if kind == "1" else 4
    start_key, end_key = ("On", "Off") if kind == "AutoOnline" else ("B", "E")
    keys = {start_key, end_key}
    if kind == "7":
        keys.add("EventArg")
    short = kind in {"1", "4", "AutoOnline"}
    clock = _SHORT_CLOCK if short else _CLOCK
    day_end = {"24:0", "24:00"} if short else {"24:00"}
    days = []
    for weekday, date in enumerate(dates):
        if date.attrib != {"Weekday": str(weekday)} or len(date) > limit:
            raise ValueError("Invalid schedule day")
        _children(date, *(("Plan",) * len(date)))
        intervals = []
        for slot in date:
            _children(slot)
            if slot.attrib.keys() != keys:
                raise ValueError("Unexpected schedule interval")
            begin, end = slot.attrib[start_key], slot.attrib[end_key]
            if (
                not re.fullmatch(clock, begin)
                or (end not in day_end and not re.fullmatch(clock, end))
                or not (begin + end).strip("0:")  # Both zero, not just a midnight start.
            ):
                raise ValueError("Invalid schedule time")
            intervals.append((begin, end))
        days.append(tuple(intervals))
    return tuple(days)


def _plan_params(root: ET.Element, subserial: str, kind: str) -> ET.Element:
    # Recording includes both identity fields, defence just the serial, and
    # the remaining plans only an empty Authorization on the authenticated link.
    if kind == "1":
        _children(root, "Authorization", "DevSerial", "Type", "Params")
    elif kind == "2":
        _children(root, "DevSerial", "Type", "Params")
    else:
        _children(root, "Authorization", "Type", "Params")
    for node in root[:-2]:
        if _text(node) != (subserial if node.tag == "DevSerial" else ""):
            raise ValueError("Unexpected plan identity")
    if _text(root[-2]) != "DevicePlan" or root[-1].attrib:
        raise ValueError("Unexpected device plan")
    return root[-1]


def parse_plan(body: bytes, subserial: str, domain: int) -> tuple[int, DevicePlan | None]:
    """Return the selector and schedule, or None for a known placeholder."""
    root = _xml(body, "Request")
    actor = root.find("Params/Actor")
    if actor is None or (kind := actor.get("PlanType", "")) not in _PLAN_TYPES.get(domain, set()):
        raise ValueError("Unknown device plan")
    params = _plan_params(root, subserial, kind)
    force_tags = ("Force",) if kind == "4" else ()
    _children(params, "Enable", *force_tags, "Actor", *_DATES)
    recording = kind == "1"
    attributes = {"Channel": "0", "PlanType": kind}
    if not recording:
        attributes["EventType"] = "0"
    if len(actor) or (actor.text or "").strip() != "D" or actor.attrib != attributes:
        raise ValueError("Unexpected device plan actor")

    enabled = _flag(_text(params[0]))
    dates = params[-7:]
    days = _week(dates, kind=kind)
    if kind in {"8", "11"}:
        # The Husky renders these plans without filling the light configuration.
        # Record that a report arrived, never a fabricated disabled schedule.
        return int(kind), None
    return int(kind), DevicePlan(
        enabled=enabled,
        force=_flag(_text(params[1])) if force_tags else None,
        event_type=None if recording else 0,
        days=days,
        voice_indices=(
            tuple(tuple(_voice_index(slot) for slot in day) for day in dates)
            if kind == "7"
            else None
        ),
    )


def parse_sensitivity_report(body: bytes, subserial: str) -> int:
    """Distinguish AlgorithmInfo from unrelated reports such as PtzLinkage."""
    root = _xml(body, "Request")
    _children(root, "DevSerial", "Authorization", "Type", "Params")
    if (
        _text(root[0]) != subserial
        or _text(root[1])
        or _text(root[2]) != "AlgorithmInfo"
        or root[3].attrib
    ):
        raise ValueError("Unexpected sensitivity report")
    _children(root[3], "Info")
    return _level(root[3][0], "SubType")


def parse_tone_report(body: bytes, subserial: str) -> SoundMode:
    """The observed Silent mode also reports Enable=1."""
    root = _xml(body, "Request")
    _children(root, "DevSerial", "Enable", "Sound")
    sound = root[2]
    if (
        _text(root[0]) != subserial
        or _text(root[1]) != "1"
        or len(sound)
        or (sound.text or "").strip()
    ):
        raise ValueError("Unexpected alarm tone report")
    if sound.attrib == {"Type": "0"}:
        return SoundMode.SOFT
    if sound.attrib == {"Type": "2"}:
        return SoundMode.SILENT
    raise ValueError("Unsupported alarm tone")
