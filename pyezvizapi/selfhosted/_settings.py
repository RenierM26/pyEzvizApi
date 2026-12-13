"""Strict XML and JSON codecs for the opt-in Husky switch and settings profiles."""

from __future__ import annotations

from base64 import b64decode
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
SENSITIVITY_QUERY = (1100, 18783)
SENSITIVITY_REPLY = (1100, 18784)
SENSITIVITY_REPORT = (1100, 12336)
TONE_SET = (2000, 13331)
TONE_REPLY = (2000, 13332)
TONE_REPORT = (2000, 13333)
AREA_QUERY = (2000, 19201)
AREA_REPLY = (2000, 19202)
REPLIES = (SENSITIVITY_REPLY, TONE_REPLY, AREA_REPLY)
# The base 1100 switch route still uses the shared switch handler.
EXTRA_SWITCH_REPORTS = {(domain, 12355) for domain in (2000, 3100, 3200, 3600, 3999)}
SHADOW_REPORT = (1002, 10)
# Only observed, integer-valued Status shapes. An empty set denotes a scalar.
_STATUS_FIELDS: dict[tuple[int, str], set[str]] = {
    (1100, "ChimeMusic"): {"doorbell", "pir", "volume"},
    (2000, "Alarm_DetectHumanCar"): {"type"},
    (2000, "Alarm_Light"): {"luminance"},
    (2000, "CustomVoice_Volume"): {"microphone_volume", "volume"},
    (3100, "Auto_night_vision"): set(),
    (3100, "NightVision_Model"): {"duration", "graphicType", "luminance"},
    (3100, "display_mode"): {"mode"},
    (3100, "image_para"): {"brightness", "contrast", "saturation", "sharpness"},
    (3100, "inverse_mode"): {"enable", "mode", "position"},
    (3100, "video_para"): {"MainEncode", "SubEncode", "channel"},
    (3200, "Record_Mode"): {"mode"},
    (3300, "talkMode"): {"mode"},
    (3999, "Battery_WorkStatus"): {"KeepAlive", "WorkTime"},
    (3999, "ICR"): set(),
    (3999, "Route_LinkageStatus"): set(),
}
STATUS_REPORTS = {(domain, 12382) for domain, _ in _STATUS_FIELDS}
REPORTS = EXTRA_SWITCH_REPORTS | STATUS_REPORTS | {SENSITIVITY_REPORT, TONE_REPORT, SHADOW_REPORT}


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


def area_request(operation_code: str, subserial: str) -> str:
    """Unlike the sensitivity query, the area query names the device and channel."""
    return _request(
        operation_code, f"<DevSerial>{escape(subserial)}</DevSerial><Channel>1</Channel>"
    )


def sensitivity_request(operation_code: str) -> str:
    """The observed query does not include a channel selector."""
    return _request(operation_code, "")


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
        raise ValueError("Invalid Husky payload")
    root = ET.fromstring(raw.decode("utf-8"))
    if root.tag != root_name or root.attrib:
        raise ValueError("Unexpected Husky root")
    return root


def _children(parent: ET.Element, *tags: str) -> None:
    if (
        tuple(el.tag for el in parent) != tags
        or (parent.text or "").strip()
        or any((el.tail or "").strip() for el in parent)
    ):
        raise ValueError("Unexpected Husky fields")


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
        raise ValueError("Missing Husky result")
    raw = _text(root[0])
    if not re.fullmatch(r"-?[0-9]{1,10}", raw):
        raise ValueError("Invalid Husky result")
    return root, int(raw)


def parse_area_reply(body: bytes) -> tuple[int, MotionDetectionArea | None]:
    """Decode only the observed Husky layout, not the native LAN picture record."""
    root, result = _response(body)
    if result:
        _children(root, "Result")
        return result, None

    _children(root, "Result", "Resolution", "Data")
    resolution = root[1]
    width, height = 22, 18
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
        raise ValueError("Repeated Husky status field")
    return fields


def _json_value(raw: str) -> object:
    if len(raw) > 4096:
        raise ValueError("Oversized Husky status")
    try:
        return json.loads(raw, object_pairs_hook=_unique_fields)
    except RecursionError:
        raise ValueError("Excessively nested Husky status") from None


def parse_status_report(
    body: bytes, subserial: str, domain: int
) -> tuple[str, int | dict[str, int]]:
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
        raise ValueError("Invalid Husky status")
    name = status.attrib["Type"]
    fields = _STATUS_FIELDS.get((domain, name))
    if fields is None:
        raise ValueError("Unknown Husky status")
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
    raise ValueError("Unexpected Husky status value")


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
        raise ValueError("Unexpected Husky shadow report")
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
