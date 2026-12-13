"""Strict XML codecs for the opt-in Husky switch and settings profiles."""

from __future__ import annotations

import re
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
REPLIES = (SENSITIVITY_REPLY, TONE_REPLY)
REPORTS = (SENSITIVITY_REPORT, TONE_REPORT)


def _request(operation_code: str, fields: str) -> str:
    # Not the printed verification code. Never retain this on the session.
    if not isinstance(operation_code, str) or not re.fullmatch(r"[!-~]{1,128}", operation_code):
        raise ValueError("Expected a nonempty printable operation code")
    return (
        '<?xml version="1.0" encoding="utf-8"?><Request>'
        f"<OperationCode>{escape(operation_code)}</OperationCode>{fields}</Request>"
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


def parse_reply(body: bytes, *, sensitivity: bool) -> tuple[int, int | None]:
    """Return the result and, on a successful query only, the wire level."""
    root = _xml(body, "Response")
    if not len(root) or root[0].tag != "Result":
        raise ValueError("Missing Husky result")
    raw = _text(root[0])
    if not re.fullmatch(r"-?[0-9]{1,10}", raw):
        raise ValueError("Invalid Husky result")
    result = int(raw)
    if result or not sensitivity:
        _children(root, "Result")
        return result, None
    _children(root, "Result", "Algorithm")
    return result, _level(root[1], "Type")


def parse_switch_report(body: bytes, subserial: str) -> dict[int, bool]:
    """Read channel-0 boolean switches from a report, never from an echoed write."""
    root = _xml(body, "Request")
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
            item.get("Channel") != "0"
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
