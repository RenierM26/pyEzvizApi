"""Passive camera DAS diagnostics. No session handling, device state or command dispatch."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from itertools import islice
import json
import re
from typing import Literal
from xml.etree import ElementTree as ET

from .codec import DevicePublish

Direction = Literal["to_device", "from_device"]
_Role = Literal["report", "reply", "unknown"]
_Format = Literal["json", "xml", "omitted", "unparsed"]


def _vocabulary(words: str) -> frozenset[str]:
    return frozenset(words.split())


# Exact, direction-specific headers from one H80x Dual settings sweep. Do not
# infer new domain/command combinations, reply pairs or permissions from these.
_TO_DEVICE = _vocabulary(
    """
    1001/12385 1001/18699 1001/18731 1001/18829
    1100/10305 1100/10369 1100/10371 1100/18747 1100/18781 1100/18783 1100/20246
    2000/4104 2000/12303 2000/13331 2000/19201 2000/19203
    3100/13412 3100/13414
    3600/13105 3600/13408 3600/18803 3600/18805 3600/18815
    3999/18843
    iot/basic/shadow/set
    iot/model/service/operate/IntelligentAPP/EnableAPP
    iot/model/service/operate/PTZPreset/GetPTZPatrolPath
    iot/model/service/operate/PTZPreset/ModifyPTZPatrolPath
    """
)
_FROM_DEVICE = _vocabulary(
    """
    1002/10
    1100/10306 1100/10370 1100/10372 1100/12336 1100/12339 1100/12345 1100/12355
    1100/12382 1100/12388 1100/12448 1100/18700 1100/18748 1100/18782 1100/18784 1100/20247
    2000/4101 2000/4103 2000/12304 2000/12382 2000/13332 2000/18700 2000/18732
    2000/18830 2000/19202 2000/19204
    3100/12355 3100/12382 3100/13413 3100/13415 3100/18700 3100/18830
    3200/12355 3200/12382 3200/18700
    3600/12355 3600/12364 3600/12366 3600/12382 3600/13106 3600/13409 3600/18700
    3600/18732 3600/18804 3600/18806 3600/18816 3600/18830
    3999/12382 3999/18844
    7000/12382 7000/18830
    iot/basic/shadow/report iot/basic/shadow/set_reply
    iot/model/event/report/EZLink/ReportNetTopologyGroup
    iot/model/service/operate_reply/IntelligentAPP/EnableAPP
    iot/model/service/operate_reply/PTZPreset/GetPTZPatrolPath
    iot/model/service/operate_reply/PTZPreset/ModifyPTZPatrolPath
    """
)
# Keep sensitive configuration, system operations, events and topology header-only.
_HEADER_ONLY = _vocabulary(
    """
    1100/10305 1100/10306 1100/10369 1100/10370 1100/10371 1100/10372
    1100/18747 1100/18748 1100/20246 1100/20247
    2000/4101 2000/4103 2000/4104 2000/12303 2000/12304
    iot/model/event/report/EZLink/ReportNetTopologyGroup
    """
)

# Protocol vocabulary, NOT a schema. Never project arbitrary keys, selectors,
# attribute values, text, sequence numbers or MQTT topic components.
_NAMES = _vocabulary(
    """
    Request Response Params Info Result Status Type Value Switch SwitchList Channel Enable
    Algorithm AlgorithmInfo SubType Sound VoiceIndex Resolution width height
    Actor PlanType Date Weekday Plan B E DevicePlan EventArg EventType Force
    BusiID Flag Version span
    Ptz PTZPreset PtzPreset Command Action Speed Index TimeStamp Duration Count GroupId
    Mirror HttpsServer Port Progress Level Picl index Linkage PtzPos
    Storage Capacity HealthLevel FirstRecordTime FormatingRate InitingRate
    method spv state desired reported domain identifier value version params data result code
    patrolID patrolName enabled PatrolSequenceList type presetID
    APPID enable EventTopic dynamic mediaMem channel
    brightness contrast saturation sharpness mode sensitivity position autoTimeBegin autoTimeEnd
    """
)
_OPAQUE = _vocabulary("DevSerial Authorization OperationCode Uuid DetectorSerial Url Address Data")
_MAX_BYTES = 16_384
_MAX_FIELDS = 256
_MAX_DEPTH = 12
_JSON_TYPES = {str: "string", int: "integer", float: "float", bool: "boolean", type(None): "null"}


@dataclass(frozen=True, slots=True)
class PublishShape:
    """Value-free observation. Role is a metadata hint, not a matched exchange."""

    direction: Direction
    route: str
    role: _Role
    format: _Format
    fields: tuple[str, ...] = ()


def camera_route(topic: str, *, subserial: str, direction: Direction) -> str | None:
    """Normalize a known camera topic without retaining device or resource IDs.

    Use the direction and device identity from the connection. Numeric topics
    from the device carry no identity of their own.
    """
    if direction not in ("to_device", "from_device") or not re.fullmatch("[A-Z0-9]{9}", subserial):
        return None
    routes = _TO_DEVICE if direction == "to_device" else _FROM_DEVICE
    named_prefix = f"/iot/{subserial}/global/"
    if topic.startswith(named_prefix):
        resource, _, suffix = topic[len(named_prefix) :].partition("/")
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", resource):
            return None
        route = f"iot/{suffix}"
    else:
        prefix = f"/{subserial}/" if direction == "to_device" else "/"
        if not topic.startswith(prefix):
            return None
        route = topic[len(prefix) :]
        if not re.fullmatch(r"[0-9]{4}/[0-9]{1,5}", route):
            return None
    return route if route in routes else None


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return obj


def _invalid_constant(_: str) -> None:
    raise ValueError("Non-standard JSON constant")


def _json(text: str) -> dict[str, object] | list[object]:
    obj = json.loads(text, object_pairs_hook=_unique, parse_constant=_invalid_constant)
    if not isinstance(obj, (dict, list)):
        raise ValueError("Expected a JSON object or array")
    return obj


def _json_fields(value: object, path: str, depth: int) -> Iterator[str]:
    if depth > _MAX_DEPTH:
        raise ValueError("Excessive nesting")
    if isinstance(value, dict):
        yield f"{path}:object"
        for key, item in value.items():
            if key in _OPAQUE:
                yield f"{path}.{key}:omitted"
            elif key in _NAMES:
                yield from _json_fields(item, f"{path}.{key}", depth + 1)
            else:
                yield f"{path}.?:omitted"
    elif isinstance(value, list):
        yield f"{path}:array"
        for index, item in enumerate(value):
            yield from _json_fields(item, f"{path}[{index}]", depth + 1)
    else:
        yield f"{path}:{_JSON_TYPES[type(value)]}"


def _xml_value(key: str, raw: str, path: str, depth: int) -> Iterator[str]:
    if key in _OPAQUE:
        yield f"{path}:omitted"
    elif key == "Value" and raw.startswith(("{", "[")):
        yield from _json_fields(_json(raw), path, depth + 1)
    else:
        kind = "integer" if re.fullmatch(r"-?[0-9]+", raw) else "text" if raw else "empty"
        yield f"{path}:{kind}"


def _xml_fields(node: ET.Element, parent: str, depth: int) -> Iterator[str]:
    if depth > _MAX_DEPTH or (node.tail or "").strip():
        raise ValueError("Unexpected XML structure")
    if node.tag not in _NAMES and node.tag not in _OPAQUE:
        yield f"{parent}/?:omitted"
        return
    path = f"{parent}/{node.tag}"
    if node.tag in _OPAQUE:
        yield f"{path}:omitted"
        return
    if len(node) or node.attrib:
        yield f"{path}:element"
    for key, value in node.attrib.items():
        if key in _NAMES or key in _OPAQUE:
            yield from _xml_value(key, value.strip(), f"{path}/@{key}", depth)
        else:
            yield f"{path}/@?:omitted"
    raw = (node.text or "").strip()
    if raw and len(node):
        raise ValueError("Unexpected mixed content")
    if raw or (not len(node) and not node.attrib):
        yield from _xml_value(node.tag, raw, path, depth)
    for child in node:
        yield from _xml_fields(child, path, depth + 1)


def _body(body: bytes) -> tuple[_Format, tuple[str, ...]]:
    if len(body) > _MAX_BYTES:
        raise ValueError("Oversized body")
    text = body.rstrip(b"\0").decode("utf-8").strip()
    fields: Iterator[str]
    fmt: _Format
    if text.startswith("<"):
        if "<!" in text or "\0" in text:
            raise ValueError("Unsupported XML")
        fmt = "xml"
        fields = _xml_fields(ET.fromstring(text), "", 0)
    else:
        fmt = "json"
        fields = _json_fields(_json(text), "$", 0)
    result = tuple(islice(fields, _MAX_FIELDS + 1))
    if len(result) > _MAX_FIELDS:
        raise ValueError("Too many fields")
    return fmt, result


def inspect_camera_publish(
    publish: DevicePublish, *, subserial: str, direction: Direction
) -> PublishShape | None:
    """Inspect an already decoded DAS publish offline, without inferring state.

    Return None for unrecognized topics. A recognized topic can have no
    fields if its body was deliberately omitted or could not be parsed.
    """
    route = camera_route(publish.topic, subserial=subserial, direction=direction)
    if route is None:
        return None
    msg_type = publish.metadata.get("MsgType")
    role: _Role = "unknown"
    if type(msg_type) is int:
        if msg_type == 1:
            role = "report"
        elif msg_type == 2:
            role = "reply"
    if route in _HEADER_ONLY:
        return PublishShape(direction, route, role, "omitted")
    try:
        fmt, fields = _body(publish.body)
    except (ValueError, ET.ParseError, RecursionError):
        return PublishShape(direction, route, role, "unparsed")
    return PublishShape(direction, route, role, fmt, fields)


# Compatibility for offline tools that used the original model-specific names.
h80x_route = camera_route
inspect_h80x_publish = inspect_camera_publish
