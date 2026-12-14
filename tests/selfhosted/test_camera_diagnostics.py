"""H80x headers with synthetic bodies. These are not verified H80x wire schemas."""

from __future__ import annotations

import json
from typing import cast

import pytest

from pyezvizapi.selfhosted import codec
from pyezvizapi.selfhosted.diagnostics import (
    Direction,
    PublishShape,
    camera_route,
    h80x_route,
    inspect_camera_publish,
    inspect_h80x_publish,
)

from .test_camera_reads import _status
from .test_selfhosted_server import SERIAL

IOT = f"/iot/{SERIAL}/global/PRIVATE_RESOURCE/"
SET = IOT + "basic/shadow/set"
SERVICE = IOT + "model/service/operate/"
TO = f"/{SERIAL}/"


def test_model_specific_diagnostic_aliases() -> None:
    assert h80x_route is camera_route
    assert inspect_h80x_publish is inspect_camera_publish


def _inspect(
    topic: str, body: bytes, direction: Direction = "to_device", msg_type: object = None
) -> PublishShape:
    metadata = {"Seq": 987654, "PRIVATE_KEY": "PRIVATE", "MsgType": msg_type}
    packet = codec.DevicePublish(topic, 0, None, 987654, metadata, body)
    shape = inspect_camera_publish(packet, subserial=SERIAL, direction=direction)
    assert shape is not None
    for marker in (SERIAL, "PRIVATE", "987654"):
        assert marker not in repr(shape)
    return shape


@pytest.mark.parametrize(
    ("topic", "direction"),
    [
        (TO + "3600/18806", "to_device"),
        ("/3600/18805", "from_device"),
        ("/3600/18805", "to_device"),
        (TO + "7000/12382", "from_device"),
        ("/unknown/7000/12382", "from_device"),
        ("/7000/12355", "from_device"),
        ("/7000/012382", "from_device"),
        ("/7000/12382/", "from_device"),
        (TO + "iot/basic/shadow/set", "to_device"),
        (SET, "from_device"),
        (SET + "_reply", "to_device"),
        (SET.replace(SERIAL, "Z00000002"), "to_device"),
        (SET.replace("global", "local"), "to_device"),
        (SET.replace("PRIVATE_RESOURCE", ""), "to_device"),
        (SET.replace("PRIVATE_RESOURCE", "x/y"), "to_device"),
        (SET.replace("PRIVATE_RESOURCE", "+"), "to_device"),
        (SET.replace("PRIVATE_RESOURCE", "#"), "to_device"),
        (SET.replace("PRIVATE_RESOURCE", "x\0"), "to_device"),
        (IOT + "basic/shadow/query_reply", "from_device"),
        (SERVICE + "PTZPreset/GetPTZPatrolPath", "from_device"),
        ("/7000/12382", "unknown"),
    ],
)
def test_only_exact_direction_specific_topics(topic: str, direction: str) -> None:
    packet = codec.DevicePublish(topic, 0, None, None, {}, b"{}")
    assert (
        inspect_camera_publish(packet, subserial=SERIAL, direction=cast(Direction, direction))
        is None
    )


def test_serial_and_topic_structure() -> None:
    assert camera_route(TO + "3600/13105", subserial="Z00000002", direction="to_device") is None
    assert camera_route("/3600/13106", subserial="bad/#", direction="from_device") is None
    assert camera_route(SET, subserial=SERIAL, direction="to_device") == "iot/basic/shadow/set"
    for command in ("12382", "18830"):
        for domain in ("2000", "3100", "3600", "7000"):
            route = f"{domain}/{command}"
            assert camera_route("/" + route, subserial=SERIAL, direction="from_device") == route


def test_shadow_object_array_and_report_do_not_collapse() -> None:
    prop = {"domain": "PRIVATE", "identifier": "PRIVATE", "value": {"enable": True}}
    body = json.dumps({"state": {"desired": prop}}).encode()
    shape = _inspect(SET, body + b"\0\0")
    assert shape == PublishShape(
        "to_device",
        "iot/basic/shadow/set",
        "unknown",
        "json",
        (
            "$:object",
            "$.state:object",
            "$.state.desired:object",
            "$.state.desired.domain:string",
            "$.state.desired.identifier:string",
            "$.state.desired.value:object",
            "$.state.desired.value.enable:boolean",
        ),
    )
    # Show an unexpected shape as-is; do not convert a list to a set request.
    other = _inspect(SET, json.dumps({"state": {"desired": [prop]}}).encode())
    assert "$.state.desired:array" in other.fields
    assert "$.state.desired[0].value.enable:boolean" in other.fields
    reply = _inspect(SET + "_reply", b'{"code":0}', "from_device", 2)
    assert reply.role == "reply" and reply.route == "iot/basic/shadow/set_reply"
    report = {"method": "report", "spv": 3, "state": {"reported": prop, "version": 987654}}
    observed = _inspect(IOT + "basic/shadow/report", json.dumps(report).encode(), "from_device", 1)
    assert observed.role == "report" and observed.route == "iot/basic/shadow/report"
    assert "$.state.reported.value.enable:boolean" in observed.fields
    assert "$.state.version:integer" in observed.fields


def test_preserve_patrol_wrapper_and_repeated_points() -> None:
    point = {"type": 1, "presetID": 987654}
    path = {"enabled": 1, "patrolName": "PRIVATE", "PatrolSequenceList": [point, point]}
    modify = SERVICE + "PTZPreset/ModifyPTZPatrolPath"
    get = SERVICE + "PTZPreset/GetPTZPatrolPath"
    query = _inspect(get, b'{"patrolID":987654}')
    assert query.fields == ("$:object", "$.patrolID:integer")
    edit = _inspect(modify, json.dumps({"value": {"patrolID": 987654, **path}}).encode())
    assert "$.value.patrolName:string" in edit.fields
    assert "$.value.PatrolSequenceList[0].presetID:integer" in edit.fields
    assert "$.value.PatrolSequenceList[1].type:integer" in edit.fields
    reply = _inspect(
        get.replace("operate/", "operate_reply/"), json.dumps(path).encode(), "from_device"
    )
    assert "$.PatrolSequenceList[1].presetID:integer" in reply.fields
    assert reply.role == "unknown"  # No MsgType; the route alone isn't a matched reply.
    result = _inspect(
        modify.replace("operate/", "operate_reply/"), b'{"result":0}', "from_device", 2
    )
    assert result.fields == ("$:object", "$.result:integer")


def test_app_fields_do_not_disclose_identifiers_or_unknown_keys() -> None:
    body = b'{"APPID":"PRIVATE","enable":1,"PRIVATE":{"enable":false},"dynamic":{"channel":null}}'
    topic = SERVICE + "IntelligentAPP/EnableAPP"
    shape = _inspect(topic, body)
    assert shape.fields == (
        "$:object",
        "$.APPID:string",
        "$.enable:integer",
        "$.?:omitted",
        "$.dynamic:object",
        "$.dynamic.channel:null",
    )
    reply = _inspect(topic.replace("operate/", "operate_reply/"), b'{"code":0}', "from_device", 2)
    assert reply.role == "reply"


def test_numeric_shadow_is_not_a_named_shadow() -> None:
    body = b'{"Value":[{"channel":0,"span":"987654"}],"Authorization":{"enable":true}}'
    shape = _inspect("/1002/10", body, "from_device", 1)
    assert shape.route == "1002/10" and shape.role == "report"
    assert "$.Value[0].span:string" in shape.fields
    assert "$.Authorization:omitted" in shape.fields
    assert all("enable" not in field for field in shape.fields)


def test_synthetic_das_round_trip_exposes_only_shape(caplog: pytest.LogCaptureFixture) -> None:
    key = codec.new_session_key()
    body = (
        f"<Request><DevSerial>{SERIAL}</DevSerial><OperationCode>PRIVATE</OperationCode>"
        '<Type>PRIVATE</Type><Value>{"mode":1,"sensitivity":2,"PRIVATE":987654}</Value>'
        "<Authorization>PRIVATE</Authorization></Request>"
    )
    wire = codec.encode_publish(TO + "1001/18829", key, 987654, body)
    # Skip the MQTT fixed header and variable-length remaining length.
    offset = 1
    while wire[offset] & 0x80:
        offset += 1
    packet = codec.decode_publish(wire[0], wire[offset + 1 :], key)
    shape = inspect_camera_publish(packet, subserial=SERIAL, direction="to_device")
    assert shape == PublishShape(
        "to_device",
        "1001/18829",
        "unknown",
        "xml",
        (
            "/Request:element",
            "/Request/DevSerial:omitted",
            "/Request/OperationCode:omitted",
            "/Request/Type:text",
            "/Request/Value:object",
            "/Request/Value.mode:integer",
            "/Request/Value.sensitivity:integer",
            "/Request/Value.?:omitted",
            "/Request/Authorization:omitted",
        ),
    )
    assert packet.body == body.encode() and not caplog.records


@pytest.mark.parametrize("msg_type", [None, True, False, 1.0, "2", 3, {}])
def test_status_shape_does_not_infer_role_or_setting(msg_type: object) -> None:
    body = _status("PRIVATE", '{"brightness":1.5}').encode()
    shape = _inspect("/7000/12382", body, "from_device", msg_type)
    assert shape.role == "unknown"
    assert "/Request/Status/@Value.brightness:float" in shape.fields


@pytest.mark.parametrize(
    ("route", "fragment", "field"),
    [
        ("3600/13105", '<Ptz Command="1" Action="1" Channel="1" Speed="2"/>', "Ptz/@Speed:integer"),
        ("3600/13408", '<PTZPreset Command="1" Index="2"/>', "PTZPreset/@Index:integer"),
        ("3100/13414", '<Mirror Channel="1" Command="1"/>', "Mirror/@Channel:integer"),
        ("3600/18803", '<HttpsServer Address="PRIVATE" Port="1"/>', "HttpsServer/@Address:omitted"),
        ("3600/18815", '<Linkage DetectorSerial="PRIVATE"/>', "Linkage/@DetectorSerial:omitted"),
        ("1001/18731", '<Date Weekday="1"><Plan B="8:00" E="9:00"/></Date>', "Date/Plan/@B:text"),
    ],
)
def test_xml_field_paths(route: str, fragment: str, field: str) -> None:
    body = f'<Request PRIVATE="PRIVATE">{fragment}<PRIVATE>PRIVATE</PRIVATE></Request>'
    shape = _inspect(TO + route, body.encode())
    assert f"/Request/{field}" in shape.fields
    assert "/Request/@?:omitted" in shape.fields and "/Request/?:omitted" in shape.fields


def test_panorama_progress_is_not_a_collection_or_a_state_report() -> None:
    query = _inspect(TO + "3600/18805", b"<Request/>")
    assert query.route == "3600/18805"
    pic = b'<Picl index="1" Url="https://example.invalid/PRIVATE"/>'
    body = b"<Response><Progress>100</Progress><Level>" + pic * 2 + b"</Level></Response>"
    shape = _inspect("/3600/18806", body, "from_device", 2)
    assert shape.role == "reply"
    assert "/Response/Progress:integer" in shape.fields
    assert shape.fields.count("/Response/Level/Picl/@Url:omitted") == 2


@pytest.mark.parametrize(
    "topic",
    [
        TO + "1100/10305",
        TO + "1100/10369",
        TO + "1100/10371",
        TO + "1100/18747",
        TO + "1100/20246",
        TO + "2000/4104",
        TO + "2000/12303",
        "/1100/10306",
        "/1100/10370",
        "/1100/10372",
        "/1100/18748",
        "/1100/20247",
        "/2000/4101",
        "/2000/4103",
        "/2000/12304",
        IOT + "model/event/report/EZLink/ReportNetTopologyGroup",
    ],
)
def test_header_only_even_with_valid_json(topic: str) -> None:
    shape = _inspect(
        topic, b'{"enable":true}', "to_device" if topic.startswith(TO) else "from_device"
    )
    assert shape.format == "omitted" and not shape.fields


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"\xff",
        b"PRIVATE",
        b"true",
        b"<Request>",
        b"<Request>\0</Request>",
        b'<!DOCTYPE Request [<!ENTITY data "PRIVATE">]><Request>&data;</Request>',
        b"<Request><Type/>PRIVATE</Request>",
        b"<Request>PRIVATE<Type/></Request>",
        b"<Request><Value>{bad}</Value></Request>",
        b'{"value":{"mode":1,"mode":2}}',
        b'{"value":NaN}',
        b'{"value":Infinity}',
        b"[]" + bytes(16_384),
        b"[" * 1000 + b"]" * 1000,
        b"<Params>" * 20 + b"</Params>" * 20,
        b"[0" + b",0" * 256 + b"]",
    ],
)
def test_unparsed_never_returns_partial_fields(body: bytes) -> None:
    shape = _inspect(SET, body)
    assert shape.format == "unparsed" and not shape.fields
