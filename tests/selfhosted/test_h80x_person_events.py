"""Invented H80x person hints; no captured bodies or production identifiers."""

from __future__ import annotations

import json

import pytest

from pyezvizapi.selfhosted import CameraEvent, DeviceCategory, DevicePolicy, _events

from ._camera import PICTURE_REQUEST, _connect, _send
from ._native_peer import publish
from ._peer import SERIAL, _run
from .test_camera_events import ALARM, EARLY, REPORT, REQUEST

PERSON_UPLOAD = {**EARLY, "eventType": "SmartHumanDet", "feature": 0}
PERSON_PICTURE = {
    "devSerial": SERIAL,
    "channel": 1,
    "alarmType": "SmartHumanDet",
    "cloudEnable": 3,
    "alarmEnable": 1,
    "feature": 0,
}


@pytest.mark.parametrize(
    "topic,data,source",
    [
        (REQUEST, PERSON_UPLOAD, "upload_request"),
        (PICTURE_REQUEST, PERSON_PICTURE, "picture_request"),
    ],
)
def test_person_hint_is_typed_separately_and_provisional(topic, data, source):
    event = _events.camera_event(publish(topic, data), SERIAL)
    assert event == CameraEvent(SERIAL, 1, "person", source)
    assert event.provisional and event.event_type != "motion"
    assert event.timestamp is None and event.alarm_ref is None
    assert SERIAL not in repr(event)


@pytest.mark.parametrize(
    "topic,data", [(REQUEST, PERSON_UPLOAD), (PICTURE_REQUEST, PERSON_PICTURE)]
)
@pytest.mark.parametrize(
    "field,value",
    [
        ("devSerial", "TESTCAM02"),
        ("channel", True),
        ("channel", 2),
        ("feature", True),
        ("feature", False),
        ("feature", 1),
        ("feature", -1),
        ("feature", "0"),
        ("feature", 0.0),
        ("feature", None),
        ("unknown", 0),
    ],
)
def test_person_shapes_are_not_permissive(topic, data, field, value):
    assert _events.camera_event(publish(topic, {**data, field: value}), SERIAL) is None


@pytest.mark.parametrize(
    "topic,data,field",
    [
        (REQUEST, PERSON_UPLOAD, "feature"),
        (REQUEST, PERSON_UPLOAD, "eventType"),
        (REQUEST, PERSON_UPLOAD, "picNum"),
        (REQUEST, PERSON_UPLOAD, "returnMode"),
        (PICTURE_REQUEST, PERSON_PICTURE, "feature"),
        (PICTURE_REQUEST, PERSON_PICTURE, "alarmEnable"),
        (PICTURE_REQUEST, PERSON_PICTURE, "cloudEnable"),
    ],
)
def test_person_requests_require_the_complete_observed_form(topic, data, field):
    body = dict(data)
    del body[field]
    assert _events.camera_event(publish(topic, body), SERIAL) is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("businessType", False),
        ("businessType", 2),
        ("picNum", True),
        ("picNum", 2),
        ("returnMode", 0),
        ("eventType", "smarthumandet"),
        ("eventType", "motiondetect"),
        ("eventType", []),
    ],
)
def test_person_upload_has_no_generic_event_or_mode_fallback(field, value):
    assert _events.camera_event(publish(REQUEST, {**PERSON_UPLOAD, field: value}), SERIAL) is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("alarmEnable", False),
        ("alarmEnable", 0),
        ("cloudEnable", True),
        ("cloudEnable", "1"),
        ("alarmType", "smarthumandet"),
        ("alarmType", "motiondetect"),
        ("alarmType", {}),
    ],
)
def test_person_picture_hint_keeps_alarm_flag_and_type_checks(field, value):
    assert (
        _events.camera_event(publish(PICTURE_REQUEST, {**PERSON_PICTURE, field: value}), SERIAL)
        is None
    )


@pytest.mark.parametrize("value", [-1, 0, 3])
def test_person_cloud_field_is_opaque_not_state(value):
    event = _events.camera_event(
        publish(PICTURE_REQUEST, {**PERSON_PICTURE, "cloudEnable": value}), SERIAL
    )
    assert event and event.event_type == "person"


def test_person_report_is_not_inferred_from_a_motion_reference():
    assert (
        _events.camera_event(publish(REPORT, {**ALARM, "alarmType": "SmartHumanDet"}), SERIAL)
        is None
    )


@pytest.mark.parametrize(
    "meta",
    [
        {"MsgType": 2},
        {"MsgType": True},
        {"CmdVer": "v2.0.0"},
    ],
)
def test_person_hints_require_the_existing_request_envelope(meta):
    assert _events.camera_event(publish(REQUEST, PERSON_UPLOAD, **meta), SERIAL) is None


@pytest.mark.parametrize("category", [DeviceCategory.CAMERA, DeviceCategory.PLUG])
def test_passive_person_events_never_issue_picture_or_settings_replies(category):
    events: list[CameraEvent] = []

    async def scenario(server, device, updates):
        await _connect(server, device, DevicePolicy(category))
        initial = server.state(SERIAL)
        updates.clear()
        for seq, topic, data in [
            (8, REQUEST, PERSON_UPLOAD),
            (8, REQUEST, PERSON_UPLOAD),
            (9, PICTURE_REQUEST, PERSON_PICTURE),
            (9, PICTURE_REQUEST, PERSON_PICTURE),
        ]:
            # _send requires PINGRESP next, so an application reply fails this check.
            await _send(device, topic, seq, json.dumps(data), 1)
        assert server.state(SERIAL) == initial and not updates

    _run(scenario, on_event=events.append)
    assert events == (
        [
            CameraEvent(SERIAL, 1, "person", "upload_request"),
            CameraEvent(SERIAL, 1, "person", "picture_request"),
        ]
        if category is DeviceCategory.CAMERA
        else []
    )
