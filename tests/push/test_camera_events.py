"""Motion from decoded family-1 pushes, separate from calls, status and media."""

from __future__ import annotations

from datetime import datetime
import json

import pytest

from pyezvizapi.devices.camera_events import CameraEvent, normalize_camera_event
from pyezvizapi.push.notifications import decode_notification

SERIAL = "TESTCAM01"
REF = f"20261201093001-{SERIAL}-1-10002"
MESSAGE = "separate_message-1"


def _push(**changes: object) -> dict[str, object]:
    fields = [
        "1",
        "2026-12-01 11:30:00",
        SERIAL,
        "1",
        "10002",
        "",
        "",
        "",
        "",
        "0",
        REF,
        "1",
        "private-checksum",
        "0",
        "",
        MESSAGE,
        "https://example.invalid/image",
        "Synthetic",
        "",
        "2402",
    ]
    decoded = decode_notification(
        json.dumps({"ext": ",".join(fields), "alert": "unrelated title"}).encode()
    )
    decoded["ext"].update(changes)
    return decoded


def test_alarm_reference_is_not_a_message_or_picture_id() -> None:
    payload = _push()
    event = normalize_camera_event(payload)
    assert event == CameraEvent(
        SERIAL, 1, "motion", "channel99", datetime(2026, 12, 1, 11, 30), REF, MESSAGE
    )
    assert not event.provisional
    assert payload == _push()
    assert all(
        p not in repr(event) for p in (SERIAL, MESSAGE, "private", "2026", "example.invalid")
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"channel_type": True},
        {"channel_type": 14},
        {"channel_type": "1"},
        {"alert_type_code": 10002.0},
        {"alert_type_code": True},
        {"alert_type_code": 2401},
        {"alert_type_code": 10242},
        {"device_serial": None},
        {"device_serial": "a/b"},
        {"deviceSerial": "OTHER"},
        {"channel_no": None},
        {"channel_no": False},
        {"channel_no": 0},
        {"channel_no": "1"},
        {"channel_no": 256},
        {"x-type": "devStatus"},
        {"calling_type": 10002},
    ],
)
def test_ignore_ambiguous_push(changes: dict[str, object]) -> None:
    assert normalize_camera_event(_push(**changes)) is None


@pytest.mark.parametrize(
    "ext",
    [
        None,
        "14,2026-12-01+11:30:00,TESTCAM01,1,10002",
        "0,other",
        {
            "x-type": "devStatus",
            "deviceSerial": SERIAL,
            "key": "defence_setting",
            "value": {"status": 1},
        },
    ],
)
def test_do_not_use_title(ext: object) -> None:
    payload = decode_notification(
        json.dumps({"alert": "Motion Detection Alarm", "ext": ext}).encode()
    )
    assert normalize_camera_event(payload) is None


@pytest.mark.parametrize(
    "reference", [None, REF + "-2-1", REF.replace(SERIAL, "OTHER"), "https://example.invalid"]
)
def test_discard_unverified_optional_fields(reference: object) -> None:
    event = normalize_camera_event(
        _push(file_id=reference, time="invalid", msgId="https://example.invalid")
    )
    assert event == CameraEvent(SERIAL, 1, "motion", "channel99")


def test_unknown_reference_does_not_change_channel() -> None:
    event = normalize_camera_event(_push(channel_no=2, msgId=REF))
    assert event is not None and event.channel == 2 and event.alarm_ref is None
    assert event.message_id == REF
