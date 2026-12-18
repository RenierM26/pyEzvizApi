"""Family-2 leave messages are device-specific, not alarms or calls."""

import json

import pytest

from pyezvizapi.constants import (
    ANDROID_PROFILE,
    BEANSVIEW_CHANNEL99_PROFILE,
    MAINLAND_CHANNEL99_PROFILE,
    Channel99Profile,
)
from pyezvizapi.devices.camera_events import normalize_camera_event
from pyezvizapi.devices.intercom_events import normalize_intercom_call, normalize_intercom_event
from pyezvizapi.push.notifications import decode_notification, summarize_notification


def _frame(raw: str) -> bytes:
    return json.dumps({"ext": raw, "brand": "ezviz-cn", "alert": "private"}).encode()


@pytest.mark.parametrize("profile", [ANDROID_PROFILE, MAINLAND_CHANNEL99_PROFILE])
@pytest.mark.parametrize("code", [0, 2701, 10002, 10242])
def test_leave_message_does_not_create_an_alarm_or_call(
    profile: Channel99Profile, code: int
) -> None:
    raw = f"2,time,LOCK,0,{code},private-id,3,private-url,99,,,0"
    payload = decode_notification(_frame(raw), profile=profile)
    assert payload["ext"] == {
        "channel_type": "2",
        "raw_fields": raw.split(",")[1:],
        "time": "time",
        "device_serial": "LOCK",
        "channel_no": 0,
        "leave_event_code": code,
        "leave_id": "private-id",
        "leave_length": 3,
        "subType": 0,
    }
    assert normalize_intercom_call(payload) is None
    assert normalize_intercom_event(payload) is None
    assert normalize_camera_event(payload) is None
    assert summarize_notification(payload, target_serial="LOCK") == {
        "target": "match",
        "channel_type": 2,
    }
    assert summarize_notification(payload, target_serial="LOCK", include_structure=True) == {
        "target": "match",
        "channel_type": 2,
        "leave_event_code": code,
        "subType": 0,
    }
    assert summarize_notification(payload, target_serial="OTHER", include_structure=True) == {
        "target": "other_device"
    }


@pytest.mark.parametrize("channel", ["", "-1"])
@pytest.mark.parametrize("tail", ["", ",private-url,,,,,invalid"])
def test_leave_minimum_and_invalid_optional_fields(channel: str, tail: str) -> None:
    raw = f"2,time,LOCK,{channel},65536,id{tail}"
    payload = decode_notification(_frame(raw))
    assert payload["ext"]["channel_no"] == -1
    assert "leave_length" not in payload["ext"] and "subType" not in payload["ext"]
    assert summarize_notification(payload, target_serial="LOCK", include_structure=True) == {
        "target": "match",
        "channel_type": 2,
        "leave_event_code": None,
        "subType": None,
    }


@pytest.mark.parametrize("profile", [ANDROID_PROFILE, MAINLAND_CHANNEL99_PROFILE])
@pytest.mark.parametrize(
    "raw",
    [
        "2,time,LOCK,1,2701",
        "2,time,LOCK,1,2701,",
        "2,time,LOCK,1,2701, ,0",
        "2,time,LOCK/1,1,2701,id",
        "2,time,,1,2701,id",
        "2,time,LOCK,-2,2701,id",
        "2,time,LOCK,2147483648,2701,id",
        "2,time,LOCK,1,2147483648,id",
        "2,time,LOCK,1,-1,id",
        "2,time,LOCK,1,private,id",
    ],
)
def test_invalid_leave_stays_opaque(raw: str, profile: Channel99Profile) -> None:
    payload = decode_notification(_frame(raw), profile=profile)
    assert payload["ext"] == {"channel_type": "2", "raw_fields": raw.split(",")[1:]}
    assert summarize_notification(payload, target_serial="LOCK") == {"target": "unattributed"}


def test_beansview_leave_layout_is_not_assumed() -> None:
    raw = "2,time,LOCK,1,0,id,0"
    payload = decode_notification(_frame(raw), profile=BEANSVIEW_CHANNEL99_PROFILE)
    assert payload["ext"] == {"channel_type": "2", "raw_fields": raw.split(",")[1:]}
