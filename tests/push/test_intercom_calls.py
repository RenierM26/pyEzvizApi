"""Call lifecycle updates are not alarm records."""

from datetime import UTC, datetime
import json

import pytest

from pyezvizapi.constants import MAINLAND_CHANNEL99_PROFILE
from pyezvizapi.devices.intercom_events import normalize_intercom_call, normalize_intercom_event
from pyezvizapi.push.notifications import decode_notification, summarize_notification


@pytest.mark.parametrize(("kind", "status"), [(0, 1), (4, 1), (4, 2), (4, 3), (0, 0), (99, 42)])
def test_call_status_is_not_an_alarm(kind: int, status: int) -> None:
    ext = f"14,2026-11-15+12:40:00,LOCK-PAIR,1,{kind},private-id,{status},private-url,0,,0"
    payload = decode_notification(json.dumps({"ext": ext}).encode())
    call = normalize_intercom_call(payload, zone=UTC)
    assert call is not None
    assert (call.serial, call.channel, call.calling_id) == ("LOCK-PAIR", 1, "private-id")
    assert (call.calling_type, call.calling_status) == (kind, status)
    assert call.is_incoming is (status == 1)
    assert call.occurred_at == datetime(2026, 11, 15, 12, 40, tzinfo=UTC)
    assert "private" not in repr(call) and "LOCK" not in repr(call)
    assert normalize_intercom_event(payload) is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"channel_type": 1},
        {"channel_type": "3"},
        {"channel_type": True},
        {"x-type": "devStatus"},
        {"device_serial": None},
        {"device_serial": "  "},
        {"deviceSerial": "OTHER"},
        {"calling_id": ""},
        {"calling_id": " "},
        {"calling_id": []},
        {"calling_id": None, "msgId": "not-a-call"},
        {"calling_type": None},
        {"calling_type": False},
        {"calling_type": -1},
        {"calling_status": ""},
        {"calling_status": True},
        {"calling_status": -1},
    ],
)
def test_reject_ambiguous_calls(overrides: dict[str, object]) -> None:
    ext = {
        "channel_type": "14",
        "device_serial": "LOCK",
        "calling_id": "id",
        "calling_type": "0",
        "calling_status": "1",
        **overrides,
    }
    assert normalize_intercom_call({"ext": ext}) is None


def test_call_needs_no_alarm_metadata_or_guessed_zone() -> None:
    ext = {
        "channel_type": "14",
        "device_serial": "LOCK",
        "calling_id": "call",
        "calling_type": "0",
        "calling_status": "1",
        "channel_no": -1,
        "time": "2026-11-15 12:40:00",
    }
    call = normalize_intercom_call({"ext": ext, "msgId": "ignore", "time": 12345})
    assert call is not None and call.is_incoming
    assert call.channel is None and call.occurred_at is None
    assert normalize_intercom_call({"deviceSerial": "OTHER", "ext": ext}) is None
    assert normalize_intercom_call({"ext": []}) is None


@pytest.mark.parametrize(
    ("ext", "summary"),
    [
        (None, {"target": "unattributed"}),
        ({}, {"target": "unattributed"}),
        ({"deviceSerial": "OTHER", "channel_type": 1}, {"target": "other_device"}),
        ({"device_serial": "LOCK", "deviceSerial": "OTHER"}, {"target": "unattributed"}),
        (
            {"device_serial": "LOCK", "channel_type": ["private"]},
            {"target": "match", "channel_type": None},
        ),
        (
            {"deviceSerial": "LOCK", "x-type": "devStatus", "value": "private"},
            {"target": "match", "x-type": "devStatus"},
        ),
        (
            {"deviceSerial": "LOCK", "x-type": "private", "channel_type": 1},
            {"target": "match", "x-type": "other"},
        ),
        (
            {
                "device_serial": "LOCK",
                "channel_type": "14",
                "calling_id": "",
                "calling_type": False,
                "calling_status": 65536,
                "analysis_type": "private",
            },
            {
                "target": "match",
                "channel_type": 14,
                "calling_type": None,
                "calling_status": None,
                "analysis_type": None,
                "has_calling_id": False,
            },
        ),
        (
            {
                "device_serial": "LOCK",
                "channel_type": 1,
                "alert_type_code": "2701",
                "subType": 0,
                "file_id": "private-alarm",
                "msgId": "",
                "time": "private-time",
                "analysisResult": "private",
            },
            {
                "target": "match",
                "channel_type": 1,
                "alert_type_code": 2701,
                "subType": 0,
                "has_file_id": True,
                "has_msg_id": False,
            },
        ),
    ],
)
def test_summary_projects_only_target_codes(ext: object, summary: dict[str, object]) -> None:
    payload = {"ext": ext, "alert": "private", "pushTime": 1234567890}
    assert summarize_notification(payload, target_serial="LOCK") == summary


def test_mainland_lock_alarm_analysis_is_opt_in_and_not_a_physical_state() -> None:
    raw = "1,time,LOCK,1,10069,,,,,0,id,0,,0,private-result,file"
    frame = json.dumps({"ext": raw}).encode()
    payload = decode_notification(frame, profile=MAINLAND_CHANNEL99_PROFILE)
    assert normalize_intercom_event(payload) is None
    summary = summarize_notification(payload, target_serial="LOCK")
    assert "analysis_type" not in summary and summary["alert_type_code"] == 10069
    assert summarize_notification(payload, target_serial="LOCK", include_structure=True) == {
        **summary,
        "analysis_type": 0,
    }
    assert "analysis_type" not in summarize_notification(
        decode_notification(frame), target_serial="LOCK", include_structure=True
    )


@pytest.mark.parametrize("field", ["calling_type", "calling_status"])
@pytest.mark.parametrize("value", ["0_1", "+1", " 1", "\uff11", "00000000001", "2147483648"])
def test_malformed_call_codes_do_not_create_a_call(field: str, value: str) -> None:
    kind, status = (value, "1") if field == "calling_type" else ("0", value)
    raw = f"14,time,LOCK,0,{kind},id,{status}"
    payload = decode_notification(json.dumps({"ext": raw}).encode())
    assert normalize_intercom_call(payload) is None
    assert summarize_notification(payload, target_serial="LOCK")[field] is None
    # Also exercise the mapping API without going through CSV conversion.
    assert normalize_intercom_call({"ext": {**payload["ext"], field: value}}) is None
