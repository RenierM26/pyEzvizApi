"""Synthetic family-4 system messages; no real serials, history or property values."""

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
from pyezvizapi.push.notifications import (
    decode_notification,
    normalize_lock_status_event,
    summarize_notification,
)


def _frame(metadata: str, *, code: str = "10069", subtype: str = "0") -> bytes:
    fields = ["4", code, "private-time", *(["private"] * 10), subtype, metadata]
    return json.dumps({"ext": ",".join(fields), "brand": "ezviz-cn"}).encode()


def test_mainland_system_message_is_not_a_door_or_lock_mapping() -> None:
    frame = _frame("type=2701|dev=LOCK|pic=private|smartType=0")
    payload = decode_notification(frame, profile=MAINLAND_CHANNEL99_PROFILE)
    assert payload["ext"] == {
        "channel_type": "4",
        "raw_fields": json.loads(frame)["ext"].split(",")[1:],
        "device_serial": "LOCK",
        "system_event_code": 10069,
        "subType": 0,
        "smart_type": 0,
    }
    assert summarize_notification(payload, target_serial="LOCK", include_structure=True) == {
        "target": "match",
        "channel_type": 4,
        "system_event_code": 10069,
        "subType": 0,
        "smart_type": 0,
        "metadata_type": None,
    }
    assert summarize_notification(payload, target_serial="LOCK") == {
        "target": "match",
        "channel_type": 4,
    }
    assert summarize_notification(payload, target_serial="OTHER", include_structure=True) == {
        "target": "other_device"
    }
    assert normalize_camera_event(payload) is None
    assert normalize_intercom_event(payload) is None
    assert normalize_intercom_call(payload) is None
    assert normalize_lock_status_event(payload) is None


@pytest.mark.parametrize(
    "meta", ["DEV=LOCK|Type=2701", "type=2701|pic=private|dev=LOCK|smartType=9"]
)
def test_international_key_lookup_is_not_mainland_positional_parsing(meta: str) -> None:
    frame = _frame(meta, code="0", subtype="7")
    ext = decode_notification(frame)["ext"]
    assert ext["device_serial"] == "LOCK"
    assert ext["system_event_code"] == 0
    assert ext["metadata_type"] == 2701
    assert ext["subType"] == 7
    assert "smart_type" not in ext
    assert (
        "device_serial" not in decode_notification(frame, profile=MAINLAND_CHANNEL99_PROFILE)["ext"]
    )
    assert (
        "metadata_type" not in decode_notification(frame, profile=MAINLAND_CHANNEL99_PROFILE)["ext"]
    )


@pytest.mark.parametrize("profile", [ANDROID_PROFILE, MAINLAND_CHANNEL99_PROFILE])
@pytest.mark.parametrize(
    "meta",
    [
        "",
        "dev",
        "type=0|dev=",
        "type=0|dev=LOCK=other",
        "type=0|dev= LOCK",
        "type=0|dev=LOCK|Dev=OTHER",
        "type=0|dev=LOCK|dev=LOCK",
        "type=0|dev=LOCK|dev",
        "type=0|notdev=LOCK",
        "type=0|dev=LOCK/1",
        "type=0|dev=" + "X" * 33,
        "type=0|dev=\uff2c\uff2f\uff23\uff2b",
        "type=0|id=LOCK|note=dev",
    ],
)
def test_missing_or_ambiguous_device_stays_private(profile: Channel99Profile, meta: str) -> None:
    frame = _frame(meta)
    payload = decode_notification(frame, profile=profile)
    ext = payload["ext"]
    assert ext == {"channel_type": "4", "raw_fields": json.loads(frame)["ext"].split(",")[1:]}
    assert summarize_notification(payload, target_serial="LOCK") == {"target": "unattributed"}
    assert summarize_notification(payload, target_serial="LOCK", include_structure=True) == {
        "target": "unattributed",
        "reason": "no_ext_serial",
        "channel_type": 4,
        "outer_serial_present": False,
        "opaque_tail_length": 14,
        "has_system_metadata": bool(meta),
        "has_dev_key": any(part.lower().startswith("dev=") for part in meta.split("|")),
        "has_smart_type_key": False,
    }


@pytest.mark.parametrize("profile", [ANDROID_PROFILE, MAINLAND_CHANNEL99_PROFILE])
@pytest.mark.parametrize("code", ["", "-1", "private", "1" * 5000, "2147483648", "\uff14"])
def test_malformed_system_type_never_attaches_a_serial(
    profile: Channel99Profile, code: str
) -> None:
    frame = _frame("type=0|dev=LOCK", code=code)
    assert decode_notification(frame, profile=profile)["ext"] == {
        "channel_type": "4",
        "raw_fields": json.loads(frame)["ext"].split(",")[1:],
    }


@pytest.mark.parametrize(
    "meta",
    [
        "type=0|dev=LOCK",
        "type=0|dev=LOCK|smartType=1|private=7",
        "type=0|dev=LOCK|pic=0|smartType=bad",
        "type=0|dev=LOCK|pic=0|smartType=1|smartType=2",
    ],
)
def test_mainland_optional_codes_never_borrow_private_values(meta: str) -> None:
    payload = decode_notification(
        _frame(meta, subtype="private"), profile=MAINLAND_CHANNEL99_PROFILE
    )
    assert payload["ext"]["device_serial"] == "LOCK"
    assert "subType" not in payload["ext"]
    assert "smart_type" not in payload["ext"]
    assert "metadata_type" not in payload["ext"]


def test_beans_view_and_json_do_not_inherit_a_csv_layout() -> None:
    frame = _frame("type=0|dev=LOCK|pic=0|smartType=1")
    ext = {"channel_type": "4", "raw_fields": json.loads(frame)["ext"].split(",")[1:]}
    assert decode_notification(frame, profile=BEANSVIEW_CHANNEL99_PROFILE)["ext"] == ext
    for value in (ext, json.dumps(ext)):
        assert decode_notification(json.dumps({"ext": value}).encode()) == {"ext": ext}


def test_redaction_limits_even_for_attributed_system_codes() -> None:
    payload = decode_notification(
        _frame("type=0|dev=LOCK|pic=0|smartType=65536", code="2147483647", subtype="65535"),
        profile=MAINLAND_CHANNEL99_PROFILE,
    )
    assert summarize_notification(payload, target_serial="LOCK", include_structure=True) == {
        "target": "match",
        "channel_type": 4,
        "system_event_code": None,
        "subType": 65535,
        "smart_type": None,
        "metadata_type": None,
    }


def test_conflicting_serial_does_not_disclose_system_codes() -> None:
    frame = _frame("type=123|dev=LOCK|private=secret|smartType=42")
    payload = decode_notification(frame, profile=MAINLAND_CHANNEL99_PROFILE)
    payload["deviceSerial"] = "OTHER"
    assert summarize_notification(payload, target_serial="LOCK", include_structure=True) == {
        "target": "unattributed",
        "reason": "conflicting_identifiers",
        "outer_serial_present": True,
        "channel_type": 4,
        "opaque_tail_length": 14,
        "has_system_metadata": True,
        "has_dev_key": True,
        "has_smart_type_key": True,
    }


@pytest.mark.parametrize("meta", ["type=9|dev=LOCK|TYPE=8", "dev=LOCK|type=private"])
def test_invalid_international_override_does_not_replace_wire_code(meta: str) -> None:
    ext = decode_notification(_frame(meta))["ext"]
    assert ext["system_event_code"] == 10069
    assert "metadata_type" not in ext


@pytest.mark.parametrize("profile", [ANDROID_PROFILE, MAINLAND_CHANNEL99_PROFILE])
def test_wrong_csv_slot_is_not_device_metadata(profile: Channel99Profile) -> None:
    raw = ",".join(["4", "10069", "time", *([""] * 10), "x|dev=LOCK", "", "x|dev=OTHER"])
    payload = decode_notification(json.dumps({"ext": raw}).encode(), profile=profile)
    assert payload["ext"] == {"channel_type": "4", "raw_fields": raw.split(",")[1:]}
