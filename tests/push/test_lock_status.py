"""Synthetic lock reports and shareable callback summaries, never live identifiers."""

from collections.abc import Mapping
import json

import pytest

from pyezvizapi.push import notifications as push


def _status(**changes: object) -> dict[str, object]:
    return {
        "x-type": "devStatus",
        "deviceSerial": "LOCK",
        "localIndex": "2",
        "version": "v3",
        "key": "lock_status",
        "value": {"door": 0, "lock": "4", "signal": 23, "private": "secret"},
        **changes,
    }


def _summary(payload: Mapping[str, object]) -> dict[str, str | int | bool | None]:
    return push.summarize_notification(payload, target_serial="LOCK", include_structure=True)


def test_status_structure_is_opt_in_and_never_reports_values() -> None:
    payload = {"ext": _status(), "msgId": "private-id", "pushTime": 123456789}
    assert push.summarize_notification(payload, target_serial="LOCK") == {
        "target": "match",
        "x-type": "devStatus",
    }
    assert _summary(payload) == {
        "target": "match",
        "x-type": "devStatus",
        "version": "v3",
        "has_domain": False,
        "has_local_index": True,
        "lock_status_key": True,
        "lock_feature": False,
        "value_type": "object",
        "door_type": "integer",
        "lock_type": "string",
        "signal_type": "integer",
    }
    assert _summary(payload) == _summary(
        {"ext": _status(value={"door": 1, "lock": "0", "signal": 0})}
    )
    assert _summary({"ext": _status(deviceSerial="OTHER")}) == {"target": "other_device"}


def test_unrecognized_status_fields_are_never_copied() -> None:
    ext = _status(
        version=["secret"],
        domain="secret",
        key=["secret"],
        value={"door": None, "lock": ["secret"], "secret": True},
    )
    del ext["localIndex"]
    assert _summary({"ext": ext}) == {
        "target": "match",
        "x-type": "devStatus",
        "version": "other",
        "has_domain": True,
        "has_local_index": False,
        "lock_status_key": False,
        "lock_feature": False,
        "value_type": "object",
        "door_type": "null",
        "lock_type": "array",
        "signal_type": "missing",
    }
    ext.update(version="v4", domain="DoorLockCtrl", key="DoorLockStatus", value="secret")
    report = _summary({"ext": ext})
    assert report["lock_feature"] is True
    assert report["value_type"] == "string" and "door_type" not in report
    assert "secret" not in str(report)
    del ext["value"]
    assert _summary({"ext": ext})["value_type"] == "missing"


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        ({}, "missing_ext"),
        ({"ext": None}, "invalid_ext"),
        ({"ext": {}}, "no_ext_serial"),
        ({"ext": {"deviceSerial": []}}, "empty_or_invalid"),
        ({"ext": {"device_serial": " "}}, "empty_or_invalid"),
        ({"ext": {"device_serial": "LOCK", "deviceSerial": None}}, "empty_or_invalid"),
        ({"ext": {"device_serial": "LOCK", "deviceSerial": "OTHER"}}, "conflicting_identifiers"),
        ({"ext": {"device_serial": "LOCK"}, "deviceSerial": "OTHER"}, "conflicting_identifiers"),
    ],
)
def test_unattributed_reason(payload: dict[str, object], reason: str) -> None:
    assert push.summarize_notification(payload, target_serial="LOCK") == {"target": "unattributed"}
    assert _summary(payload) == {
        "target": "unattributed",
        "reason": reason,
        "outer_serial_present": "deviceSerial" in payload,
    }


@pytest.mark.parametrize(
    ("family", "label"), [("4", 4), (14, 14), (True, "other"), (1234, "other"), ([], "other")]
)
def test_unattributed_family_never_projects_event_codes_or_opaque_data(
    family: object, label: object
) -> None:
    ext = {
        "channel_type": family,
        "raw_fields": ["private"] * 45,
        "calling_type": 1,
        "calling_status": 1,
        "calling_id": "secret",
    }
    assert _summary({"deviceSerial": "LOCK", "ext": ext}) == {
        "target": "unattributed",
        "reason": "no_ext_serial",
        "outer_serial_present": True,
        "channel_type": label,
        "opaque_tail_length": 32,
    }


def test_unattributed_json_only_projects_known_kind() -> None:
    ext = _status()
    del ext["deviceSerial"]
    expected = {"target": "unattributed", "reason": "no_ext_serial", "outer_serial_present": False}
    for kind in ("devStatus", "imEvent", "lmsEvent", "userDevEvent"):
        assert _summary({"ext": {**ext, "x-type": kind}}) == {**expected, "x-type": kind}
    assert _summary({"ext": {**ext, "x-type": ["private"]}}) == {**expected, "x-type": "other"}


@pytest.mark.parametrize("encoded", [True, False])
def test_lock_status_codes_are_independent_and_private(encoded: bool) -> None:
    ext = _status(device_serial="LOCK")
    payload = push.decode_notification(
        json.dumps({"ext": json.dumps(ext) if encoded else ext}).encode()
    )
    event = push.normalize_lock_status_event(payload)
    assert event == push.LockStatusEvent("LOCK", 2, door=0, lock=4, signal=23)
    assert event is not None
    assert repr(event) == "LockStatusEvent(channel=2)"
    report = push.normalize_device_status_event(payload)
    assert report is not None and report.value == ext["value"]
    ext["value"] = {"signal": "0"}
    assert push.normalize_lock_status_event({"ext": ext}) == push.LockStatusEvent(
        "LOCK", 2, signal=0
    )


@pytest.mark.parametrize(
    "bad",
    [
        True,
        False,
        None,
        -1,
        1.0,
        [],
        {},
        " 1",
        "+1",
        "\uff11",
        pytest.param("1" * 5000, id="oversized"),
        2**31,
    ],
)
def test_bad_member_is_not_zero_or_a_reason_to_drop_other_members(bad: object) -> None:
    assert push.normalize_lock_status_event({"ext": _status(value={"door": bad})}) is None
    assert push.normalize_lock_status_event({"ext": _status(value={"door": bad, "lock": 0})}) == (
        push.LockStatusEvent("LOCK", 2, lock=0)
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"version": "v4", "domain": "DoorLockCtrl", "key": "DoorLockStatus"},
        {"version": "v4"},
        {"version": None},
        {"domain": "Other"},
        {"domain": "DoorMagnetic", "key": "DoorStatus"},
        {"value": "private"},
        {"value": {"private": 1}},
        {"localIndex": 0},
        {"device_serial": "OTHER"},
        {"x-type": "other"},
    ],
)
def test_other_properties_are_not_lock_status(changes: dict[str, object]) -> None:
    assert push.normalize_lock_status_event({"ext": _status(**changes)}) is None


def test_no_lock_inference_without_version_or_consistent_identity() -> None:
    ext = _status()
    ambiguous = {"ext": ext, "deviceSerial": "OTHER"}
    assert push.normalize_device_status_event(ambiguous) is None
    assert push.normalize_lock_status_event(ambiguous) is None
    del ext["version"]
    assert push.normalize_lock_status_event({"ext": ext}) is None


def test_encoded_lock_value_preserves_raw_status_and_only_summarizes_types() -> None:
    value = '  {"door":"0","signal":7,"private":"do not share"}'
    payload = {"ext": _status(value=value)}
    assert push.normalize_lock_status_event(payload) == push.LockStatusEvent(
        "LOCK", 2, door=0, signal=7
    )
    generic = push.normalize_device_status_event(payload)
    assert generic is not None and generic.value == value
    assert payload == {"ext": _status(value=value)}
    assert _summary(payload) == {
        **_summary({"ext": _status(value={"door": "0", "signal": 7})}),
        "value_type": "string",
    }
    assert _summary({"ext": _status(value=value, deviceSerial="OTHER")}) == {
        "target": "other_device"
    }
    ambiguous = {**payload, "deviceSerial": "OTHER"}
    assert _summary(ambiguous)["reason"] == "conflicting_identifiers"
    assert "door_type" not in _summary(ambiguous)
    assert push.normalize_lock_status_event(ambiguous) is None


@pytest.mark.parametrize(
    "value",
    [
        '{"door":0',
        '{"door":1,"door":0}',
        '{"door":0} trailing',
        '[{"door":1}]',
        json.dumps('{"door":0}'),
        '{"lock":true,"signal":null}',
        '{"door":0,"signal":NaN}',
        pytest.param('{"door":' + "[" * 2000 + "0" + "]" * 2000 + "}", id="deep"),
        pytest.param('{"door":0}' + " " * 65536, id="oversized-object"),
    ],
)
def test_invalid_encoded_lock_value_does_not_produce_an_event(value: str) -> None:
    payload = {"ext": _status(value=value)}
    assert push.normalize_lock_status_event(payload) is None
    assert _summary(payload)["value_type"] == "string"


@pytest.mark.parametrize(
    "changes",
    [{"version": "v4"}, {"domain": "Other"}, {"key": "other"}, {"version": None}],
)
def test_status_string_is_not_inspected_outside_v3_lock_status(
    changes: dict[str, str | None],
) -> None:
    payload = {"ext": _status(value='{"door":0}', **changes)}
    assert push.normalize_lock_status_event(payload) is None
    assert "door_type" not in _summary(payload)
