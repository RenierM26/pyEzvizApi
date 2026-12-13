"""Synthetic device reports; no live identifiers, keys or payloads."""

import json
import sys

import pytest

from pyezvizapi.constants import DeviceSwitchType
from pyezvizapi.push.notifications import (
    DeviceStatusEvent,
    SwitchStatusEvent,
    decode_notification,
    normalize_defence_setting_event,
    normalize_device_status_event,
    normalize_status_led_event,
    normalize_switch_status_event,
)


def _ext() -> dict[str, object]:
    return {
        "x-type": "devStatus",
        "deviceSerial": "TESTCAM001",
        "localIndex": "12",
        "key": "future_property",
        "value": None,
    }


@pytest.mark.parametrize("encoded", [False, True])
@pytest.mark.parametrize("value", [None, False, 0, 1.5, "0", [], {"status": 0, "nested": [True]}])
def test_unknown_property_preserves_wire_types(value: object, encoded: bool) -> None:
    ext = {**_ext(), "value": value, "messageServerTime": 123, "version": "v2"}
    raw = json.dumps({"pushTime": 456, "ext": json.dumps(ext) if encoded else ext}).encode()
    decoded = decode_notification(raw)
    event = normalize_device_status_event(decoded)

    assert event == DeviceStatusEvent("TESTCAM001", 12, "future_property", value, 123, 456, "v2")
    assert event is not None
    assert type(event.value) is type(value)
    assert normalize_switch_status_event(decoded) is None
    assert normalize_defence_setting_event(decoded) is None


@pytest.mark.parametrize("encoded", [False, True])
def test_v4_feature_identity_and_timestamps(encoded: bool) -> None:
    ext = {
        **_ext(),
        "version": "v4",
        "domain": "BatteryMgr",
        "key": "BatteryStatus",
        "value": {"example": 17},
        "timestamp": 123,
        "messageServerTime": 456,
    }

    def report(**changes: object) -> DeviceStatusEvent:
        fields = {**ext, **changes}
        raw = json.dumps({"pushTime": 789, "ext": json.dumps(fields) if encoded else fields})
        event = normalize_device_status_event(decode_notification(raw.encode()))
        assert event is not None
        return event

    event = report()
    assert event.property_id == ("TESTCAM001", 12, "BatteryMgr", "BatteryStatus")
    assert event.domain == "BatteryMgr"
    assert (event.timestamp, event.message_server_time, event.push_time) == (123, 456, 789)
    assert event.value == {"example": 17}
    other = report(domain="OtherDomain")
    assert event != other
    assert event.property_id != other.property_id
    updated = report(timestamp=0)
    assert updated.timestamp == 0
    assert event != updated
    assert event.property_id == updated.property_id


@pytest.mark.parametrize("version", [None, "v3", "v4"])
def test_unqualified_switch_keeps_legacy_identity(version: str | None) -> None:
    ext = {**_ext(), "version": version, "key": "switch_3", "value": True}
    event = normalize_device_status_event({"ext": ext})
    assert event is not None
    assert event.property_id == ("TESTCAM001", 12, None, "switch_3")
    assert event.switch_type is DeviceSwitchType.LIGHT


@pytest.mark.parametrize(("key", "value"), [("switch_3", True), ("defence_setting", {"status": 1})])
def test_qualified_properties_are_not_legacy_controls(key: str, value: object) -> None:
    ext = {**_ext(), "localIndex": "0", "domain": "OtherDomain", "key": key, "value": value}
    payload = {"ext": ext}
    event = normalize_device_status_event(payload)
    assert event is not None and event.domain == "OtherDomain"
    assert event.switch_id is None
    assert event.switch_type is None
    assert normalize_switch_status_event(payload) is None
    assert normalize_status_led_event(payload) is None
    assert normalize_defence_setting_event(payload) is None


def test_property_is_detached_from_callback_and_redacted_in_repr() -> None:
    value = {"nested": ["private"]}
    ext = {**_ext(), "value": value, "version": "untrusted", "domain": "sensitive"}
    event = normalize_device_status_event({"ext": ext})
    assert event is not None
    value["nested"].clear()
    assert event.value == {"nested": ["private"]}
    for token in ("TESTCAM001", "private", "future_property", "untrusted", "sensitive"):
        assert token not in repr(event)


@pytest.mark.parametrize("timestamp", [False, True, 1.0, "123", None])
def test_invalid_optional_metadata_does_not_invalidate_property(timestamp: object) -> None:
    ext = {**_ext(), "messageServerTime": False, "version": 1, "timestamp": timestamp}
    event = normalize_device_status_event({"ext": ext, "pushTime": "123"})
    assert event == DeviceStatusEvent("TESTCAM001", 12, "future_property", None)


@pytest.mark.parametrize("domain", [42, [], "", "  ", None])
@pytest.mark.parametrize(("key", "value"), [("switch_3", True), ("defence_setting", {"status": 1})])
def test_invalid_domain_cannot_turn_a_feature_into_a_legacy_control(
    domain: object, key: str, value: object
) -> None:
    ext = {
        **_ext(),
        "localIndex": "0",
        "version": "v4",
        "domain": domain,
        "key": key,
        "value": value,
    }
    payload = {"ext": ext}
    assert normalize_device_status_event(payload) is None
    assert normalize_switch_status_event(payload) is None
    assert normalize_status_led_event(payload) is None
    assert normalize_defence_setting_event(payload) is None


def test_matching_serial_alias_does_not_change_property_identity() -> None:
    ext = _ext()
    expected = normalize_device_status_event({"ext": ext})
    assert expected is not None
    ext["device_serial"] = ext["deviceSerial"]
    assert normalize_device_status_event({"ext": ext}) == expected


def test_uncopyable_nested_property_is_skipped() -> None:
    # The JSON decoder can handle nesting beyond the recursive copy limit.
    value: object = None
    for _ in range(sys.getrecursionlimit()):
        value = [value]
    payload = {"ext": {**_ext(), "value": value}}
    assert normalize_device_status_event(payload) is None
    assert normalize_switch_status_event(payload) is None


def test_typed_event_reprs_omit_serials() -> None:
    ext = {**_ext(), "localIndex": "0", "key": "switch_3", "value": True}
    defence = {**ext, "key": "defence_setting", "value": {"status": 1}}
    for event in (
        normalize_switch_status_event({"ext": ext}),
        normalize_status_led_event({"ext": ext}),
        normalize_defence_setting_event({"ext": defence}),
    ):
        assert event is not None
        assert "TESTCAM001" not in repr(event)


@pytest.mark.parametrize("field", tuple(_ext()))
def test_missing_field_is_not_a_report(field: str) -> None:
    ext = _ext()
    del ext[field]
    assert normalize_device_status_event({"ext": ext}) is None


@pytest.mark.parametrize(
    ("field", "bad"),
    [
        ("deviceSerial", "bad/serial"),
        ("deviceSerial", "a" * 33),
        ("key", ["switch_3"]),
        ("key", ""),
        ("key", "  "),
        ("localIndex", False),
        ("localIndex", 0),
        ("localIndex", "00"),
        ("localIndex", "-1"),
        ("localIndex", " 0"),
        ("localIndex", "\uff10"),
        ("localIndex", "1" * 5000),
        ("x-type", "other"),
    ],
)
def test_invalid_property_is_not_a_report(field: str, bad: object) -> None:
    assert normalize_device_status_event({"ext": {**_ext(), field: bad}}) is None


@pytest.mark.parametrize("ext", [None, [], {"channel_type": 1}, {"channel_type": 14}])
def test_non_status_notifications_are_not_properties(ext: object) -> None:
    assert normalize_device_status_event({"ext": ext}) is None


@pytest.mark.parametrize("switch", list(DeviceSwitchType))
def test_switch_id_resolution_is_independent_of_live_delivery(switch: DeviceSwitchType) -> None:
    """Synthetic enum coverage, not evidence that a model sends these reports."""
    payload = {"ext": {**_ext(), "key": f"switch_{switch.value}", "value": False}}
    event = normalize_device_status_event(payload)
    assert event is not None
    assert event.switch_id == switch.value
    assert event.switch_type is switch
    assert normalize_switch_status_event(payload) == SwitchStatusEvent(
        "TESTCAM001", switch, False, channel=12
    )
    assert normalize_status_led_event(payload) is None
    assert normalize_defence_setting_event(payload) is None


@pytest.mark.parametrize("value", [False, 0, "1", None, {"nested": [1, False]}])
def test_unknown_switch_retains_id_channel_and_original_value(value: object) -> None:
    payload = {"ext": {**_ext(), "key": "switch_98765", "value": value}}
    event = normalize_device_status_event(payload)
    assert event is not None
    assert event.switch_id == 98765
    assert event.switch_type is None
    assert event.channel == 12
    assert event.value == value
    assert type(event.value) is type(value)
    assert normalize_switch_status_event(payload) is None


@pytest.mark.parametrize("value", [None, 0, 1, 2, 1.0, "true", [], {"status": 1}])
def test_non_boolean_switch_is_not_an_on_off_report(value: object) -> None:
    payload = {"ext": {**_ext(), "key": "switch_451", "value": value}}
    event = normalize_device_status_event(payload)
    assert event is not None
    assert event.switch_type is DeviceSwitchType.DETECTION_TYPE
    assert event.value == value
    assert type(event.value) is type(value)
    assert normalize_switch_status_event(payload) is None
    assert normalize_defence_setting_event(payload) is None


@pytest.mark.parametrize(
    "key",
    [
        "defence_setting",
        "SWITCH_3",
        "switch_",
        "switch_0",
        "switch_03",
        "switch_-3",
        "switch_+3",
        "switch_3.0",
        "switch_\uff13",
        " switch_3",
        "switch_3\n",
        "switch_3_more",
        "switch_1_2",
        pytest.param("switch_" + "1" * 5000, id="oversized"),
    ],
)
def test_other_keys_remain_generic_properties(key: str) -> None:
    payload = {"ext": {**_ext(), "localIndex": "0", "key": key, "value": True}}
    event = normalize_device_status_event(payload)
    assert event is not None and event.key == key
    assert event.switch_id is None
    assert event.switch_type is None
    assert normalize_switch_status_event(payload) is None
    assert normalize_status_led_event(payload) is None
