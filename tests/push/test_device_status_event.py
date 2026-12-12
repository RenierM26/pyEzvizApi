"""Synthetic device reports; no live identifiers, keys or payloads."""

import json

import pytest

from pyezvizapi.push.notifications import (
    DeviceStatusEvent,
    decode_notification,
    normalize_defence_setting_event,
    normalize_device_status_event,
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


def test_property_is_detached_from_callback_and_redacted_in_repr() -> None:
    value = {"nested": ["private"]}
    ext = {**_ext(), "value": value, "version": "untrusted"}
    event = normalize_device_status_event({"ext": ext})
    assert event is not None
    value["nested"].clear()
    assert event.value == {"nested": ["private"]}
    for token in ("TESTCAM001", "private", "future_property", "untrusted"):
        assert token not in repr(event)


def test_invalid_optional_metadata_does_not_invalidate_property() -> None:
    ext = {**_ext(), "messageServerTime": False, "version": 1}
    event = normalize_device_status_event({"ext": ext, "pushTime": "123"})
    assert event == DeviceStatusEvent("TESTCAM001", 12, "future_property", None)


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
