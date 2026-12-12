"""Pin the observed status LED push shape without live account data."""

import json

import pytest

from pyezvizapi.constants import DeviceSwitchType
from pyezvizapi.push.notifications import (
    StatusLedEvent,
    SwitchStatusEvent,
    decode_notification,
    normalize_status_led_event,
    normalize_switch_status_event,
)


def _ext(value: bool = False) -> dict[str, object]:
    return {
        "x-type": "devStatus",
        "key": "switch_3",
        "localIndex": "0",
        "deviceSerial": "TESTCAM001",
        "value": value,
    }


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("encode_ext", [False, True])
def test_normalize_decoded_led_report(enabled: bool, encode_ext: bool) -> None:
    ext = _ext(enabled)
    wire = json.dumps({"ext": json.dumps(ext) if encode_ext else ext}).encode()
    event = normalize_status_led_event(decode_notification(wire))

    assert event == StatusLedEvent("TESTCAM001", enabled)
    assert event is not None
    assert event.channel == 0


@pytest.mark.parametrize(
    ("key", "wrong"),
    [
        ("x-type", "other"),
        ("key", "switch_611"),
        ("localIndex", "1"),
        ("localIndex", 0),
        ("localIndex", False),
        ("value", 0),
        ("value", "false"),
        ("value", None),
        ("deviceSerial", "bad/serial"),
        ("deviceSerial", ""),
        ("deviceSerial", None),
    ],
)
def test_does_not_guess_report_fields(key: str, wrong: object) -> None:
    assert normalize_status_led_event({"ext": {**_ext(), key: wrong}}) is None


@pytest.mark.parametrize("key", tuple(_ext()))
def test_missing_fields_leave_state_unknown(key: str) -> None:
    ext = _ext()
    del ext[key]
    assert normalize_status_led_event({"ext": ext}) is None


def test_ack_and_alarm_are_not_led_reports() -> None:
    assert normalize_status_led_event({"code": 200, "enabled": False}) is None
    assert normalize_status_led_event({"ext": {"channel_type": 1, "status_flag": 0}}) is None
    assert normalize_status_led_event({"ext": []}) is None


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize(
    ("key", "switch"),
    [
        ("switch_1", DeviceSwitchType.ALARM_TONE),
        ("switch_10", DeviceSwitchType.INFRARED_LIGHT),
        ("switch_22", DeviceSwitchType.SOUND),
        ("switch_702", DeviceSwitchType.LOGO_WATERMARK),
    ],
)
def test_non_led_switch_reports(key: str, switch: DeviceSwitchType, enabled: bool) -> None:
    payload = {"ext": {**_ext(enabled), "key": key}}
    assert normalize_switch_status_event(payload) == SwitchStatusEvent(
        "TESTCAM001", switch, enabled
    )
    assert normalize_status_led_event(payload) is None


@pytest.mark.parametrize("key", ["switch_999", "defence_setting", ["switch_22"]])
def test_boolean_helper_requires_a_known_switch(key: object) -> None:
    assert normalize_switch_status_event({"ext": {**_ext(), "key": key}}) is None
