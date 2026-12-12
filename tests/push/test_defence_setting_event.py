"""Synthetic coverage for the verified binary defence report."""

import pytest

from pyezvizapi.push.notifications import (
    DefenceSettingEvent,
    normalize_defence_setting_event,
    normalize_switch_status_event,
)


@pytest.mark.parametrize(("status", "enabled"), [(0, False), (1, True)])
def test_binary_defence_report(status: int, enabled: bool) -> None:
    payload = _payload(status)
    assert normalize_defence_setting_event(payload) == DefenceSettingEvent("TESTCAM001", enabled)
    assert normalize_switch_status_event(payload) is None


@pytest.mark.parametrize("unknown", [32, 2, True, "1", None, {}, 1.0])
def test_unknown_status_is_not_a_binary_report(unknown: object) -> None:
    assert normalize_defence_setting_event(_payload(unknown)) is None


def _payload(status: object) -> dict[str, object]:
    return {
        "ext": {
            "x-type": "devStatus",
            "key": "defence_setting",
            "deviceSerial": "TESTCAM001",
            "localIndex": "0",
            "value": {"status": status},
        },
    }
