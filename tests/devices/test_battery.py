"""Prepared request tests for the app-backed battery helpers."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest

from pyezvizapi.constants import BatteryCameraWorkMode as Mode
from pyezvizapi.devices import battery
from pyezvizapi.exceptions import PyEzvizError

_OK = {"meta": {"code": 200}}


@pytest.mark.parametrize(
    ("support", "expected"),
    [
        ({"502": "1,2,3,4,5,10"}, [2, 5, 1, 0, 3, 4]),
        ({"687": "8,2,9,1,3,10", "502": "1"}, [7, 5, 3, 2, 4]),
        ({"687": "9"}, [1]),
        ({"687": 0, "797": "1,2"}, [2, 5]),
        ({"687": "999", "502": "1"}, []),
        ({"502": True}, []),
    ],
)
def test_work_mode_options_translate_capability_tokens(support, expected):
    data = {"deviceInfos": {"supportExt": support}, "optionals": {"batteryCameraWorkMode": 99}}
    assert [mode.value for mode in battery.battery_work_mode_options(data)] == expected
    assert battery.reported_battery_work_mode(data) is Mode.UNKNOWN


@pytest.mark.parametrize("invalid", [True, -1, 101, 1.2, None])
def test_unknown_percentage_is_not_zero(invalid):
    data = {"STATUS": {"optionals": {"powerRemaining": invalid}}}
    assert battery.battery_telemetry(data).percentage is None
    assert battery.battery_telemetry(data).charging is None


def test_reported_zero_and_charging():
    data = {
        "STATUS": {
            "optionals": '{"powerRemaining":"0","powerType":1,"powerStatus":1,"batteryCameraWorkMode":"7"}'
        }
    }
    state = battery.battery_telemetry(data)
    assert state.percentage == 0
    assert state.charging is True
    assert battery.reported_battery_work_mode(data) is Mode.ALWAYS_ON_VIDEO


def test_numeric_selector_is_scoped_and_keeps_custom_out_of_generic_writes(device_requests):
    client, sent, replies = device_requests
    data = {
        "channelNo": 2,
        "deviceInfos": {"deviceSerial": "CAM123", "supportExt": {"687": "8,10"}},
    }
    with pytest.raises(PyEzvizError, match="schedule"):
        battery.set_battery_work_mode(client, "CAM123", Mode.CUSTOM, data)
    with pytest.raises(PyEzvizError, match="does not advertise"):
        battery.set_battery_work_mode(client, "CAM123", Mode.POWER_SAVE, data)
    with pytest.raises(ValueError, match="requested device"):
        battery.set_battery_work_mode(client, "OTHER", Mode.ALWAYS_ON_VIDEO, data)
    assert not sent
    replies.append(_OK)
    battery.set_battery_work_mode(client, "CAM123", Mode.ALWAYS_ON_VIDEO, data)
    (request,) = sent
    url = urlsplit(request.url)
    assert request.method == "PUT" and request.body is None
    assert url.path == "/v3/devconfig/v1/keyValue/CAM123/2/op"
    assert parse_qs(url.query) == {"key": ["batteryCameraWorkMode"], "value": ["7"]}


def test_lock_energy_mode_uses_distinct_iot_property(device_requests):
    client, sent, replies = device_requests
    replies.extend([{**_OK, "data": {"energyMode": "normal"}}, _OK])
    assert battery.get_battery_energy_mode(client, "LOCK123") is battery.BatteryEnergyMode.STANDARD
    battery.set_battery_energy_mode(client, "LOCK123", battery.BatteryEnergyMode.SAVING)
    assert [request.method for request in sent] == ["GET", "PUT"]
    assert {urlsplit(request.url).path for request in sent} == {
        "/v3/iot-feature/feature/LOCK123/Video/1/EnergySaving/EnergyModeCfg"
    }
    assert json.loads(sent[-1].body) == {"value": {"energyMode": "super-saving"}}
    assert not battery.battery_work_mode_options(
        {"deviceCategory": "VideoLock", "supportExt": {"687": "8"}}
    )


@pytest.mark.parametrize(("global_resource", "resource"), [(False, "Video/1"), (True, "global/0")])
def test_status_is_read_at_the_selected_resource(device_requests, global_resource, resource):
    client, sent, replies = device_requests
    state = {"batteryStatus": "lowBatteryKeepAlive", "batteryTempStatus": "future-code"}
    replies.append({**_OK, "data": state})
    assert battery.get_battery_status(client, "CAM123", global_resource=global_resource) == state
    (request,) = sent
    assert request.method == "GET"
    assert (
        urlsplit(request.url).path
        == f"/v3/iot-feature/feature/CAM123/{resource}/BatteryMgr/BatteryStatus"
    )


def test_details_preserve_separate_battery_rows(device_requests):
    client, sent, replies = device_requests
    rows = [{"health": 98, "reportTime": "2026-11-29T10:00:00Z"}, {"health": 95}]
    replies.extend([{**_OK, "data": rows}, {**_OK, "data": [None]}])
    assert battery.get_battery_details(client, "CAM123") == tuple(rows)
    with pytest.raises(PyEzvizError, match="Invalid battery details"):
        battery.get_battery_details(client, "CAM123")
    assert {urlsplit(request.url).path for request in sent} == {
        "/v3/iot-feature/feature/CAM123/Video/1/PowerMgr/BatteryDetails"
    }


def test_power_saving_updates_only_requested_fields(device_requests):
    client, sent, replies = device_requests
    data = {"enabled": True, "lowPriorityPolicy": {"rsocThreshold": 10, "vendor": 1}, "other": 5}
    replies.extend([{**_OK, "data": data}, _OK])
    battery.set_advanced_power_saving(client, "CAM123", threshold=30)
    assert [request.method for request in sent] == ["GET", "PUT"]
    assert {urlsplit(request.url).path for request in sent} == {
        "/v3/iot-feature/feature/CAM123/Video/1/PowerMgr/AdvancedPowerSavingParam"
    }
    assert json.loads(sent[-1].body) == {
        "value": {**data, "lowPriorityPolicy": {"rsocThreshold": 30, "vendor": 1}}
    }


def test_power_saving_refuses_incomplete_policy(device_requests):
    client, sent, replies = device_requests
    replies.append({**_OK, "data": {"enabled": True}})
    with pytest.raises(PyEzvizError, match="reported low-battery policy"):
        battery.set_advanced_power_saving(client, "CAM123", threshold=30)
    assert [request.method for request in sent] == ["GET"]
