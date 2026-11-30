"""Prepared request tests for the app-backed battery helpers."""

import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from pyezvizapi.constants import BatteryCameraWorkMode as Mode
from pyezvizapi.devices import battery
from pyezvizapi.exceptions import PyEzvizError

_OK = {"meta": {"code": 200}}
_PAGELIST = "/v3/userdevices/v1/resources/pagelist"
_TIME_LAPSE = "/v3/iot-feature/feature/CAM123/Video/1/BatCustomSpecial/TimeLapseMode"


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


@pytest.mark.parametrize(
    ("supply", "status", "charging"),
    [
        (0, 0, True),
        ("0", "1", True),
        (0, 2, False),
        (1, 0, None),
        (1, 1, True),
        (1, 2, False),
        (2, 0, True),
        (2, 1, True),
        ("2", "2", False),
        (0, 5, None),
        (2, 6, None),
        (0, None, None),
        (2, "", None),
        (2, 99, None),
        (2, True, None),
        (99, 2, None),
        (True, 1, None),
        (None, 1, None),
    ],
)
def test_charging_uses_recognized_app_supply_and_status_combinations(supply, status, charging):
    state = battery.battery_telemetry({"optionals": {"powerType": supply, "powerStatus": status}})
    assert state.charging is charging


def test_numeric_selector_is_scoped_and_keeps_custom_out_of_generic_writes(
    device_requests, battery_profile_page
):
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
    replies.extend([battery_profile_page(), _OK])
    battery.set_battery_work_mode(client, "CAM123", Mode.ALWAYS_ON_VIDEO, data)
    profile, request = sent
    assert profile.method == "GET" and urlsplit(profile.url).path == _PAGELIST
    url = urlsplit(request.url)
    assert request.method == "PUT" and request.body is None
    assert url.path == "/v3/devconfig/v1/keyValue/CAM123/2/op"
    assert parse_qs(url.query) == {"key": ["batteryCameraWorkMode"], "value": ["7"]}


@pytest.mark.parametrize(
    ("fields", "expected"),
    [({"channelNo": 0, "channel_no": 2}, 0), ({"channel_no": 0}, 0), ({}, 1)],
)
def test_numeric_selector_preserves_zero_in_inventory(
    device_requests, battery_profile_page, fields, expected
):
    client, sent, replies = device_requests
    data = {**fields, "deviceInfos": {"deviceSerial": "CAM123", "supportExt": {"687": "3"}}}
    replies.extend([battery_profile_page(), _OK])
    battery.set_battery_work_mode(client, "CAM123", Mode.PLUGGED_IN, data)
    profile, request = sent
    assert profile.method == "GET" and urlsplit(profile.url).path == _PAGELIST
    assert urlsplit(request.url).path == f"/v3/devconfig/v1/keyValue/CAM123/{expected}/op"


@pytest.mark.parametrize("channel", [True, -1, "0"])
def test_numeric_selector_rejects_invalid_explicit_channel(device_requests, channel):
    client, sent, _ = device_requests
    data = {"deviceInfos": {"deviceSerial": "CAM123", "supportExt": {"687": "3"}}}
    with pytest.raises(ValueError, match="nonnegative integer"):
        battery.set_battery_work_mode(client, "CAM123", Mode.PLUGGED_IN, data, channel=channel)
    assert not sent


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


@pytest.mark.parametrize(
    ("variant", "expected"),
    [
        (0, (4, 8, 20, 40, 60, 180, 300)),
        ("1", (666, 4, 8, 20, 40, 60, 180, 300)),
        (2, (666, 1, 2, 4, 8, 20, 40, 60, 180, 300)),
        (3, (666, 8, 20, 40, 60, 180, 300)),
    ],
)
def test_wakeup_interval_picker_variants(variant, expected):
    data = {"deviceInfos": {"supportExt": {"809": variant}}}
    assert battery.battery_wakeup_interval_options(data) == expected
    assert battery.battery_wakeup_interval_options(data, legacy_picker=True) == (
        *range(4, 60, 4),
        60,
        120,
        180,
        240,
        300,
    )


def test_wakeup_updates_only_requested_fields_using_a_fresh_read(device_requests):
    client, sent, replies = device_requests
    data = {"deviceInfos": {"deviceSerial": "CAM123", "supportExt": {"809": 2}}}
    original = {"enabled": False, "interval": 20, "audioEnable": "off", "vendor": 42}
    first = {**original, "enabled": True}
    replies.extend([{**_OK, "data": original}, _OK, {**_OK, "data": first}, _OK])
    battery.set_battery_wakeup_strategy(client, "CAM123", enabled=True, device_data=data)
    battery.set_battery_wakeup_strategy(client, "CAM123", interval=666, device_data=data)
    assert [request.method for request in sent] == ["GET", "PUT", "GET", "PUT"]
    assert {urlsplit(request.url).path for request in sent} == {
        "/v3/iot-feature/feature/CAM123/Video/1/EnergySaving/WakeupStrategyCfg",
    }
    assert json.loads(sent[1].body) == {"value": first}
    assert json.loads(sent[3].body) == {"value": {**first, "interval": 666}}


_MIC_PATH = "/v3/userdevices/v1/resources/CAM123"


def _microphone_inventory(rows: list[dict[str, Any]], *, support: str = "1") -> dict[str, Any]:
    return {
        **_OK,
        "deviceInfos": [{"deviceSerial": "CAM123", "supportExt": {"63": support}}],
        "resourceInfos": [{"deviceSerial": "CAM123", "resourceId": "R1"}],
        "SWITCH": {"CAM123": rows},
    }


def test_wakeup_aov_audio_preserves_half_on_until_explicitly_disabled(device_requests):
    client, sent, replies = device_requests
    half_on = {"enabled": True, "interval": 20, "audioEnable": "halfOn"}
    off = {**half_on, "audioEnable": "off", "interval": 40}
    mic_on = _microphone_inventory([{"type": 22, "channelNo": 0, "enable": "1"}])
    live = {**_OK, "data": half_on}
    replies.extend([live, mic_on, live, mic_on, live, _OK, {**_OK, "data": off}, mic_on, _OK])
    battery.set_battery_wakeup_strategy(client, "CAM123", audio_enabled=True)
    with pytest.raises(PyEzvizError, match="Turn off AOV audio"):
        battery.set_battery_wakeup_strategy(client, "CAM123", interval=40)
    battery.set_battery_wakeup_strategy(client, "CAM123", audio_enabled=False, interval=40)
    battery.set_battery_wakeup_strategy(client, "CAM123", audio_enabled=True)
    assert [i for i, req in enumerate(sent) if urlsplit(req.url).path == _MIC_PATH] == [1, 3, 7]
    assert [i for i, req in enumerate(sent) if req.method == "PUT"] == [5, 8]
    assert json.loads(sent[5].body) == {"value": off}
    assert json.loads(sent[8].body) == {"value": {**off, "audioEnable": "on"}}


def test_wakeup_uses_the_live_master_microphone_not_a_stale_snapshot(device_requests):
    client, sent, replies = device_requests
    stale = {
        "deviceInfos": {"deviceSerial": "CAM123", "supportExt": {"63": "1", "809": "1"}},
        "SWITCH": [{"type": 22, "channelNo": 0, "enable": True}],
    }
    mic_off = _microphone_inventory(
        [
            {"type": 22, "channelNo": 1, "enable": True},
            {"type": 22, "channelNo": 0, "enable": False},
        ]
    )
    saved = {"enabled": True, "interval": 20, "audioEnable": "halfOn"}
    replies.extend(
        [
            {**_OK, "data": saved},
            mic_off,
            _OK,
            {**_OK, "data": {**saved, "audioEnable": "off"}},
            mic_off,
        ]
    )
    battery.set_battery_wakeup_strategy(client, "CAM123", device_data=stale, interval=666)
    with pytest.raises(PyEzvizError, match="Turn on the camera microphone"):
        battery.set_battery_wakeup_strategy(client, "CAM123", device_data=stale, audio_enabled=True)
    assert [req.method for req in sent] == ["GET", "GET", "PUT", "GET", "GET"]
    assert urlsplit(sent[2].url).path.endswith("/EnergySaving/WakeupStrategyCfg")
    assert json.loads(sent[2].body) == {"value": {**saved, "interval": 666}}


@pytest.mark.parametrize("rows", [[], [{"type": 22, "channelNo": 0, "enable": 7}]])
def test_wakeup_does_not_guess_a_missing_or_malformed_master_switch(device_requests, rows):
    client, sent, replies = device_requests
    mic_unknown = _microphone_inventory(rows)
    replies.extend(
        [
            {**_OK, "data": {"enabled": True, "interval": 20, "audioEnable": "off"}},
            mic_unknown,
            {**_OK, "data": {"enabled": True, "interval": 20, "audioEnable": "on"}},
            mic_unknown,
        ]
    )
    with pytest.raises(PyEzvizError, match="Could not confirm the camera microphone"):
        battery.set_battery_wakeup_strategy(client, "CAM123", audio_enabled=True)
    with pytest.raises(PyEzvizError, match="Could not confirm the camera microphone"):
        battery.set_battery_wakeup_strategy(client, "CAM123", interval=40)
    assert [req.method for req in sent] == ["GET"] * 4


def test_wakeup_can_enable_audio_when_the_camera_reports_no_master_switch(device_requests):
    client, sent, replies = device_requests
    off = {"enabled": True, "interval": 20, "audioEnable": "off"}
    replies.extend([{**_OK, "data": off}, _microphone_inventory([], support="0"), _OK])
    battery.set_battery_wakeup_strategy(client, "CAM123", audio_enabled=True)
    assert [req.method for req in sent] == ["GET", "GET", "PUT"]
    assert json.loads(sent[-1].body) == {"value": {**off, "audioEnable": "on"}}


def test_wakeup_rejects_unknown_audio_schema_or_variant(device_requests):
    client, sent, replies = device_requests
    with pytest.raises(ValueError, match="supported picker value"):
        battery.set_battery_wakeup_strategy(client, "CAM123", interval=666)
    with pytest.raises(ValueError, match="Specify"):
        battery.set_battery_wakeup_strategy(client, "CAM123")
    assert not sent
    replies.extend([{**_OK, "data": {"enabled": True, "interval": 4}}, {**_OK, "data": None}])
    with pytest.raises(PyEzvizError, match="does not report a supported AOV"):
        battery.set_battery_wakeup_strategy(client, "CAM123", audio_enabled=True)
    with pytest.raises(PyEzvizError, match="Invalid WakeupStrategyCfg"):
        battery.get_battery_wakeup_strategy(client, "CAM123")
    assert [request.method for request in sent] == ["GET", "GET"]


def test_lapse_interval_preserves_locked_state_and_sibling_fields(device_requests):
    client, sent, replies = device_requests
    locked = {"enable": 2, "interval": 12, "vendor": True}
    replies.extend([{**_OK, "data": locked}] * 3 + [_OK])
    assert battery.get_battery_time_lapse(client, "CAM123") == locked
    with pytest.raises(PyEzvizError, match="locked"):
        battery.set_battery_time_lapse(client, "CAM123", enabled=False)
    battery.set_battery_time_lapse(client, "CAM123", interval=24)
    assert [request.method for request in sent] == ["GET", "GET", "GET", "PUT"]
    assert {urlsplit(request.url).path for request in sent} == {
        "/v3/iot-feature/feature/CAM123/Video/1/BatCustomSpecial/TimeLapseMode",
    }
    assert json.loads(sent[-1].body) == {"value": {**locked, "interval": 24}}


def test_lapse_requires_enabled_state_and_uses_numeric_toggle(device_requests):
    client, sent, replies = device_requests
    off = {"enable": 0, "interval": 12}
    enabled = {"enable": 1, "interval": 60}
    replies.extend([{**_OK, "data": off}] * 2 + [_OK, {**_OK, "data": enabled}, _OK])
    with pytest.raises(PyEzvizError, match="Enable time-lapse before"):
        battery.set_battery_time_lapse(client, "CAM123", interval=60)
    battery.set_battery_time_lapse(client, "CAM123", enabled=True, interval=60)
    battery.set_battery_time_lapse(client, "CAM123", enabled=False)
    assert [request.method for request in sent] == ["GET", "GET", "PUT", "GET", "PUT"]
    assert json.loads(sent[2].body) == {"value": enabled}
    assert json.loads(sent[4].body) == {"value": {"enable": 0, "interval": 60}}


def test_lapse_refuses_unrecognized_state_and_bad_arguments(device_requests):
    client, sent, replies = device_requests
    with pytest.raises(ValueError, match="supported picker value"):
        battery.set_battery_time_lapse(client, "CAM123", interval=13)
    with pytest.raises(ValueError, match="enabled must be"):
        battery.set_battery_time_lapse(client, "CAM123", enabled=1)  # type: ignore[arg-type]
    assert not sent
    replies.extend(
        [
            {**_OK, "data": {"enable": 3, "interval": 12}},
            {**_OK, "data": {"enable": False, "interval": 12}},
        ]
    )
    with pytest.raises(PyEzvizError, match="Unknown time-lapse state"):
        battery.set_battery_time_lapse(client, "CAM123", interval=60)
    with pytest.raises(PyEzvizError, match="Invalid TimeLapseMode"):
        battery.get_battery_time_lapse(client, "CAM123")
    assert [request.method for request in sent] == ["GET", "GET"]


@pytest.mark.parametrize("state", [1, 2])
@pytest.mark.parametrize(
    "feature_info", [{}, {"1": {"Video": {"BatCustomSpecial": {"TimeLapseMode": {"enable": 0}}}}}]
)
def test_work_mode_changes_are_blocked_by_fresh_active_time_lapse(
    device_requests, battery_profile_page, state, feature_info
):
    client, sent, replies = device_requests
    data = {
        "deviceInfos": {"supportExt": {"687": "8"}, "deviceType": "MODEL1", "version": "V1"},
        "FEATURE_INFO": feature_info,
    }
    replies.extend(
        [battery_profile_page(time_lapse=True), {**_OK, "data": {"enable": state, "interval": 12}}]
    )
    with pytest.raises(PyEzvizError, match="Turn off time-lapse"):
        battery.set_battery_work_mode(client, "CAM123", Mode.ALWAYS_ON_VIDEO, data, channel=0)
    assert [(req.method, urlsplit(req.url).path) for req in sent] == [
        ("GET", _PAGELIST),
        ("GET", _TIME_LAPSE),
    ]


@pytest.mark.parametrize("section", ["props", "actions", "events"])
def test_work_mode_accepts_live_off_and_checks_only_the_current_profile(
    device_requests, battery_profile_page, section
):
    client, sent, replies = device_requests
    page = battery_profile_page(time_lapse=True)
    key = "PV(productId=MODEL1, version=V2)"
    product = page["PRODUCTS_INFO"][key]
    domain = product["profile"]["resources"][0]["domains"][-1]
    domain[section] = domain.pop("props")
    product["profile"] = json.dumps(product["profile"])
    page["PRODUCTS_INFO"]["PV(productId=MODEL1, version=V1)"] = {"profile": {}}
    replies.extend([page, {**_OK, "data": {"enable": 0, "interval": 12}}, _OK])
    data = {"deviceInfos": {"deviceSerial": "CAM123", "supportExt": {"687": "8"}, "version": "V1"}}
    battery.set_battery_work_mode(client, "CAM123", Mode.ALWAYS_ON_VIDEO, data, channel=0)
    assert [(req.method, urlsplit(req.url).path) for req in sent] == [
        ("GET", _PAGELIST),
        ("GET", _TIME_LAPSE),
        ("PUT", "/v3/devconfig/v1/keyValue/CAM123/0/op"),
    ]


@pytest.mark.parametrize(
    "problem", ["other device", "duplicate device", "no version", "other version", "bad definition"]
)
def test_work_mode_requires_a_valid_exact_firmware_profile(
    device_requests, battery_profile_page, problem
):
    client, sent, replies = device_requests
    page = battery_profile_page()
    devices = page["deviceInfos"]
    if problem == "other device":
        devices[0]["deviceSerial"] = "OTHER"
    elif problem == "duplicate device":
        devices.append(dict(devices[0]))
    elif problem == "no version":
        devices[0].pop("version")
    elif problem == "other version":
        devices[0]["version"] = "V3"
    else:
        product = page["PRODUCTS_INFO"]["PV(productId=MODEL1, version=V2)"]
        product["profile"]["resources"][0]["domains"] = None
    replies.append(page)
    with pytest.raises(PyEzvizError, match="battery product profile"):
        battery.set_battery_work_mode(
            client, "CAM123", Mode.ALWAYS_ON_VIDEO, {"deviceInfos": {"supportExt": {"687": "8"}}}
        )
    assert [(req.method, urlsplit(req.url).path) for req in sent] == [("GET", _PAGELIST)]


def test_work_mode_does_not_write_if_live_time_lapse_cannot_be_read(
    device_requests, battery_profile_page
):
    client, sent, replies = device_requests
    replies.extend(
        [battery_profile_page(time_lapse=True), {**_OK, "data": {"enable": None, "interval": 12}}]
    )
    with pytest.raises(PyEzvizError, match="Invalid TimeLapseMode"):
        battery.set_battery_work_mode(
            client, "CAM123", Mode.ALWAYS_ON_VIDEO, {"deviceInfos": {"supportExt": {"687": "8"}}}
        )
    assert [(req.method, urlsplit(req.url).path) for req in sent] == [
        ("GET", _PAGELIST),
        ("GET", _TIME_LAPSE),
    ]


def test_peak_reads_inventory_and_does_not_infer_state_from_capability():
    data = {
        "deviceInfos": {"supportExt": {"691": "2"}},
        "SWITCH": [
            {"type": 800, "channelNo": 1, "enable": 1},
            {"type": 800, "channelNo": 0, "enable": False},
        ],
    }
    assert battery.supports_battery_peak_mode(data)
    assert battery.reported_battery_peak_mode(data) is False
    assert battery.reported_battery_peak_mode(data, channel=1) is True
    assert battery.reported_battery_peak_mode(data, channel=2) is None
    assert (
        battery.reported_battery_peak_mode({"switchStatusInfos": [{"type": 800, "enable": 2}]})
        is None
    )
    assert (
        battery.reported_battery_peak_mode({"switchStatusInfos": [{"type": 800, "enable": "1"}]})
        is True
    )
    assert not battery.supports_battery_peak_mode({"supportExt": {"691": True}})
    assert not battery.supports_battery_peak_mode({"supportExt": {"691": 0}})


def test_peak_uses_account_scope_and_never_falls_back_to_legacy_write(device_requests):
    client, sent, replies = device_requests
    data = {"deviceInfos": {"deviceSerial": "CAM123", "supportExt": {"691": 1}}}
    with pytest.raises(PyEzvizError, match="does not advertise"):
        battery.set_battery_peak_mode(client, "CAM123", {}, enabled=True)
    with pytest.raises(ValueError, match="must be bools"):
        battery.set_battery_peak_mode(client, "CAM123", data, enabled=True, shared=2)  # type: ignore[arg-type]
    assert not sent
    replies.extend([_OK, {"meta": {"code": 403}}])
    battery.set_battery_peak_mode(client, "CAM123", data, enabled=True)
    with pytest.raises(PyEzvizError, match="Could not set the switch"):
        battery.set_battery_peak_mode(client, "CAM123", data, enabled=False, shared=True)
    assert [(request.method, urlsplit(request.url).path, request.body) for request in sent] == [
        ("PUT", "/v3/devices/CAM123/0/1/800/switchStatus", None),
        ("PUT", "/v3/devices/CAM123/1/0/800/switchStatus", None),
    ]
