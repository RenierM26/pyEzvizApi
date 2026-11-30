"""Offline wire and validation tests for the type-17 Custom work schedule."""

from datetime import UTC, time
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from pyezvizapi.constants import BatteryCameraWorkMode as Mode
from pyezvizapi.devices import battery_schedules as schedules
from pyezvizapi.devices.battery import set_battery_work_mode
from pyezvizapi.devices.battery_schedules import BatteryWorkSlot as Slot
from pyezvizapi.exceptions import PyEzvizError

_OK = {"meta": {"code": 200}}
_PAGELIST = "/v3/userdevices/v1/resources/pagelist"
_PLAN_PATH = "/v3/devconfig/v2/base/plan"
_DATA = {"deviceInfos": {"deviceSerial": "CAM123", "supportExt": {"687": "8,3,10"}}}
_DAY = Slot(time(6), time(18), (1, 7), Mode.PLUGGED_IN)
_NIGHT = Slot(time(22, 30), time(5, 45), (7,), Mode.ALWAYS_ON_VIDEO)
_DAY_WIRE = {"startTime": "06:00", "endTime": "18:00", "week": ["1", "0"], "eventArg": "mode:2"}
_NIGHT_WIRE = {"startTime": "22:30", "endTime": "n05:45", "week": ["0"], "eventArg": "mode:7"}
_PLAN_PARAMS = {
    "deviceSerial": ["CAM123"],
    "channelNo": ["2"],
    "timingPlanType": ["17"],
    "secondDayEnable": ["true"],
}


def test_work_schedule_reads_and_replaces_only_the_app_plan(device_requests, battery_profile_page):
    client, sent, replies = device_requests
    plan = {"enable": 1, "timingBasicPlanVos": [_DAY_WIRE]}
    replies.extend(
        [
            {**_OK, "timingPlanVos": [plan]},
            battery_profile_page(),
            _OK,
            {**_OK, "timingPlanVos": []},
        ]
    )
    assert schedules.get_battery_work_schedule(client, "CAM123", channel=2, overnight=True) == plan
    schedules.set_battery_work_schedule(
        client, "CAM123", [_DAY, _NIGHT], _DATA, channel=2, overnight=True
    )
    assert schedules.get_battery_work_schedule(client, "CAM123", channel=2, overnight=False) is None
    before, _, update, after = sent
    assert [(item.method, urlsplit(item.url).path) for item in sent] == [
        ("GET", _PLAN_PATH),
        ("GET", _PAGELIST),
        ("PUT", _PLAN_PATH),
        ("GET", _PLAN_PATH),
    ]
    assert parse_qs(urlsplit(before.url).query) == _PLAN_PARAMS
    assert parse_qs(urlsplit(after.url).query) == {**_PLAN_PARAMS, "secondDayEnable": ["false"]}
    form = parse_qs(update.body)
    (rows,) = form.pop("timingPlanQos")
    assert form == {**_PLAN_PARAMS, "enable": ["1"]}
    assert json.loads(rows) == [_DAY_WIRE, _NIGHT_WIRE]


@pytest.mark.parametrize(
    ("slots", "overnight", "message"),
    [
        ([_DAY] * 5, True, "at most four"),
        ([_NIGHT], False, "crosses midnight"),
        ([_DAY, Slot(time(5, 45), time(6), (7,), Mode.PLUGGED_IN)], True, "share an endpoint"),
        ([_NIGHT, Slot(time(4), time(6), (1,), Mode.PLUGGED_IN)], True, "overlap"),
        ([Slot(time(9), time(12), (1, 1), Mode.PLUGGED_IN)], False, "distinct ISO"),
        ([Slot(time(9), time(12), (True,), Mode.PLUGGED_IN)], False, "distinct ISO"),
        ([Slot(time(9), time(12), (), Mode.PLUGGED_IN)], False, "distinct ISO"),
        ([Slot(time(9), time(12), (1,), Mode.CUSTOM)], False, "advertised non-Custom"),
        ([Slot(time(9), time(12), (1,), Mode.HYBERNATE)], False, "advertised non-Custom"),
        ([Slot(time(9, tzinfo=UTC), time(12), (1,), Mode.PLUGGED_IN)], False, "minute precision"),
        ([Slot(time(9), time(9), (1,), Mode.PLUGGED_IN)], False, "range is empty"),
    ],
)
def test_invalid_slots_are_rejected_before_http(device_requests, slots, overnight, message):
    client, sent, _ = device_requests
    with pytest.raises(ValueError, match=message):
        schedules.set_battery_work_schedule(
            client, "CAM123", slots, _DATA, channel=2, overnight=overnight
        )
    assert not sent


def test_custom_requires_an_advertised_matching_camera(device_requests):
    client, sent, _ = device_requests
    with pytest.raises(ValueError, match="must match"):
        schedules.set_battery_work_schedule(
            client, "OTHER", [_DAY], _DATA, channel=2, overnight=True
        )
    with pytest.raises(PyEzvizError, match="does not advertise"):
        schedules.activate_custom_battery_work_mode(client, "CAM123", {}, channel=2, overnight=True)
    with pytest.raises(ValueError, match="channel"):
        schedules.get_battery_work_schedule(client, "CAM123", channel=True, overnight=False)
    assert not sent


@pytest.mark.parametrize("current_mode", [None, "4", "99"])
def test_cannot_clear_plan_when_current_mode_is_custom_or_unknown(
    device_requests, battery_profile_page, current_mode
):
    client, sent, replies = device_requests
    replies.extend([battery_profile_page(), {**_OK, "valueInfo": current_mode}])
    with pytest.raises(PyEzvizError, match="non-Custom battery work mode first"):
        schedules.set_battery_work_schedule(client, "CAM123", [], _DATA, channel=2, overnight=True)
    profile, request = sent
    assert profile.method == "GET" and urlsplit(profile.url).path == _PAGELIST
    assert request.method == "GET"
    assert urlsplit(request.url).path == "/v3/devconfig/v1/keyValue/CAM123/2/op"
    assert parse_qs(urlsplit(request.url).query) == {"key": ["batteryCameraWorkMode"]}


def test_clear_plan_uses_empty_list_after_fresh_confirmation(device_requests, battery_profile_page):
    client, sent, replies = device_requests
    replies.extend([battery_profile_page(), {**_OK, "valueInfo": "2"}, _OK])
    schedules.set_battery_work_schedule(client, "CAM123", [], _DATA, channel=2, overnight=True)
    assert [item.method for item in sent] == ["GET", "GET", "PUT"]
    assert parse_qs(sent[-1].body) == {**_PLAN_PARAMS, "enable": ["1"], "timingPlanQos": ["[]"]}


@pytest.mark.parametrize(
    "groups",
    [
        [],
        [{"enable": 0, "timingBasicPlanVos": [_NIGHT_WIRE]}],
        [{"enable": 1, "timingBasicPlanVos": []}],
        [{"enable": 1, "timingBasicPlanVos": [{**_NIGHT_WIRE, "eventArg": "mode:4"}]}],
        [{"enable": 1, "timingBasicPlanVos": [{**_NIGHT_WIRE, "endTime": "05:45"}]}],
        [{"enable": 1, "timingBasicPlanVos": [{**_NIGHT_WIRE, "week": ["7"]}]}],
        [{"enable": 1, "timingBasicPlanVos": [None]}],
        None,
    ],
)
def test_custom_cannot_activate_with_an_unusable_plan(
    device_requests, battery_profile_page, groups
):
    client, sent, replies = device_requests
    replies.extend([battery_profile_page(), {**_OK, "timingPlanVos": groups}])
    with pytest.raises(PyEzvizError, match=r"valid Custom|Invalid battery work schedule"):
        schedules.activate_custom_battery_work_mode(
            client, "CAM123", _DATA, channel=2, overnight=True
        )
    assert [(item.method, urlsplit(item.url).path) for item in sent] == [
        ("GET", _PAGELIST),
        ("GET", _PLAN_PATH),
    ]


def test_custom_activation_verifies_schedule_on_the_same_channel(
    device_requests, battery_profile_page
):
    client, sent, replies = device_requests
    replies.extend(
        [
            battery_profile_page(),
            {**_OK, "timingPlanVos": [{"enable": "1", "timingBasicPlanVos": [_NIGHT_WIRE]}]},
            _OK,
        ]
    )
    schedules.activate_custom_battery_work_mode(client, "CAM123", _DATA, channel=2, overnight=True)
    profile, plan, activation = sent
    assert profile.method == "GET" and urlsplit(profile.url).path == _PAGELIST
    assert plan.method == "GET"
    assert parse_qs(urlsplit(plan.url).query) == _PLAN_PARAMS
    assert activation.method == "PUT"
    assert urlsplit(activation.url).path == "/v3/devconfig/v1/keyValue/CAM123/2/op"
    assert parse_qs(urlsplit(activation.url).query) == {
        "key": ["batteryCameraWorkMode"],
        "value": ["4"],
    }
    assert activation.body is None


@pytest.mark.parametrize("channel", [0, 2])
def test_custom_activate_exit_and_clear_use_the_same_channel(
    device_requests, battery_profile_page, channel
):
    client, sent, replies = device_requests
    replies.extend(
        [
            battery_profile_page(),
            {**_OK, "timingPlanVos": [{"enable": "1", "timingBasicPlanVos": [_NIGHT_WIRE]}]},
            _OK,
            battery_profile_page(),
            _OK,
            battery_profile_page(),
            {**_OK, "valueInfo": "2"},
            _OK,
        ]
    )
    # An explicit plan channel takes precedence over a channel in the snapshot.
    inventory = {**_DATA, "channelNo": 1}
    schedules.activate_custom_battery_work_mode(
        client, "CAM123", inventory, channel=channel, overnight=True
    )
    set_battery_work_mode(client, "CAM123", Mode.PLUGGED_IN, inventory, channel=channel)
    schedules.set_battery_work_schedule(
        client, "CAM123", [], inventory, channel=channel, overnight=True
    )
    profile, plan, activate, exit_profile, change, clear_profile, check, clear = sent
    assert all(
        req.method == "GET" and urlsplit(req.url).path == _PAGELIST
        for req in (profile, exit_profile, clear_profile)
    )
    mode_path = f"/v3/devconfig/v1/keyValue/CAM123/{channel}/op"
    assert [urlsplit(req.url).path for req in (activate, change, check)] == [mode_path] * 3
    assert parse_qs(urlsplit(activate.url).query)["value"] == ["4"]
    assert parse_qs(urlsplit(change.url).query)["value"] == ["2"]
    assert check.method == "GET"
    assert parse_qs(urlsplit(plan.url).query)["channelNo"] == [str(channel)]
    assert parse_qs(clear.body)["channelNo"] == [str(channel)]


@pytest.mark.parametrize("action", ["replace", "clear", "activate"])
def test_schedule_writes_check_live_time_lapse_without_snapshot_values(
    device_requests, battery_profile_page, action
):
    client, sent, replies = device_requests
    replies.extend(
        [battery_profile_page(time_lapse=True), {**_OK, "data": {"enable": 1, "interval": 12}}]
    )
    with pytest.raises(PyEzvizError, match="Turn off time-lapse"):
        if action == "activate":
            schedules.activate_custom_battery_work_mode(
                client, "CAM123", _DATA, channel=0, overnight=True
            )
        else:
            schedules.set_battery_work_schedule(
                client,
                "CAM123",
                [_DAY] if action == "replace" else [],
                _DATA,
                channel=0,
                overnight=True,
            )
    assert [(req.method, urlsplit(req.url).path) for req in sent] == [
        ("GET", _PAGELIST),
        ("GET", "/v3/iot-feature/feature/CAM123/Video/1/BatCustomSpecial/TimeLapseMode"),
    ]
