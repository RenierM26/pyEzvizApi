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


def test_work_schedule_reads_and_replaces_only_the_app_plan(device_requests):
    client, sent, replies = device_requests
    plan = {"enable": 1, "timingBasicPlanVos": [_DAY_WIRE]}
    replies.extend([{**_OK, "timingPlanVos": [plan]}, _OK, {**_OK, "timingPlanVos": []}])
    assert schedules.get_battery_work_schedule(client, "CAM123", channel=2, overnight=True) == plan
    schedules.set_battery_work_schedule(
        client, "CAM123", [_DAY, _NIGHT], _DATA, channel=2, overnight=True
    )
    assert schedules.get_battery_work_schedule(client, "CAM123", channel=2, overnight=False) is None
    assert [item.method for item in sent] == ["GET", "PUT", "GET"]
    assert {urlsplit(item.url).path for item in sent} == {"/v3/devconfig/v2/base/plan"}
    assert parse_qs(urlsplit(sent[0].url).query) == _PLAN_PARAMS
    assert parse_qs(urlsplit(sent[2].url).query) == {**_PLAN_PARAMS, "secondDayEnable": ["false"]}
    form = parse_qs(sent[1].body)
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
def test_cannot_clear_plan_when_current_mode_is_custom_or_unknown(device_requests, current_mode):
    client, sent, replies = device_requests
    replies.append({**_OK, "valueInfo": current_mode})
    with pytest.raises(PyEzvizError, match="non-Custom battery work mode first"):
        schedules.set_battery_work_schedule(client, "CAM123", [], _DATA, channel=2, overnight=True)
    (request,) = sent
    assert request.method == "GET"
    assert urlsplit(request.url).path == "/v3/devconfig/v1/keyValue/CAM123/2/op"
    assert parse_qs(urlsplit(request.url).query) == {"key": ["batteryCameraWorkMode"]}


def test_clear_plan_uses_empty_list_after_fresh_confirmation(device_requests):
    client, sent, replies = device_requests
    replies.extend([{**_OK, "valueInfo": "2"}, _OK])
    schedules.set_battery_work_schedule(client, "CAM123", [], _DATA, channel=2, overnight=True)
    assert [item.method for item in sent] == ["GET", "PUT"]
    assert parse_qs(sent[1].body) == {**_PLAN_PARAMS, "enable": ["1"], "timingPlanQos": ["[]"]}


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
def test_custom_cannot_activate_with_an_unusable_plan(device_requests, groups):
    client, sent, replies = device_requests
    replies.append({**_OK, "timingPlanVos": groups})
    with pytest.raises(PyEzvizError, match=r"valid Custom|Invalid battery work schedule"):
        schedules.activate_custom_battery_work_mode(
            client, "CAM123", _DATA, channel=2, overnight=True
        )
    assert [item.method for item in sent] == ["GET"]


def test_custom_activation_verifies_schedule_on_the_same_channel(device_requests):
    client, sent, replies = device_requests
    replies.extend(
        [{**_OK, "timingPlanVos": [{"enable": "1", "timingBasicPlanVos": [_NIGHT_WIRE]}]}, _OK]
    )
    schedules.activate_custom_battery_work_mode(client, "CAM123", _DATA, channel=2, overnight=True)
    plan, activation = sent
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
def test_custom_activate_exit_and_clear_use_the_same_channel(device_requests, channel):
    client, sent, replies = device_requests
    replies.extend(
        [
            {**_OK, "timingPlanVos": [{"enable": "1", "timingBasicPlanVos": [_NIGHT_WIRE]}]},
            _OK,
            _OK,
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
    plan, activate, change, check, clear = sent
    mode_path = f"/v3/devconfig/v1/keyValue/CAM123/{channel}/op"
    assert [urlsplit(req.url).path for req in (activate, change, check)] == [mode_path] * 3
    assert parse_qs(urlsplit(activate.url).query)["value"] == ["4"]
    assert parse_qs(urlsplit(change.url).query)["value"] == ["2"]
    assert check.method == "GET"
    assert parse_qs(urlsplit(plan.url).query)["channelNo"] == [str(channel)]
    assert parse_qs(clear.body)["channelNo"] == [str(channel)]
