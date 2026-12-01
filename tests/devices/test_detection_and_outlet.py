"""Offline wire tests for camera detection and smart outlet controls."""

from datetime import datetime
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from pyezvizapi.devices.camera import EzvizCamera
from pyezvizapi.devices.smart_plug import EzvizSmartPlug
from pyezvizapi.exceptions import PyEzvizError

_OK = {"meta": {"code": 200}}


def test_notification_interval(device_requests, monkeypatch):
    client, requests, replies = device_requests
    snapshot = {"deviceInfos": {"deviceSubCategory": "C8PF", "supportExt": {"406": 1}}}
    monkeypatch.setattr(client, "get_device_infos", lambda _: snapshot)
    camera = EzvizCamera(client, "CAM123", snapshot)
    replies.extend([{**_OK, "value": "300"}, _OK])
    assert camera.get_device_message_interval(channel=0) == 300
    camera.set_device_message_interval(7, channel=0)
    for req, method, sync in zip(requests, ("GET", "POST"), ("0", "1"), strict=True):
        assert req.method == method
        url = urlsplit(req.url)
        assert url.path == "/v3/unifiedmsg/alarm-interval"
        expected = {"deviceSerial": ["CAM123"], "channelNo": ["2"], "deviceSync": [sync]}
        if method == "POST":
            expected["interval"] = ["420"]
        assert parse_qs(url.query) == expected
        assert not req.body


def test_human_detection_uses_reported_variant_and_explicit_channel(device_requests, monkeypatch):
    client, requests, replies = device_requests
    snapshot = {"deviceInfos": {"supportExt": {"363": "3"}}}
    monkeypatch.setattr(client, "get_device_infos", lambda _: snapshot)
    camera = EzvizCamera(client, "CAM123", snapshot)
    with pytest.raises(ValueError, match="not supported"):
        camera.set_human_detection_duration(8, channel=0)
    assert not requests
    replies.extend([_OK, {**_OK, "valueInfo": "15"}])
    camera.set_human_detection_duration(15, channel=0)
    assert camera.get_human_detection_duration(channel=0) == 15
    write, read = requests
    assert write.method == "PUT"
    assert (
        urlsplit(write.url).path
        == urlsplit(read.url).path
        == ("/v3/devconfig/v1/keyValue/CAM123/0/op")
    )
    assert parse_qs(urlsplit(write.url).query) == {
        "key": ["BodyDetectTimeInterval"],
        "value": ["15"],
    }


def test_plug_schedule_countdown_and_history_wire(device_requests):
    client, requests, replies = device_requests
    plug = EzvizSmartPlug(client, "PLUG", {})
    schedules = [
        {
            "index": 0,
            "weekDay": "1,2",
            "openTime": "07:00",
            "closeTime": "07:30",
            "enable": 1,
            "openEnable": 1,
            "closeEnable": 1,
        }
    ]
    replies.extend(
        [
            _OK,
            {**_OK, "outletSchedules": schedules},
            _OK,
            {**_OK, "countDownInfo": {"time": 120000}},
            {**_OK, "data": []},
        ]
    )
    plug.replace_weekly_schedules(schedules)
    assert plug.get_weekly_schedules() == tuple(schedules)
    plug.set_countdown(2, power_on=False)
    assert plug.get_countdown() == {"time": 120000}
    assert (
        plug.get_energy_history("hour", start=datetime(2026, 12, 1), end=datetime(2026, 12, 1, 4))
        == ()
    )
    schedule, _, countdown, _, history = requests
    assert parse_qs(schedule.body)["deviceSerial"] == ["PLUG"]
    assert json.loads(parse_qs(schedule.body)["scheduleContentQos"][0]) == schedules
    assert parse_qs(countdown.body) == {"minutes": ["2"], "enable": ["0"]}
    assert parse_qs(urlsplit(countdown.url).query) == {"deviceSerial": ["PLUG"]}
    assert urlsplit(history.url).path.endswith("/hour/from/2026-12-01%2000/to/2026-12-01%2004")


def test_missing_outlet_rows_are_not_empty_schedules(device_requests):
    client, _, replies = device_requests
    replies.append(_OK)
    with pytest.raises(PyEzvizError, match="Invalid outlet"):
        EzvizSmartPlug(client, "PLUG", {}).get_weekly_schedules()


def test_lingering_uses_video_route_and_reads_rule_by_id(device_requests):
    client, requests, replies = device_requests
    camera = EzvizCamera(client, "CAM123", {})
    replies.extend(
        [
            {**_OK, "data": {"staytime": 15}},
            _OK,
            {**_OK, "data": {"ruleInfo": [{"ruleID": 9}, {"ruleID": 10, "timeThreshold": 120}]}},
        ]
    )
    camera.set_human_lingering_duration(0)
    assert camera.get_vehicle_lingering_duration() == 120
    read, write, vehicle = requests
    assert (read.method, write.method, vehicle.method) == ("GET", "PUT", "GET")
    assert urlsplit(read.url).path == urlsplit(write.url).path
    assert urlsplit(write.url).path.endswith("/Video/1/HumanDetection/LongStayTime")
    assert json.loads(write.body) == {"value": {"staytime": 0}}


def test_notification_type_preserves_fields_and_checks_active_mode(device_requests, monkeypatch):
    client, requests, replies = device_requests
    snapshot = {"supportExt": {"509": "1", "444": "3,6"}}
    monkeypatch.setattr(client, "get_device_infos", lambda _: snapshot)
    camera = EzvizCamera(client, "CAM123", snapshot)
    mode = {**_OK, "valueInfo": '{"type":5}'}
    replies.append(mode)
    with pytest.raises(PyEzvizError, match="not active"):
        camera.set_message_notification_type("humanoid", True, channel=0)
    assert [req.method for req in requests] == ["GET"]
    prior = {"pir": 0, "humanoid": 0, "face": 1, "facelist": [2], "extra": True}
    replies.extend([mode, {**_OK, "valueInfo": json.dumps(prior)}, _OK])
    camera.set_message_notification_type("pir", True, channel=0)
    write = requests[-1]
    url = urlsplit(write.url)
    query = parse_qs(url.query)
    assert write.method == "PUT"
    assert url.path.endswith("/CAM123/0/op")
    assert query["key"] == ["Message_Notify"]
    assert json.loads(query["value"][0]) == {**prior, "pir": 1}


def test_scheduled_light_toggle_preserves_overnight_window(device_requests, monkeypatch):
    client, requests, replies = device_requests
    snapshot = {"supportExt": {"384": 1}}
    monkeypatch.setattr(client, "get_device_infos", lambda _: snapshot)
    camera = EzvizCamera(client, "CAM123", snapshot)
    times = {"startTime": "22:00", "endTime": "n02:00"}
    plan = {"enable": 0, "timingPlanInfos": [{"week": "1,2", "timeVos": [times]}]}
    replies.extend([{**_OK, "timingPlanInfos": [plan]}, _OK])
    camera.set_scheduled_light_enabled(True)
    read, write = requests
    assert read.method == "GET"
    assert urlsplit(read.url).path == "/v3/devconfig/v2/plan"
    assert write.method == "PUT"
    url = urlsplit(write.url)
    assert url.path == "/v3/devconfig/v3/plan"
    query = parse_qs(url.query)
    assert json.loads(query.pop("timerDefenceQos")[0]) == [{"week": "1,2", **times}]
    assert query == {
        "deviceSerial": ["CAM123"],
        "channelNo": ["0"],
        "timingPlanType": ["11"],
        "enable": ["1"],
    }
    assert not write.body
    plan["timingPlanInfos"][0]["timeVos"].append(times)
    replies.append({**_OK, "timingPlanInfos": [plan]})
    with pytest.raises(PyEzvizError, match="round-trip"):
        camera.set_scheduled_light_enabled(True)
    assert [req.method for req in requests] == ["GET", "PUT", "GET"]
