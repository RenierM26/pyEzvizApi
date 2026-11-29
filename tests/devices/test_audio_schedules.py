"""Prepared SDK wire requests for the two Android warning-sound schedule editors."""

from datetime import UTC, time
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from pyezvizapi.devices import audio_schedules as schedules
from pyezvizapi.exceptions import PyEzvizError

_OK = {"meta": {"code": 200}}
_FAIL = {"meta": {"code": 2003}}
_LEGACY = {"deviceInfos": {"supportExt": {"222": "1"}}}
_FEATURE = "/v3/iot-feature/feature/CAM123/Video/1/SoundSetting/SoundPlan"
_TIMER = "/v3/devconfig/v2/base/plan"


def test_modern_plan_uses_feature_slots_and_preserves_top_level_fields(device_requests):
    client, sent, replies = device_requests
    old = {"plan": [], "firmwareOption": {"keep": True}}
    replies.extend([{**_OK, "data": old}, {**_OK, "data": old}, _OK])
    assert schedules.get_alarm_sound_plan_enabled(client, "CAM123") is None
    slots = [
        schedules.AlarmSoundSlot(time(8, 5), time(9, 35), (1, 7)),
        schedules.AlarmSoundSlot(time(10), time(11), (5,)),
    ]
    schedules.set_alarm_sound_plan_schedule(client, "CAM123", slots)
    assert [r.method for r in sent] == ["GET", "GET", "PUT"]
    assert {urlsplit(r.url).path for r in sent} == {_FEATURE}
    action = [{"actionType": "SoundPlan", "startValue": True}]
    assert json.loads(sent[-1].body) == {
        "value": {
            "enabled": True,
            "firmwareOption": {"keep": True},
            "plan": [
                {
                    "repeatPeriod": [1, 7],
                    "startTime": "08:05:00",
                    "sustain": 90,
                    "enabled": True,
                    "action": action,
                },
                {
                    "repeatPeriod": [5],
                    "startTime": "10:00:00",
                    "sustain": 60,
                    "enabled": True,
                    "action": action,
                },
            ],
        }
    }


def test_modern_empty_schedule_is_explicit_not_legacy_mode_change(device_requests):
    client, sent, replies = device_requests
    replies.extend([{**_OK, "data": {"plan": [{"old": "slot"}], "enabled": True}}, _OK])
    schedules.set_alarm_sound_plan_schedule(client, "CAM123", [], enabled=False)
    assert json.loads(sent[-1].body) == {"value": {"plan": [], "enabled": False}}
    assert [urlsplit(r.url).path for r in sent] == [_FEATURE, _FEATURE]


@pytest.mark.parametrize(
    "data", [_FAIL, {**_OK, "data": {"timeRange": []}}, {**_OK, "data": {"plan": [0]}}]
)
def test_modern_editor_never_falls_back_if_read_fails(device_requests, data):
    client, sent, replies = device_requests
    replies.append(data)
    with pytest.raises(PyEzvizError):
        schedules.set_alarm_sound_plan_schedule(client, "CAM123", [], enabled=False)
    assert [r.method for r in sent] == ["GET"]


@pytest.mark.parametrize(
    ("slots", "message"),
    [
        ([schedules.AlarmSoundSlot(time(8), time(9), (1,))] * 5, "four"),
        ([schedules.AlarmSoundSlot(time(8, tzinfo=UTC), time(9), (1,))], "minute"),
        ([schedules.AlarmSoundSlot(time(8, 0, 1), time(9), (1,))], "minute"),
        ([schedules.AlarmSoundSlot(time(8), time(9), (0,))], "weekdays"),
        ([schedules.AlarmSoundSlot(time(8), time(9), (True,))], "weekdays"),
        ([schedules.AlarmSoundSlot(time(8), time(9), (1, 1))], "weekdays"),
        ([schedules.AlarmSoundSlot(time(8), time(9), ())], "weekdays"),
        ([schedules.AlarmSoundSlot(time(8), time(8), (1,))], "same day"),
        ([schedules.AlarmSoundSlot(time(22), time(6), (7,))], "same day"),
        (
            [
                schedules.AlarmSoundSlot(time(8), time(10), (1,)),
                schedules.AlarmSoundSlot(time(9), time(11), (1, 2)),
            ],
            "overlap",
        ),
    ],
)
def test_modern_editor_rejects_invalid_slots_before_io(device_requests, slots, message):
    client, sent, _ = device_requests
    with pytest.raises(ValueError, match=message):
        schedules.set_alarm_sound_plan_schedule(client, "CAM123", slots)
    assert not sent


def test_legacy_plan_read_save_and_activation_are_distinct_requests(device_requests):
    client, sent, replies = device_requests
    row = {
        "startTime": "22:00",
        "endTime": "n06:30",
        "week": ["1", "0"],
        "eventArg": "index:302 content:Routine & chime",
    }
    group = {"enable": 1, "timingBasicPlanVos": [row]}
    replies.extend([_OK, {**_OK, "timingPlanVos": [group]}, _OK])
    slot = schedules.LegacyAlarmSoundSlot(time(22), time(6, 30), (1, 7), 302, "Routine & chime")
    schedules.set_legacy_alarm_sound_plan(client, "CAM123", [slot], _LEGACY, channel=0)
    schedules.activate_legacy_alarm_sound_plan(client, "CAM123", _LEGACY, channel=0)
    put, get, activate = sent
    fields = {
        "deviceSerial": ["CAM123"],
        "channelNo": ["0"],
        "timingPlanType": ["7"],
        "secondDayEnable": ["true"],
    }
    assert (put.method, get.method, activate.method) == ("PUT", "GET", "PUT")
    assert urlsplit(put.url).path == _TIMER and not urlsplit(put.url).query
    assert put.headers["Content-Type"] == "application/x-www-form-urlencoded"
    form = parse_qs(put.body)
    plan_rows = json.loads(form.pop("timingPlanQos")[0])
    assert plan_rows == [row]
    assert form == {**fields, "enable": ["1"]}
    assert urlsplit(get.url).path == _TIMER
    assert parse_qs(urlsplit(get.url).query) == fields
    assert get.body is None
    assert urlsplit(activate.url).path == "/v3/devices/CAM123/alarm/sound"
    assert parse_qs(urlsplit(activate.url).query) == {
        "enable": ["1"],
        "soundType": ["4"],
        "voiceId": ["0"],
    }
    assert activate.body is None


@pytest.mark.parametrize(
    "groups",
    [
        [],
        [{"enable": 0, "timingBasicPlanVos": [{}]}],
        [{"enable": 1, "timingBasicPlanVos": []}],
        [{"enable": 1}],
        [{"enable": 1, "timingBasicPlanVos": [None]}],
        [{"enable": 1, "timingBasicPlanVos": [{}]}],
        [{}, {}],
    ],
)
def test_legacy_activation_does_not_guess_plan_state(device_requests, groups):
    client, sent, replies = device_requests
    replies.append({**_OK, "timingPlanVos": groups})
    with pytest.raises(PyEzvizError):
        schedules.activate_legacy_alarm_sound_plan(client, "CAM123", _LEGACY, channel=1)
    assert [r.method for r in sent] == ["GET"]


def test_legacy_schedule_discovery_and_overlap_guard(device_requests):
    client, sent, replies = device_requests
    slots = [
        schedules.LegacyAlarmSoundSlot(time(22), time(4), (7,), 200, "Prompt"),
        schedules.LegacyAlarmSoundSlot(time(1), time(2), (1,), 200, "Prompt"),
    ]
    with pytest.raises(ValueError, match="overlap"):
        schedules.set_legacy_alarm_sound_plan(client, "CAM123", slots, _LEGACY, channel=1)
    with pytest.raises(PyEzvizError, match="does not advertise"):
        schedules.set_legacy_alarm_sound_plan(client, "CAM123", [], {}, channel=1)
    with pytest.raises(ValueError, match="channel"):
        schedules.get_legacy_alarm_sound_plan(client, "CAM123", channel=-1)
    assert not sent
    replies.extend([{**_OK, "timingPlanVos": []}, _FAIL])
    assert schedules.get_legacy_alarm_sound_plan(client, "CAM123", channel=1) is None
    with pytest.raises(PyEzvizError, match="Could not write"):
        schedules.set_legacy_alarm_sound_plan(
            client, "CAM123", [], _LEGACY, channel=1, enabled=False
        )
