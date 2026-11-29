"""Prepared wire contracts for audio settings traced in Android 7.6.9.1104."""

import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from pyezvizapi.devices import audio, intercom
from pyezvizapi.exceptions import PyEzvizError

_OK = {"meta": {"code": 200}}
_FAIL = {"meta": {"code": 2000, "message": "device rejected request"}}
_VOLUME_PATH = "/v3/iot-feature/feature/CAM123/Video/1/SoundSetting/VolumeCfgList"


@pytest.mark.parametrize(
    ("key", "setter", "field", "current", "value"),
    [
        ("ChimeMusic", audio.set_alarm_volume, "volume", 3, 6),
        ("CustomVoice_Volume", audio.set_alarm_voice_volume, "volume", 20, 42),
        ("CustomVoice_Volume", audio.set_microphone_volume, "microphone_volume", 50, 75),
    ],
)
def test_audio_key_value_setters_use_query(device_requests, key, setter, field, current, value):
    client, sent, replies = device_requests
    config = {field: current, "opaque": {"sibling": "a & b"}}
    inventory = {
        "device_category": "DBScreen",
        "channelNo": 2,
        "supportExt": {"185": "1", "203": "1"},
        "STATUS": {"optionals": {key: json.dumps(config)}},
    }
    replies.append(_OK)
    assert setter(client, "CAM123", value, inventory) == _OK
    assert len(sent) == 1
    request = sent[0]
    url = urlsplit(request.url)
    assert request.method == "PUT"
    assert url.path == "/v3/devconfig/v1/keyValue/CAM123/2/op"
    assert request.body is None
    fields = parse_qs(url.query)
    assert fields["key"] == [key]
    assert json.loads(fields["value"][0]) == {**config, field: value}


def test_intercom_chime_uses_key_value_query(device_requests):
    client, sent, replies = device_requests
    replies.append(_OK)
    original = {"doorbell": 1, "pir_enable": 1, "doorbell_enable": 1, "volume": 3}
    data = {
        "device_category": "DBScreen",
        "channelNo": 2,
        "STATUS": {"optionals": {"ChimeMusic": original}},
    }

    assert intercom.set_intercom_chime(client, "CAM-INTERCOM", "doorbell_enable", False, data)
    (request,) = sent
    assert request.body is None
    assert urlsplit(request.url).path == "/v3/devconfig/v1/keyValue/CAM-INTERCOM/2/op"
    params = parse_qs(urlsplit(request.url).query)
    assert params["key"] == ["ChimeMusic"]
    assert json.loads(params["value"][0]) == {**original, "doorbell_enable": 0}
    assert original["doorbell_enable"] == 1


def test_wired_chime_reads_and_writes_selected_channel(device_requests):
    client, sent, replies = device_requests
    response = {**_OK, "type": 2, "duration": 7}
    replies.extend([response, _OK])

    assert client.get_device_chime_info("CAM123", 2) == response
    assert client.set_device_chime_info("CAM123", 2, sound_type=2, duration=8) == _OK
    get, post = sent
    assert (get.method, post.method) == ("GET", "POST")
    for request in (get, post):
        assert urlsplit(request.url).path == "/v3/alarms/device/chime/CAM123/2"
        assert urlsplit(request.url).query == ""
    assert post.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert parse_qs(post.body) == {
        "deviceSerial": ["CAM123"],
        "deviceChannel": ["2"],
        "type": ["2"],
        "duration": ["8"],
    }


@pytest.mark.parametrize("sound_type", [4, 5, 6])
def test_legacy_alarm_sound_does_not_write_plan_or_unknown_modes(device_requests, sound_type):
    client, sent, _ = device_requests

    with pytest.raises(PyEzvizError, match="Invalid sound_type"):
        client.alarm_sound("CAM123", sound_type)

    assert not sent


def test_audition_action_uses_query(device_requests):
    client, sent, replies = device_requests
    replies.append(_OK)
    payload = {"index": 300, "volume": 45}
    assert client.audition_request("CAM123", 2, "audition", json.dumps(payload)) == _OK

    (request,) = sent
    url = urlsplit(request.url)
    assert request.method == "POST"
    assert url.path == "/v3/devconfig/op"
    assert not request.body
    params = parse_qs(url.query)
    assert {k: v for k, v in params.items() if k != "data"} == {
        "request": ["audition"],
        "deviceSerial": ["CAM123"],
        "channelNo": ["2"],
    }
    assert json.loads(params["data"][0]) == payload


@pytest.mark.parametrize(
    "mode", [audio.DoorbellTalkMode.INTERCOM, audio.DoorbellTalkMode.VOICE_CALL]
)
def test_doorbell_talk_mode_wire(device_requests, mode: audio.DoorbellTalkMode):
    client, sent, replies = device_requests
    replies.append(_OK)
    inventory = {
        "channelNo": 2,
        "supportExt": {"170": "1"},
        "STATUS": {"optionals": {"talkMode": json.dumps({"mode": str(int(mode))})}},
    }
    assert audio.reported_doorbell_talk_mode(inventory) is mode
    audio.set_doorbell_talk_mode(client, "CAM123", mode, inventory)

    (request,) = sent
    url = urlsplit(request.url)
    assert request.method == "PUT"
    assert url.path == "/v3/devconfig/v1/keyValue/CAM123/2/op"
    assert request.body is None
    assert parse_qs(url.query) == {"key": ["talkMode"], "value": [f'{{"mode":{int(mode)}}}']}


def test_doorbell_talk_mode_does_not_guess_or_write_without_capability(device_requests):
    client, sent, _ = device_requests
    data = {"STATUS": {"optionals": {"talkMode": {"mode": False}}}}
    assert audio.reported_doorbell_talk_mode(data) is None
    with pytest.raises(PyEzvizError, match="does not advertise"):
        audio.set_doorbell_talk_mode(client, "CAM123", audio.DoorbellTalkMode.INTERCOM, data)
    with pytest.raises(ValueError, match="DoorbellTalkMode"):
        audio.set_doorbell_talk_mode(client, "CAM123", True, data)  # type: ignore[arg-type]
    assert not sent


@pytest.mark.parametrize(
    ("target", "new"),
    [(audio.SpeakerVolumeTarget.INTERCOM, 100), (audio.SpeakerVolumeTarget.RF_CHIME, 0)],
)
def test_speaker_volume_updates_only_selected_entry(device_requests, target, new):
    client, sent, replies = device_requests
    rows = [
        {"bSupport": True, "audioType": "talk", "volume": 45, "extras": {"opaque": 1}},
        {"bSupport": True, "audioType": "CH2", "volume": 1},
        {"bSupport": False, "audioType": "unknown", "vendorFlag": 4},
    ]
    expected = [dict(row, volume=new) if row["audioType"] == target.value else row for row in rows]
    replies.extend([{**_OK, "data": rows}, {**_OK, "data": rows}, _OK])

    assert audio.get_speaker_volume(client, "CAM123", target) == (
        45 if target.value == "talk" else 1
    )
    audio.set_speaker_volume(client, "CAM123", target, new)
    assert [request.method for request in sent] == ["GET", "GET", "PUT"]
    assert {urlsplit(request.url).path for request in sent} == {_VOLUME_PATH}
    assert json.loads(sent[-1].body) == {"value": expected}


@pytest.mark.parametrize("rf_supported", [True, False])
def test_combined_speaker_read_uses_one_request(device_requests, rf_supported):
    client, sent, replies = device_requests
    replies.append(
        {
            **_OK,
            "data": [
                {"audioType": "talk", "volume": 45, "bSupport": True},
                {"audioType": "CH2", "volume": 0, "bSupport": rf_supported},
            ],
        }
    )
    assert audio.get_speaker_volumes(client, "CAM123") == {
        audio.SpeakerVolumeTarget.INTERCOM: 45,
        audio.SpeakerVolumeTarget.RF_CHIME: 0 if rf_supported else None,
    }
    assert [request.method for request in sent] == ["GET"]


@pytest.mark.parametrize(("current", "methods"), [(1, ["GET"]), (True, ["GET", "PUT"])])
def test_speaker_write_skips_only_matching_valid_values(device_requests, current, methods):
    client, sent, replies = device_requests
    replies.extend(
        [{**_OK, "data": [{"audioType": "CH2", "volume": current, "bSupport": True}]}, _OK]
    )
    audio.set_speaker_volume(client, "CAM123", audio.SpeakerVolumeTarget.RF_CHIME, 1)
    assert [request.method for request in sent] == methods


@pytest.mark.parametrize("value", [True, 0, 101, 32.5, "20"])
def test_invalid_intercom_volume_does_not_send_requests(device_requests, value):
    client, sent, _ = device_requests
    with pytest.raises(ValueError, match="Invalid volume"):
        audio.set_speaker_volume(client, "CAM123", audio.SpeakerVolumeTarget.INTERCOM, value)
    assert not sent


@pytest.mark.parametrize(
    "rows",
    [[], [{"audioType": "talk", "bSupport": False}], [{"audioType": "talk", "bSupport": 1}]],
)
def test_unadvertised_volume_never_overwrites_list(device_requests, rows):
    client, sent, replies = device_requests
    target = audio.SpeakerVolumeTarget.INTERCOM
    replies.extend([{**_OK, "data": rows}, {**_OK, "data": rows}])

    assert audio.get_speaker_volume(client, "CAM123", target) is None
    with pytest.raises(PyEzvizError, match="does not advertise"):
        audio.set_speaker_volume(client, "CAM123", target, 10)
    assert [request.method for request in sent] == ["GET", "GET"]


@pytest.mark.parametrize(
    "response",
    [
        _FAIL,
        {**_OK, "data": {"volume": 22}},
        {**_OK, "data": [{"audioType": "talk", "bSupport": True}] * 2},
        {**_OK, "data": [None, {"audioType": "talk", "bSupport": True}]},
    ],
)
def test_invalid_speaker_list_does_not_fall_back_to_write(device_requests, response):
    client, sent, replies = device_requests
    replies.append(response)
    with pytest.raises(PyEzvizError):
        audio.set_speaker_volume(client, "CAM123", audio.SpeakerVolumeTarget.INTERCOM, 10)
    assert [request.method for request in sent] == ["GET"]


def test_speaker_write_failure_propagates_without_another_route(device_requests):
    client, sent, replies = device_requests
    replies.extend([{**_OK, "data": [{"audioType": "talk", "bSupport": True}]}, _FAIL])

    with pytest.raises(PyEzvizError, match="Could not set IoT feature"):
        audio.set_speaker_volume(client, "CAM123", audio.SpeakerVolumeTarget.INTERCOM, 50)
    assert [request.method for request in sent] == ["GET", "PUT"]
    assert {urlsplit(request.url).path for request in sent} == {_VOLUME_PATH}


def test_alarm_sound_choices_are_independent_of_reported_state(device_requests):
    client, sent, replies = device_requests
    mode = audio.SoundMode
    snapshot = {
        "STATUS": {"alarmSoundMode": 5},
        "deviceInfos": {"supportExt": {"7": "1", "244": "1"}, "deviceCategory": "DBScreen"},
    }
    assert audio.reported_alarm_sound_mode(snapshot) is mode.UNKNOWN
    assert audio.alarm_sound_options(snapshot) == (mode.SOFT, mode.SILENT)
    for value in (mode.UNKNOWN, mode.CUSTOM, mode.PLAN, mode.INTENSE):
        with pytest.raises(PyEzvizError, match="does not advertise"):
            audio.set_alarm_sound_mode(client, "CAM123", value, snapshot)
    assert not sent
    replies.append(_OK)
    audio.set_alarm_sound_mode(client, "CAM123", mode.SOFT, snapshot)
    (request,) = sent
    assert request.method == "PUT"
    assert urlsplit(request.url).path == "/v3/devices/CAM123/alarm/sound"
    assert parse_qs(request.body) == {
        "enable": ["1"],
        "soundType": ["0"],
        "voiceId": ["0"],
        "deviceSerial": ["CAM123"],
    }


@pytest.mark.parametrize(
    ("snapshot", "warning"),
    [
        ({"supportExt": {"7": 1}}, True),
        ({"supportExt": {"7": 1}, "device_sub_category": "HP8"}, False),
        ({"supportExt": {"7": 1, "244": 1}, "device_sub_category": "HPD7"}, False),
        ({"supportExt": {"7": 1, "244": 1}, "device_sub_category": "HP5"}, True),
    ],
)
def test_warning_tone_exclusions_follow_android(snapshot, warning):
    assert (audio.SoundMode.INTENSE in audio.alarm_sound_options(snapshot)) is warning


@pytest.mark.parametrize("flag", [None, 0, True, "0", "invalid"])
def test_alarm_sound_choices_require_warning_support(flag):
    assert audio.alarm_sound_options({"supportExt": {"7": flag, " talk": "1"}}) == ()


def test_warning_schedule_toggle_preserves_slots_and_fields(device_requests):
    client, sent, replies = device_requests
    plan = {
        "enabled": False,
        "plan": [
            {
                "repeatPeriod": [1, 3],
                "startTime": "08:00:00",
                "sustain": 600,
                "enabled": True,
                "action": [{"actionType": "SoundPlan", "startValue": True}],
            }
        ],
        "unrecognized": {"keep": True},
    }
    replies.extend([{**_OK, "data": plan}, {**_OK, "data": plan}, _OK])
    assert audio.get_alarm_sound_plan_enabled(client, "CAM123") is False
    audio.set_alarm_sound_plan_enabled(client, "CAM123", True)
    assert [request.method for request in sent] == ["GET", "GET", "PUT"]
    assert {urlsplit(r.url).path for r in sent} == {
        "/v3/iot-feature/feature/CAM123/Video/1/SoundSetting/SoundPlan"
    }
    assert json.loads(sent[-1].body) == {"value": {**plan, "enabled": True}}
    assert plan["enabled"] is False


@pytest.mark.parametrize(
    "data", [{"enabled": False, "plan": []}, {"enabled": False, "timeRange": []}, {}]
)
def test_warning_schedule_does_not_write_empty_or_invalid_plan(device_requests, data):
    client, sent, replies = device_requests
    replies.append({**_OK, "data": data})
    with pytest.raises(PyEzvizError):
        audio.set_alarm_sound_plan_enabled(client, "CAM123", True)
    assert [r.method for r in sent] == ["GET"]


def _siren_inventory(serial, config):
    return {
        **_OK,
        "deviceInfos": [{"deviceSerial": serial, "supportExt": {"436": "1"}}],
        "resourceInfos": [{"deviceSerial": serial, "resourceId": f"{serial}:1"}],
        "STATUS": {serial: {"optionals": {"alarm_whistle_info": config}}},
    }


def test_base_station_siren_preserves_linked_cameras(device_requests):
    client, sent, replies = device_requests
    config = {"enable": 0, "duration": 15, "relation": [{"dev_serial": "LINKED"}]}
    snapshot = {"supportExt": {"436": "1"}, "STATUS": {"optionals": {"alarm_whistle_info": config}}}
    replies.extend([_siren_inventory("CAM123", config), _OK])
    audio.set_base_station_siren(client, "CAM123", snapshot, enabled=True, duration=20)
    read, request = sent
    assert read.method == "GET"
    assert urlsplit(read.url).path == "/v3/userdevices/v1/resources/CAM123"
    assert request.method == "PUT"
    params = parse_qs(urlsplit(request.url).query)
    assert params["key"] == ["alarm_whistle_info"]
    assert json.loads(params["value"][0]) == {**config, "enable": 1, "duration": 20}
    assert config["enable"] == 0


@pytest.mark.parametrize("config", [{}, {"enable": 1}, {"enable": 1, "duration": 15}])
def test_siren_refuses_to_invent_missing_configuration(device_requests, config):
    client, sent, replies = device_requests
    replies.append(_siren_inventory("CAM123", config))
    with pytest.raises(PyEzvizError, match="Missing or invalid"):
        audio.set_base_station_siren(client, "CAM123", {"supportExt": {"436": 1}}, enabled=True)
    assert [request.method for request in sent] == ["GET"]


_SIREN_RESOURCES: list[dict[str, Any]] = [
    {"deviceSerial": "CHILD-A", "superDeviceSerial": "BASE123", "localIndex": "1"},
    {"deviceSerial": "CHILD-A", "globalState": 1, "localIndex": "INDEX-A", "resourceName": "A"},
    {"deviceSerial": "CHILD-B", "superDeviceSerial": "BASE123", "localIndex": "INDEX-B"},
    {"deviceSerial": "UNRELATED", "superDeviceSerial": "OTHER123", "localIndex": "INDEX-B"},
    {"deviceSerial": "INVALID", "superDeviceSerial": "BASE123", "localIndex": "3", "isValid": 0},
]


def test_siren_links_only_resolved_children_preserving_configuration(device_requests):
    client, sent, replies = device_requests
    config = {
        "enable": 0,
        "duration": 25,
        "vendor": "data",
        "relation": [
            {"dev_serial": "INDEX-A", "preserve": True},
            {"dev_serial": "OLD-ID"},
        ],
    }
    data = {"supportExt": {"436": "1"}, "STATUS": {"optionals": {"alarm_whistle_info": config}}}
    assert audio.base_station_siren_camera_options("BASE123", _SIREN_RESOURCES) == (
        audio.SirenCamera("CHILD-A", "A", "INDEX-A"),
        audio.SirenCamera("CHILD-B", "CHILD-B", "INDEX-B"),
    )
    assert audio.reported_base_station_siren_relation_ids(data) == ("INDEX-A", "OLD-ID")
    replies.extend([_siren_inventory("BASE123", config), _OK] * 2)
    audio.set_base_station_siren_cameras(
        client, "BASE123", ["CHILD-B", "CHILD-A"], data, resource_infos=_SIREN_RESOURCES
    )
    audio.set_base_station_siren_cameras(
        client, "BASE123", [], data, resource_infos=_SIREN_RESOURCES
    )
    assert [request.method for request in sent] == ["GET", "PUT", "GET", "PUT"]
    for request, relation in zip(
        sent[1::2],
        [
            [{"dev_serial": "INDEX-A", "preserve": True}, {"dev_serial": "INDEX-B"}],
            [],
        ],
        strict=True,
    ):
        url = urlsplit(request.url)
        assert request.method == "PUT" and request.body is None
        assert url.path == "/v3/devconfig/v1/keyValue/BASE123/1/op"
        fields = parse_qs(url.query)
        assert fields["key"] == ["alarm_whistle_info"]
        assert json.loads(fields["value"][0]) == {**config, "relation": relation}
    assert audio.reported_base_station_siren_relation_ids(data) == ("INDEX-A", "OLD-ID")


def test_siren_rejects_unrelated_or_ambiguous_child_resources(device_requests):
    client, sent, replies = device_requests
    data = {
        "supportExt": {"436": "1"},
        "optionals": {
            "alarm_whistle_info": {
                "enable": 1,
                "duration": 15,
                "relation": [{"dev_serial": "INDEX-A"}],
            }
        },
    }
    with pytest.raises(PyEzvizError, match="not an unambiguous child"):
        audio.set_base_station_siren_cameras(
            client, "BASE123", ["UNRELATED"], data, resource_infos=_SIREN_RESOURCES
        )
    extra = {"deviceSerial": "CHILD-C", "superDeviceSerial": "BASE123", "localIndex": "INDEX-B"}
    with pytest.raises(PyEzvizError, match="ambiguous"):
        audio.set_base_station_siren_cameras(
            client, "BASE123", ["CHILD-B"], data, resource_infos=[*_SIREN_RESOURCES, extra]
        )
    with pytest.raises(ValueError, match="twice"):
        audio.set_base_station_siren_cameras(
            client, "BASE123", ["CHILD-A", "CHILD-A"], data, resource_infos=_SIREN_RESOURCES
        )
    assert not sent
    replies.append(_siren_inventory("BASE123", data["optionals"]["alarm_whistle_info"]))
    audio.set_base_station_siren_cameras(
        client, "BASE123", ["CHILD-A"], data, resource_infos=_SIREN_RESOURCES
    )
    assert [request.method for request in sent] == ["GET"]


@pytest.mark.parametrize("links_first", [True, False])
def test_siren_back_to_back_edits_rebase_on_current_inventory(device_requests, links_first):
    client, sent, replies = device_requests
    before = {"enable": 1, "duration": 15, "relation": [{"dev_serial": "INDEX-A"}]}
    link_update = {"relation": [{"dev_serial": "INDEX-B"}]}
    duration_update = {"duration": 30}
    first = {**before, **(link_update if links_first else duration_update)}
    final = {**before, **link_update, **duration_update}
    stale = {
        "deviceInfos": {"deviceSerial": "BASE123"},
        "STATUS": {
            "optionals": {"alarm_whistle_info": before},
        },
    }
    replies.extend(
        [_siren_inventory("BASE123", before), _OK, _siren_inventory("BASE123", first), _OK]
    )

    def set_links():
        audio.set_base_station_siren_cameras(
            client, "BASE123", ["CHILD-B"], stale, resource_infos=_SIREN_RESOURCES
        )

    def set_duration():
        audio.set_base_station_siren(client, "BASE123", stale, duration=30)

    for update in (set_links, set_duration) if links_first else (set_duration, set_links):
        update()
    assert [request.method for request in sent] == ["GET", "PUT", "GET", "PUT"]
    assert [
        json.loads(parse_qs(urlsplit(request.url).query)["value"][0]) for request in sent[1::2]
    ] == [first, final]


def test_siren_settings_reject_a_different_station_snapshot(device_requests):
    client, sent, _ = device_requests
    with pytest.raises(ValueError, match="requested serial"):
        audio.set_base_station_siren(
            client, "BASE123", {"deviceInfos": {"deviceSerial": "OTHER"}}, duration=30
        )
    assert not sent
