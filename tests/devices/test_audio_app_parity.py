"""Prepared wire contracts for audio settings traced in Android 7.6.9.1104."""

import json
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
