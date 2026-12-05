"""Intercom state and devconfig routing, with no live devices."""

from copy import deepcopy
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from pyezvizapi import DevicePollOptions, EzvizApiError, EzvizClient, MonitorState
from pyezvizapi.devices.camera import EzvizCamera
from pyezvizapi.devices.intercom import do_not_disturb_value, set_intercom_chime
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.models import EzvizDeviceRecord


@pytest.mark.parametrize(
    ("section", "expected"),
    [
        ({"alarmEnable": 1, "callingEnable": 0}, True),
        ({"alarmEnable": "0", "callingEnable": 1}, False),
        ({"enable": 0, "alarmEnable": 1}, False),
        ({"enable": "1", "alarmEnable": 0}, True),
        ({"enable": None, "alarmEnable": 1}, True),
        ({"enable": "bad", "alarmEnable": 1}, None),
        ({"alarmEnable": 2}, None),
        ({"callingEnable": 1}, None),
        ({}, None),
        ([], None),
        (None, None),
    ],
)
def test_intercom_dnd_is_reported_not_inferred(section, expected):
    data = {"deviceInfos": {"deviceCategory": "BDoorBell"}, "NODISTURB": section}
    assert do_not_disturb_value(data) is expected


def test_intercom_dnd_does_not_apply_hp7_fallback_to_other_devices():
    block: dict[str, int | bool] = {"alarmEnable": 1}
    data = {"device_category": "DBScreen", "NODISTURB": block}
    assert do_not_disturb_value(data) is None
    block["enable"] = False
    assert do_not_disturb_value(data) is False
    data["device_category"] = "IPC"
    assert do_not_disturb_value(data) is None


def test_dnd_v3_refusal_is_not_an_acknowledgement(device_requests):
    client, sent, replies = device_requests
    replies.append({"meta": {"code": 2009}, "resultCode": 0})
    with pytest.raises(EzvizApiError) as caught:
        client.do_not_disturb("OUTDOOR", 1)
    assert caught.value.code == 2009
    (request,) = sent
    assert (request.method, urlsplit(request.url).path) == ("PUT", "/v3/alarms/OUTDOOR/1/nodisturb")
    assert parse_qs(request.body) == {"enable": ["1"]}


@pytest.mark.parametrize(
    ("reported", "alias", "override", "expected"),
    [
        (1, None, 0, 0),
        (0, 2, None, 2),
        ("0", 2, None, 0),
        (None, 0, None, 0),
        (3, None, None, 3),
        (None, None, None, 1),
        (0, None, None, 1),
    ],
)
def test_monitor_chime_uses_selected_channel(device_requests, reported, alias, override, expected):
    client, sent, replies = device_requests
    chime = {"volume": 7, "doorbell": 4, "future": {"value": "a & b"}}
    data = {
        "device_category": "DBScreen",
        "serial": "MONITOR",
        "channelNo": reported,
        "channel_no": alias,
        "optionals": {"ChimeMusic": chime},
    }
    before = deepcopy(data)
    replies.append({"meta": {"code": 200}})
    assert set_intercom_chime(client, "MONITOR", "volume", 0, data, channel=override)
    (request,) = sent
    url = urlsplit(request.url)
    assert (request.method, url.path, request.body) == (
        "PUT",
        f"/v3/devconfig/v1/keyValue/MONITOR/{expected}/op",
        None,
    )
    assert parse_qs(url.query)["key"] == ["ChimeMusic"]
    assert json.loads(parse_qs(url.query)["value"][0]) == {**chime, "volume": 0}
    assert data == before


@pytest.mark.parametrize("channel", [False, "0", 0.0, -1])
def test_bad_explicit_chime_channel_does_no_io(device_requests, channel):
    client, sent, _ = device_requests
    data = {"device_category": "DBScreen", "optionals": {"ChimeMusic": {"volume": 4}}}
    with pytest.raises(PyEzvizError, match="channel"):
        set_intercom_chime(client, "MONITOR", "volume", 1, data, channel=channel)
    assert not sent


def test_chime_cannot_apply_monitor_data_to_another_serial(device_requests):
    client, sent, _ = device_requests
    data = {
        "deviceInfos": {"deviceCategory": "DBScreen", "deviceSerial": "MONITOR"},
        "optionals": {"ChimeMusic": {"volume": 4}},
    }
    with pytest.raises(PyEzvizError, match="serial"):
        set_intercom_chime(client, "OUTDOOR", "volume", 1, data, channel=0)
    assert not sent


def test_poll_reports_dnd_without_extra_requests(monkeypatch):
    client = EzvizClient()
    raw = {
        "OUTDOOR": ("BDoorBell", {"alarmEnable": "0", "callingEnable": "1"}),
        "MONITOR": ("DBScreen", {"enable": 1}),
        "UNKNOWN": ("BDoorBell", {"callingEnable": 0}),
    }
    records = {
        serial: EzvizDeviceRecord.from_api(
            serial,
            {
                "deviceInfos": {"deviceSerial": serial, "deviceCategory": category},
                "NODISTURB": block,
            },
        )
        for serial, (category, block) in raw.items()
    }
    monkeypatch.setattr(client, "get_device_records", lambda _: records)

    def no_network(*args, **kwargs):
        pytest.fail("DND readback must not send a request")

    monkeypatch.setattr(client, "_http_request", no_network)
    try:
        snap = client.poll_devices(DevicePollOptions(include_camera_alarms=False))
        assert isinstance(snap.devices["MONITOR"], MonitorState)
        for serial, expected in [("OUTDOOR", False), ("MONITOR", True), ("UNKNOWN", None)]:
            state = snap.devices[serial]
            assert state.values["do_not_disturb"] is expected
            assert do_not_disturb_value(state.values) is expected
            assert state.capabilities.has("do_not_disturb") is (None if expected is None else True)
        assert snap.devices["OUTDOOR"].values["push_notify_alarm"] is True
        assert snap.devices["OUTDOOR"].values["push_notify_call"] is False
    finally:
        client.close_session()


def test_new_chime_override_requires_identified_snapshot_unlike_legacy_route(device_requests):
    client, sent, replies = device_requests
    data = {"device_category": "DBScreen", "optionals": {"ChimeMusic": {"volume": 4}}}
    with pytest.raises(PyEzvizError, match="serial"):
        set_intercom_chime(client, "MONITOR", "volume", 1, data, channel=0)
    assert not sent
    replies.append({"meta": {"code": 200}})
    assert set_intercom_chime(client, "MONITOR", "volume", 1, data)
    assert len(sent) == 1


@pytest.mark.parametrize(
    ("category", "block"),
    [
        ("BDoorBell", {"alarmEnable": "0", "callingEnable": "1"}),
        ("DBScreen", {"enable": "0"}),
    ],
)
def test_record_category_alias_keeps_dnd_value_and_capability_in_sync(monkeypatch, category, block):
    client = EzvizClient()
    data = {
        "deviceInfos": {"deviceSerial": "TEST", "device_category": category},
        "NODISTURB": block,
    }
    record = EzvizDeviceRecord.from_api("TEST", data)
    assert record.device_category == category
    monkeypatch.setattr(client, "get_device_records", lambda _: {"TEST": record})
    try:
        state = client.poll_devices(DevicePollOptions(include_camera_alarms=False)).devices["TEST"]
        assert state.values["do_not_disturb"] is False
        assert state.capabilities.has("do_not_disturb") is True
        assert do_not_disturb_value(data) is False
        raw_status = EzvizCamera(client, "TEST", data).status(refresh=False)
        assert raw_status["do_not_disturb"] is False
    finally:
        client.close_session()


@pytest.mark.parametrize("raw_category", ["BDoorBell", "IPC"])
def test_monitor_channel_override_cannot_be_used_on_other_categories(device_requests, raw_category):
    client, sent, _ = device_requests
    data = {
        "serial": "TEST",
        "device_category": "DBScreen" if raw_category == "IPC" else raw_category,
        "deviceInfos": {"deviceCategory": raw_category, "supportExt": {"662": 1}},
        "optionals": {"ChimeMusic": {"volume": 4}},
    }
    with pytest.raises(PyEzvizError, match="monitor"):
        set_intercom_chime(client, "TEST", "volume", 1, data, channel=0)
    assert not sent
