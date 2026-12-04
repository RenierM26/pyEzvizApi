"""Offline contract for the Android SD-card per-algorithm recording editor."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from pyezvizapi.devices.camera import EzvizCamera
from pyezvizapi.exceptions import HTTPError, PyEzvizError

_OK = {"meta": {"code": 200}}
_SERIAL = "CAM123"
_ID = "app_car_detect$:$MSY72"
_PATH = "/IntelligentAPP/AlgorithmLanguageRecordSwitch/prop"
_RESOURCE = {
    "deviceSerial": _SERIAL,
    "resourceIdentifier": "Video",
    "localIndex": "1",
    "resourceId": "opaque:4711",
}
_ABILITY = {"appId": _ID, "abilityList": [{"abilityKey": _PATH}]}
_NATIVE = {"id": _ID, "loadStatus": 1}
_PROP = {"appId": _ID, "path": _PATH}
_SWITCH = {"type": 29, "channelNo": 0, "enable": False}
_ACTION = f"/v3/iot-feature/action/{_SERIAL}/Video/1/IntelligentAPP/"


def _page(flags=None, status=None, switches=None):
    return {
        **_OK,
        "deviceInfos": [
            {"deviceSerial": _SERIAL, "supportExt": json.dumps({"682": "1", **(flags or {})})}
        ],
        "STATUS": {_SERIAL: {"diskNum": 1, "diskState": "0---------------", **(status or {})}},
        "SWITCH": {_SERIAL: [_SWITCH] if switches is None else switches},
        "resourceInfos": [_RESOURCE],
    }


def _detail():
    return {
        "abilityConfigs": [{**_ABILITY, "appId": "app_other"}, _ABILITY],
        "nativeList": [{"id": "app_other", "loadStatus": 0}, _NATIVE],
    }


def _cfg(enabled):
    return {
        "data": {"configLists": [{**_PROP, "payload": json.dumps({"enabled": enabled})}]},
        **_OK,
    }


@pytest.mark.parametrize(
    ("enabled", "page"),
    [
        (
            True,
            _page(
                flags={"219": 1}, status={"optionals": {"Record_Mode": '{"mode":0}'}}, switches=[]
            ),
        ),
        (
            False,
            _page(
                flags={"615": "1"},
                status={"optionals": {"Record_Mode": {"mode": "3"}}},
                switches=[],
            ),
        ),
        (
            False,
            _page(
                status={"diskNum": "2", "diskState": "90------"},
                switches=[{"type": 29, "enable": 0}],
            ),
        ),
    ],
)
def test_set_event_recording_wire(device_requests, enabled, page):
    client, sent, replies = device_requests
    camera = EzvizCamera(client, _SERIAL, {})  # Nothing from the constructor qualifies a write.
    replies.extend([page, {**_OK, "data": _detail()}, _cfg(not enabled), _OK])
    camera.set_event_recording_enabled(_ID, enabled)
    inventory, detail, read, write = sent
    assert inventory.method == detail.method == "GET"
    assert urlsplit(inventory.url).path == f"/v3/userdevices/v1/resources/{_SERIAL}"
    assert urlsplit(detail.url).path == f"/v3/intelligent-app/devicedetail/{_SERIAL}/opaque%3A4711"
    assert parse_qs(urlsplit(detail.url).query) == {"language": [detail.headers["language"]]}
    assert read.method == write.method == "PUT"
    assert urlsplit(read.url).path == _ACTION + "QueryAppFunctionCfgs"
    assert urlsplit(write.url).path == _ACTION + "ModifyAppFunctionCfgs"
    assert read.headers["Content-Type"] == write.headers["Content-Type"] == "application/json"
    assert json.loads(read.body) == {"value": {"conditions": {"conditionList": [_PROP]}}}
    payload = '{"enabled":true}' if enabled else '{"enabled":false}'
    assert json.loads(write.body) == {"value": {"configLists": [{**_PROP, "payload": payload}]}}


@pytest.mark.parametrize(
    "page",
    [
        _page(flags={"682": "0"}),
        _page(status={"diskNum": 0}),
        _page(status={"diskNum": None}),
        _page(status={"diskNum": "1_0"}),
        _page(status={"diskState": "139---"}),
        _page(status={"diskState": "error:0"}),
        _page(status={"diskState": 0}),
        _page(flags={"219": "1"}),  # Must not fall back to switch 29.
        _page(flags={"219": "1"}, status={"optionals": {"Record_Mode": {"mode": 1}}}),
        _page(flags={"615": "1"}, status={"optionals": {"Record_Mode": {"mode": False}}}),
        _page(flags={"615": "unknown"}),
        _page(switches=[]),
        _page(switches=[{"type": 29}]),
        _page(switches=[{**_SWITCH, "type": "29"}]),
        _page(switches=[{**_SWITCH, "enable": True}]),
        _page(switches=[{**_SWITCH, "enable": "0"}]),
        _page(switches=[{**_SWITCH, "channelNo": 1}]),
        _page(switches=[_SWITCH, {**_SWITCH, "enable": True}]),
    ],
)
def test_recording_rejects_unmet_storage_gates(device_requests, page):
    client, sent, replies = device_requests
    camera = EzvizCamera(client, _SERIAL, {"supportExt": {"682": 1}})
    replies.append(page)
    with pytest.raises(PyEzvizError):
        camera.set_event_recording_enabled(_ID, False)
    assert len(sent) == 1


@pytest.mark.parametrize(
    "resources",
    [
        [],
        [{**_RESOURCE, "resourceIdentifier": "Video_1"}],
        [{**_RESOURCE, "localIndex": "2"}],
        [{**_RESOURCE, "resourceType": 0}],
        [{**_RESOURCE, "resourceId": " "}],
        [{**_RESOURCE, "resourceId": ".."}],
        [_RESOURCE, {**_RESOURCE, "resourceId": "another"}],
        [_RESOURCE, {**_RESOURCE, "localIndex": 2}],
    ],
)
def test_recording_rejects_unproven_discovery_route(device_requests, monkeypatch, resources):
    client, sent, _ = device_requests
    device = {
        "deviceInfos": {"supportExt": {"682": 1}},
        "STATUS": {"diskState": "0", "diskNum": 1},
        "SWITCH": [_SWITCH],
        "resourceInfos": resources,
    }
    monkeypatch.setattr(client, "get_device_infos", lambda _: device)
    with pytest.raises(PyEzvizError, match="resource"):
        EzvizCamera(client, _SERIAL, {}).set_event_recording_enabled(_ID, True)
    assert not sent


@pytest.mark.parametrize(
    "partial",
    [
        {"abilityConfigs": []},
        {"abilityConfigs": [{"appId": "other", "abilityList": []}, _ABILITY]},
        {"abilityConfigs": [{**_ABILITY, "appId": "app_car_detect"}]},
        {
            "abilityConfigs": [
                {**_ABILITY, "appId": "other"},
                {**_ABILITY, "abilityList": [{"abilityKey": "/other"}]},
            ]
        },
        {"abilityConfigs": [_ABILITY, _ABILITY]},
        {"nativeList": [], "loadedList": [_NATIVE]},
        {"nativeList": [{**_NATIVE, "id": "app_car_detect"}]},
        {"nativeList": [{**_NATIVE, "loadStatus": 0}]},
        {"nativeList": [{**_NATIVE, "loadStatus": True}]},
        {"nativeList": [{**_NATIVE, "loadStatus": "unknown"}]},
        {"nativeList": [{**_NATIVE, "loadStatus": "1_0"}]},
        {"nativeList": [_NATIVE, {**_NATIVE, "loadStatus": 0}]},
    ],
)
def test_recording_requires_visible_section_and_exact_active_app(device_requests, partial):
    client, sent, replies = device_requests
    replies.extend([_page(), {**_OK, "data": {**_detail(), **partial}}])
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, _SERIAL, {}).set_event_recording_enabled(_ID, True)
    assert [request.method for request in sent] == ["GET", "GET"]


@pytest.mark.parametrize("enabled", [True, False])
def test_recording_skips_unchanged_state(device_requests, enabled):
    client, sent, replies = device_requests
    replies.extend([_page(), {**_OK, "data": _detail()}, _cfg(enabled)])
    EzvizCamera(client, _SERIAL, {}).set_event_recording_enabled(_ID, enabled)
    assert len(sent) == 3
    assert urlsplit(sent[-1].url).path.endswith("/QueryAppFunctionCfgs")


@pytest.mark.parametrize(
    "rows",
    [
        [],
        [{**_PROP, "appId": "other", "payload": '{"enabled":false}'}],
        [{**_PROP, "path": "/FillLight/MixFillLightEnabled/prop", "payload": "false"}],
        [{**_PROP, "payload": "false"}],
        [{**_PROP, "payload": '{"enabled":0}'}],
        [{**_PROP, "payload": '{"enabled":false,"other":1}'}],
        [{**_PROP, "payload": '{"enabled":false}'}] * 2,
    ],
)
def test_recording_queries_current_value_before_writing(device_requests, rows):
    client, sent, replies = device_requests
    camera = EzvizCamera(client, _SERIAL, {})
    replies.extend([_page(), {**_OK, "data": _detail()}, {**_OK, "data": {"configLists": rows}}])
    with pytest.raises(PyEzvizError):
        camera.set_event_recording_enabled(_ID, True)
    assert len(sent) == 3
    assert urlsplit(sent[-1].url).path.endswith("/QueryAppFunctionCfgs")


@pytest.mark.parametrize(("app_id", "enabled"), [("", True), (" ", False), (_ID, 1), (_ID, None)])
def test_recording_rejects_invalid_inputs_before_network(device_requests, app_id, enabled):
    client, sent, _ = device_requests
    with pytest.raises(ValueError):
        EzvizCamera(client, _SERIAL, {}).set_event_recording_enabled(app_id, enabled)
    assert not sent


@pytest.mark.parametrize(
    ("stage", "prefix"),
    [
        ("devicedetail", [_page()]),
        ("QueryAppFunctionCfgs", [_page(), {**_OK, "data": _detail()}]),
        ("ModifyAppFunctionCfgs", [_page(), {**_OK, "data": _detail()}, _cfg(False)]),
    ],
)
@pytest.mark.parametrize("http_status", [200, 307, 401])
def test_recording_propagates_failures_without_redirect_or_replay(
    device_requests, monkeypatch, stage, prefix, http_status
):
    client, sent, replies = device_requests
    replies.extend(prefix)
    normal_send = requests.Session.send

    def send(session, request, **kwargs):
        if len(sent) < len(prefix):
            return normal_send(session, request, **kwargs)
        assert len(sent) == len(prefix), "unexpected replay"
        assert kwargs["allow_redirects"] is False
        assert stage in urlsplit(request.url).path
        sent.append(request)
        response = requests.Response()
        response.status_code = http_status
        response.headers["Location"] = "https://other.invalid/"
        body = {"meta": {"code": 403}} if http_status == 200 else _OK
        response._content = json.dumps(body).encode()  # noqa: SLF001 - offline response
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    monkeypatch.setattr(client, "login", lambda: pytest.fail("unexpected re-login"))
    with pytest.raises((HTTPError, PyEzvizError)):
        EzvizCamera(client, _SERIAL, {}).set_event_recording_enabled(_ID, True)
    assert len(sent) == len(prefix) + 1
