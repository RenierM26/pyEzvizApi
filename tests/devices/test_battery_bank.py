"""Offline accessory status, action routing, and credential-handling tests."""

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
import requests

from pyezvizapi.devices import battery_bank as bank
from pyezvizapi.exceptions import HTTPError, PyEzvizError

_OK = {"meta": {"code": 200}}
_BANK = {"type": "2", "boundingStatus": "bounding", "commnuicationStatus": 1, "remain": 78}
_INTERNAL = {"type": 1, "remain": 12}
_DESCRIPTION = {"serialNumber": "PACK123", "model": "CS-PBC1", "deviceDescription": "V1"}
_DETAILS = "/v3/iot-feature/feature/CAM123/Power/0/PowerMgr/BatteryDetails"
_DESCRIPTION_PATH = "/v3/iot-feature/feature/CAM123/Power/0/InfoMgr/DeviceDescription"
_ACTION = "/v3/iot-feature/action/CAM123/Accessory/2/DeviceManagement"
_PROFILE: dict[str, list[dict[str, Any]]] = {
    "resources": [
        {
            "identifier": "Power",
            "localIndex": [0],
            "domains": [
                {"identifier": "PowerMgr", "props": [{"identifier": "BatteryDetails"}]},
                {"identifier": "InfoMgr", "props": [{"identifier": "DeviceDescription"}]},
            ],
        },
        {
            "identifier": "Accessory",
            "localIndex": ["2"],
            "domains": [
                {
                    "identifier": "DeviceManagement",
                    "actions": [
                        {"identifier": "AddDevices"},
                        {"identifier": "DeleteDevices"},
                        {"identifier": "SearchDevices"},
                    ],
                }
            ],
        },
    ],
}


def _pair(client, profile=_PROFILE):
    bank.bind_battery_bank(
        client,
        "CAM123",
        profile,
        bank_serial="PACK123",
        verification_code="TEST9X",
        model="CS-PBC1",
    )


def test_bank_getters_keep_accessory_status_separate_from_the_camera_battery(device_requests):
    client, sent, replies = device_requests
    replies.extend(
        [
            {**_OK, "data": [_INTERNAL, _BANK]},
            {**_OK, "data": _DESCRIPTION},
            {**_OK, "data": [_INTERNAL]},
            {**_OK, "data": _DESCRIPTION},
        ]
    )
    assert bank.get_battery_bank_details(client, "CAM123", profile=_PROFILE) == _BANK
    assert bank.get_battery_bank_description(client, "CAM123", profile=_PROFILE) == _DESCRIPTION
    assert bank.get_battery_bank_details(client, "CAM123") is None
    assert bank.get_battery_bank_description(client, "CAM123") == _DESCRIPTION
    assert [(request.method, urlsplit(request.url).path) for request in sent] == [
        ("GET", _DETAILS),
        ("GET", _DESCRIPTION_PATH),
        ("GET", "/v3/iot-feature/feature/CAM123/Video/1/PowerMgr/BatteryDetails"),
        ("GET", "/v3/iot-feature/feature/CAM123/Video/1/InfoMgr/DeviceDescription"),
    ]


def test_bank_pairing_posts_one_credential_bearing_action_and_returns_on_ack(device_requests):
    client, sent, replies = device_requests
    replies.extend([{**_OK, "data": [_INTERNAL, {**_BANK, "boundingStatus": "unbound"}]}, _OK])
    assert _pair(client) is None
    detail, bind = sent
    assert detail.method == "GET" and urlsplit(detail.url).path == _DETAILS
    assert bind.method == "PUT"
    url = urlsplit(bind.url)
    assert url.path == f"{_ACTION}/AddDevices" and not url.query
    assert json.loads(bind.body) == {
        "value": {
            "AddDevicesInfo": [
                {
                    "protocolType": "private",
                    "deviceName": "CS-PBC1",
                    "PrivateParams": {
                        "deviceIP": "",
                        "devicePort": 0,
                        "username": "PACK123",
                        "password": "TEST9X",
                    },
                }
            ]
        }
    }


@pytest.mark.parametrize(
    "row",
    [
        {"boundingStatus": "bounding"},
        {},
        {**_BANK, "type": "unknown"},
        {**_BANK, "type": None},
        {**_BANK, "type": False},
        {**_BANK, "type": -1},
    ],
)
def test_bank_pairing_rejects_unclassifiable_battery_rows(device_requests, row):
    client, sent, replies = device_requests
    replies.append({**_OK, "data": [_INTERNAL, row, {**_BANK, "boundingStatus": "unbound"}]})
    with pytest.raises(PyEzvizError, match="Missing or invalid type in battery details"):
        _pair(client)
    assert [(request.method, urlsplit(request.url).path) for request in sent] == [("GET", _DETAILS)]


def test_bank_pairing_does_not_assume_an_untyped_binding_is_absent(device_requests):
    client, sent, replies = device_requests
    replies.append({**_OK, "data": [_INTERNAL, {"boundingStatus": "bounding"}]})
    with pytest.raises(PyEzvizError, match="Missing or invalid type in battery details"):
        _pair(client)
    assert [request.method for request in sent] == ["GET"]


def test_bank_pairing_requires_explicit_unbound_status_on_reported_accessory(device_requests):
    client, sent, replies = device_requests
    replies.append({**_OK, "data": [_INTERNAL, {"type": 2}]})
    with pytest.raises(PyEzvizError, match="reported an unbound"):
        _pair(client)
    assert [request.method for request in sent] == ["GET"]


@pytest.mark.parametrize(
    ("action", "operation", "value"),
    [
        ("DeleteDevices", bank.unbind_battery_bank, {"DeviceIDList": ["PACK123"]}),
        (
            "SearchDevices",
            bank.reconnect_battery_bank,
            {
                "searchID": "1",
                "searchResultPosition": 1,
                "maxResults": 1,
                "Filter": {"deviceID": "PACK123"},
            },
        ),
    ],
)
def test_bank_operations_confirm_the_serial_from_device_description(
    device_requests, action, operation, value
):
    client, sent, replies = device_requests
    replies.extend([{**_OK, "data": [_BANK]}, {**_OK, "data": _DESCRIPTION}, _OK])
    operation(client, "CAM123", _PROFILE, bank_serial="PACK123")
    assert [(request.method, urlsplit(request.url).path) for request in sent] == [
        ("GET", _DETAILS),
        ("GET", _DESCRIPTION_PATH),
        ("PUT", f"{_ACTION}/{action}"),
    ]
    assert json.loads(sent[-1].body) == {"value": value}


@pytest.fixture
def eb3_bank_profile() -> dict[str, Any]:
    fixture = Path(__file__).parents[1] / "fixtures" / "page_list_response.json"
    page = json.loads(fixture.read_text(encoding="utf-8"))
    device = next(row for row in page["deviceInfos"] if row["deviceType"] == "CS-EB3-R200-1K3WFL")
    key = f"PV(productId={device['deviceType']}, version={device['version']})"
    return page["PRODUCTS_INFO"][key]["profile"]


def test_bank_reconnect_requires_search_action_on_refresh_only_eb3(
    device_requests, eb3_bank_profile
):
    client, sent, replies = device_requests
    with pytest.raises(PyEzvizError, match="profile route for SearchDevices"):
        bank.reconnect_battery_bank(client, "CAM123", eb3_bank_profile, bank_serial="PACK123")
    assert not sent

    replies.append({**_OK, "data": [_BANK]})
    assert bank.get_battery_bank_details(client, "CAM123", profile=eb3_bank_profile) == _BANK
    (request,) = sent
    assert request.method == "GET"
    assert (
        urlsplit(request.url).path
        == "/v3/iot-feature/feature/CAM123/Video/1/PowerMgr/BatteryDetails"
    )


def test_bank_reconnect_never_falls_back_from_an_ambiguous_or_invalid_advertised_route(
    device_requests,
):
    client, sent, _ = device_requests
    details, action = _PROFILE["resources"]
    with pytest.raises(PyEzvizError, match="No unambiguous"):
        bank.reconnect_battery_bank(
            client,
            "CAM123",
            {"resources": [details, action, {**action, "localIndex": ["3"]}]},
            bank_serial="PACK123",
        )
    with pytest.raises(PyEzvizError, match="Invalid battery bank route"):
        bank.reconnect_battery_bank(
            client,
            "CAM123",
            {"resources": [details, {**action, "localIndex": ["unknown"]}]},
            bank_serial="PACK123",
        )
    assert not sent


def test_bank_writes_stop_if_unbound_wrong_serial_or_already_paired(device_requests):
    client, sent, replies = device_requests
    replies.extend(
        [
            {**_OK, "data": [_BANK]},
            {**_OK, "data": [_INTERNAL]},
            {**_OK, "data": [_BANK]},
            {**_OK, "data": _DESCRIPTION},
        ]
    )
    with pytest.raises(PyEzvizError, match="reported an unbound"):
        _pair(client)
    with pytest.raises(PyEzvizError, match="reported a bound"):
        bank.unbind_battery_bank(client, "CAM123", _PROFILE, bank_serial="PACK123")
    with pytest.raises(PyEzvizError, match="specified battery bank"):
        bank.reconnect_battery_bank(client, "CAM123", _PROFILE, bank_serial="OTHER123")
    assert [request.method for request in sent] == ["GET"] * 4


def test_bank_does_not_pick_a_missing_ambiguous_or_malformed_action_route(device_requests):
    client, sent, _ = device_requests
    first, action = _PROFILE["resources"]
    for profile in (
        {},
        {"resources": [first]},
        {"resources": [action, {**action, "localIndex": [3]}]},
    ):
        with pytest.raises(PyEzvizError, match="No unambiguous"):
            _pair(client, profile)
    with pytest.raises(PyEzvizError, match="Invalid battery bank route"):
        _pair(client, {"resources": [{**action, "identifier": "../Accessory"}]})
    for invalid in ("PACK 123", "CAM123", ""):
        with pytest.raises(ValueError, match="serial"):
            bank.unbind_battery_bank(client, "CAM123", _PROFILE, bank_serial=invalid)
    assert not sent


@pytest.mark.parametrize(
    ("indexes", "message"),
    [
        ([0, "1"], "No unambiguous"),
        (["1", 0], "No unambiguous"),
        ([0, "unknown"], "Invalid battery bank route"),
    ],
)
def test_bank_readers_check_every_advertised_index(device_requests, indexes, message):
    client, sent, _ = device_requests
    properties, actions = _PROFILE["resources"]
    profile = {"resources": [{**properties, "localIndex": indexes}, actions]}
    for getter in (bank.get_battery_bank_details, bank.get_battery_bank_description):
        with pytest.raises(PyEzvizError, match=message):
            getter(client, "CAM123", profile=profile)
    assert not sent


@pytest.mark.parametrize(
    ("indexes", "message"),
    [
        (["2", 3], "No unambiguous"),
        ([3, "2"], "No unambiguous"),
        (["2", "unknown"], "Invalid battery bank route"),
    ],
)
def test_bank_actions_check_every_advertised_index(device_requests, indexes, message):
    client, sent, _ = device_requests
    properties, actions = _PROFILE["resources"]
    profile = {"resources": [properties, {**actions, "localIndex": indexes}]}
    with pytest.raises(PyEzvizError, match=message):
        _pair(client, profile)
    for action in (bank.unbind_battery_bank, bank.reconnect_battery_bank):
        with pytest.raises(PyEzvizError, match=message):
            action(client, "CAM123", profile, bank_serial="PACK123")
    assert not sent


def test_bank_repeated_index_denotes_one_route(device_requests):
    client, sent, replies = device_requests
    properties, actions = _PROFILE["resources"]
    profile = {
        "resources": [
            {**properties, "localIndex": [0, "0"]},
            {**actions, "localIndex": ["2", 2]},
        ]
    }
    replies.extend([{**_OK, "data": [_INTERNAL]}, _OK])
    _pair(client, profile)
    assert [(req.method, urlsplit(req.url).path) for req in sent] == [
        ("GET", _DETAILS),
        ("PUT", f"{_ACTION}/AddDevices"),
    ]


def test_bank_refuses_duplicate_rows_and_rejection_does_not_echo_code(device_requests):
    client, sent, replies = device_requests
    replies.extend(
        [
            {**_OK, "data": [_BANK, _BANK]},
            {**_OK, "data": [_INTERNAL]},
            {"meta": {"code": 403, "message": "TEST9X"}},
        ]
    )
    with pytest.raises(PyEzvizError, match="more than one"):
        _pair(client)
    with pytest.raises(PyEzvizError, match="Could not execute battery bank AddDevices") as failure:
        _pair(client)
    assert "TEST9X" not in str(failure.value)
    assert [request.method for request in sent] == ["GET", "GET", "PUT"]


@pytest.mark.parametrize("code", [307, 401])
def test_bank_does_not_redirect_or_retry_actions(device_requests, monkeypatch, code):
    client, sent, replies = device_requests
    send_get = requests.Session.send
    replies.append({**_OK, "data": [_INTERNAL]})

    def send(
        session: requests.Session, request: requests.PreparedRequest, **kwargs: Any
    ) -> requests.Response:
        if request.method == "GET":
            return send_get(session, request, **kwargs)
        assert kwargs["allow_redirects"] is False
        sent.append(request)
        response = requests.Response()
        response.status_code = code
        response.url = request.url or ""
        response.headers["Location"] = "https://not-the-service.invalid"
        return response

    def unexpected_login() -> None:
        pytest.fail("Battery bank action must not attempt to refresh credentials")

    monkeypatch.setattr(requests.Session, "send", send)
    monkeypatch.setattr(client, "login", unexpected_login)
    with pytest.raises(HTTPError if code == 401 else PyEzvizError):
        _pair(client)
    assert [request.method for request in sent] == ["GET", "PUT"]
