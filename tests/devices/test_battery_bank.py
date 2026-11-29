"""Offline accessory status, action routing, and credential-handling tests."""

import json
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
