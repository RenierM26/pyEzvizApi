"""Offline brand binding across login, saved tokens and account transports."""

from copy import deepcopy
import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from pyezvizapi.client import EzvizClient
from pyezvizapi.cloud.auth import fetch_login_public_key
from pyezvizapi.constants import BEANSVIEW_PROFILE, WEB_PROFILE
from pyezvizapi.exceptions import EzvizLoginError, PyEzvizError
from pyezvizapi.push.mqtt import MQTTClient
from tests.conftest import LOGIN_PUBLIC_KEY

BEANS = {
    "customno": "nb",
    "appId": "NB",
    "clientType": "2003",
    "clientVersion": "1.3.6.1023",
    "clientNo": "google",
}
REGION = "region.example.invalid"
KEY = {"meta": {"code": 200}, "publicKey": LOGIN_PUBLIC_KEY}
OK = {
    "meta": {"code": 200},
    "loginSession": {"sessionId": "first", "rfSessionId": "refresh"},
    "loginUser": {"username": "user"},
    "loginArea": {"apiDomain": REGION},
}
SERVICES = {"meta": {"code": 200}, "systemConfigInfo": {"sysConf": "one|two"}}
ROTATED = {
    "meta": {"code": 200},
    "sessionInfo": {"sessionId": "second", "refreshSessionId": "refresh2"},
}


@pytest.fixture
def wire(monkeypatch):
    monkeypatch.setattr("pyezvizapi.client.fetch_login_public_key", fetch_login_public_key)
    sent: list[requests.PreparedRequest] = []
    replies: list[dict[str, Any]] = []

    def send(_session, request, **_options):
        sent.append(request)
        assert replies, f"unexpected request: {request.method}"
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps(replies.pop(0)).encode()  # noqa: SLF001
        response.url = request.url
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    return sent, replies


def identity(request):
    return {name: request.headers.get(name) for name in BEANS}


def test_brand_survives_region_refresh_persistence_and_transport_recreation(wire):
    sent, replies = wire
    snapshots: list[dict[str, Any]] = []
    client = EzvizClient(
        "user",
        "password",
        "first.example.invalid",
        brand="beansview",
        on_token_updated=snapshots.append,
    )
    replies.extend(
        [KEY, {"meta": {"code": 1100}, "loginArea": {"apiDomain": REGION}}, KEY, OK, SERVICES]
    )
    client.login()
    assert [urlsplit(r.url).path for r in sent] == [
        "/v3/users/publickey",
        "/v3/users/login/v6",
        "/v3/users/publickey",
        "/v3/users/login/v6",
        "/v3/configurations/system/info",
    ]
    assert [urlsplit(r.url).hostname for r in sent] == ["first.example.invalid"] * 2 + [REGION] * 3
    assert len(snapshots) == 2 and all(s["brand"] == "beansview" for s in snapshots)
    saved = json.loads(json.dumps(client.export_token()))
    callback: list[dict[str, Any]] = []
    restored = EzvizClient(token=saved, on_token_updated=callback.append)
    replies.append(ROTATED)
    restored.login()
    assert sent[-1].method == "PUT" and "/apigateway/login" in sent[-1].url
    assert sent[-1].headers["sessionId"] == "first"
    assert parse_qs(sent[-1].body) == {
        "refreshSessionId": ["refresh"],
        "featureCode": [restored.feature_code],
    }
    assert (
        len(callback) == 1
        and callback[0]["brand"] == "beansview"
        and callback[0]["session_id"] == "second"
    )
    restored.close_session()
    replies.append(SERVICES)
    restored.get_service_urls()
    assert sent[-1].headers["sessionId"] == "second"
    assert all(identity(r) == BEANS for r in sent)
    assert not any("pushRegisterJson" in (r.body or "") for r in sent)


def test_brand_preserved_on_expired_refresh_relogin(wire):
    sent, replies = wire
    client = EzvizClient(
        "user",
        "password",
        token={
            "api_url": REGION,
            "brand": "beansview",
            "session_id": "old",
            "rf_session_id": "expired",
        },
    )
    replies.extend([{"meta": {"code": 403}}, KEY, OK, SERVICES])
    client.login()
    assert [r.method for r in sent] == ["PUT", "GET", "POST", "GET"]
    assert all(identity(r) == BEANS for r in sent)
    assert client.export_token()["brand"] == "beansview"


def test_invalid_password_never_tries_another_brand(wire):
    sent, replies = wire
    replies.extend([KEY, {"meta": {"code": 1226}}])
    with pytest.raises(EzvizLoginError):
        EzvizClient("user", "password", REGION, brand="beansview").login()
    assert len(sent) == 2 and all(identity(r) == BEANS for r in sent)


def test_prepared_and_legacy_requests_use_brand_without_affecting_other_clients(wire):
    sent, replies = wire
    normal = EzvizClient(token={"api_url": REGION, "session_id": "normal"})
    branded = EzvizClient(token={"api_url": REGION, "brand": "beansview", "session_id": "branded"})
    prepared = requests.Request(
        "POST",
        "https://region.example.invalid/offline",
        headers={"X-Endpoint": "kept", "appId": "wrong"},
    ).prepare()
    replies.extend([{}, {"resultCode": "0", "encryptkey": "synthetic"}, SERVICES])
    branded._send_prepared(prepared, retry_401=False)  # noqa: SLF001
    branded.get_cam_key("TEST")
    normal.get_service_urls()
    assert sent[0].headers["X-Endpoint"] == "kept"
    assert identity(sent[0]) == identity(sent[1]) == BEANS
    fields = parse_qs(sent[1].body)
    assert fields["clientNo"] == ["google"] and fields["clientType"] == ["2003"]
    assert identity(sent[2]) == {name: WEB_PROFILE.headers[name] for name in BEANS}
    assert normal.export_token() == {"api_url": REGION, "session_id": "normal"}


@pytest.mark.parametrize(
    ("token", "brand"),
    [
        ({"brand": "unrecognized"}, None),
        ({"brand": None}, None),
        ({}, "madeup"),
        ({"brand": "beansview", "session_id": "s"}, "ezviz"),
        ({"session_id": "legacy"}, "beansview"),
        ({"brand": "beansview", "push_profile": "android-channel99"}, None),
        ({"brand": "beansview", "push_state": {"counter": 1}}, None),
    ],
)
def test_invalid_mixed_or_relabelled_identity_refused_before_transport(monkeypatch, token, brand):
    monkeypatch.setattr(requests, "session", lambda: pytest.fail("created transport"))
    before = deepcopy(token)
    with pytest.raises(PyEzvizError):
        EzvizClient(token=token, brand=brand)
    assert token == before


def test_no_beansview_push_registration_or_side_effects(wire):
    sent, _ = wire
    snapshots: list[dict[str, Any]] = []
    client = EzvizClient(
        "user", "password", REGION, brand="beansview", on_token_updated=snapshots.append
    )
    before = client.export_token()
    for operation in (client.enable_channel99, client.get_mqtt_client):
        with pytest.raises(PyEzvizError, match="not supported for Beans View"):
            operation()
    with requests.Session() as session, pytest.raises(PyEzvizError, match="Beans View"):
        MQTTClient({**before, "username": "user"}, session)
    assert not snapshots and not sent and client.export_token() == before
    assert not BEANSVIEW_PROFILE.registration
