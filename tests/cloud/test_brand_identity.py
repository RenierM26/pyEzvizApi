"""Offline brand binding across login, saved tokens and account transports."""

from copy import deepcopy
import hashlib
import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from pyezvizapi.client import EzvizClient
from pyezvizapi.cloud.auth import fetch_login_public_key
from pyezvizapi.constants import WEB_PROFILE
from pyezvizapi.exceptions import EzvizAuthTokenExpired, EzvizLoginError, PyEzvizError
from pyezvizapi.push.longlink.session import Channel99Session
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
SERVICES = {
    "meta": {"code": 200},
    "systemConfigInfo": {"sysConf": "one|two", "pushDasDomain": "lbs.example.invalid"},
}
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
        "cuName": ["SGFzc2lv"],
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
        ({"push_profile": "beansview-channel99"}, None),
        ({"brand": "ezviz", "push_profile": "beansview-channel99"}, None),
    ],
)
def test_invalid_mixed_or_relabelled_identity_refused_before_transport(monkeypatch, token, brand):
    monkeypatch.setattr(requests, "session", lambda: pytest.fail("created transport"))
    before = deepcopy(token)
    with pytest.raises(PyEzvizError):
        EzvizClient(token=token, brand=brand)
    assert token == before


def test_branded_http_token_is_not_already_a_push_login(wire):
    sent, _ = wire
    snapshots: list[dict[str, Any]] = []
    client = EzvizClient(
        token={"api_url": REGION, "brand": "beansview", "session_id": "web", "username": "user"},
        on_token_updated=snapshots.append,
    )
    before = client.export_token()
    with pytest.raises(EzvizAuthTokenExpired, match="fresh credential login"):
        client.enable_channel99()
    push = client.get_mqtt_client()
    with pytest.raises(EzvizAuthTokenExpired, match="enable_channel99"):
        push.connect()
    assert not snapshots and not sent and client.export_token() == before


@pytest.mark.parametrize("raw_id", [None, True, 1.5, "", "x" * 33, "bad:id"])
def test_branded_migration_never_saves_an_unusable_account_id(wire, raw_id):
    sent, replies = wire
    snapshots: list[dict[str, Any]] = []
    client = EzvizClient(
        "user", "password", REGION, brand="beansview", on_token_updated=snapshots.append
    )
    replies.extend([KEY, {**OK, "loginUser": {"username": "user", "userId": raw_id}}])
    with pytest.raises(PyEzvizError, match=r"user ID|User ID"):
        client.enable_channel99()
    assert not snapshots and not client.export_token().get("session_id") and len(sent) == 2


def test_branded_push_migration_saves_separate_identity_across_regions_and_refresh(
    wire, monkeypatch
):
    sent, replies = wire
    snapshots: list[dict[str, Any]] = []
    feature = "ab" * 16
    client = EzvizClient(
        "user",
        "password",
        token={
            "api_url": "first.example.invalid",
            "brand": "beansview",
            "session_id": "old",
            "rf_session_id": "old-refresh",
        },
        feature_code=feature,
        on_token_updated=snapshots.append,
    )
    replies.extend(
        [
            KEY,
            {"meta": {"code": 1100}, "loginArea": {"apiDomain": REGION}},
            KEY,
            {**OK, "loginUser": {"username": "user", "userId": "uid"}},
            SERVICES,
        ]
    )
    migrated = client.enable_channel99()
    assert migrated["push_profile"] == "beansview-channel99" and migrated["user_id"] == "uid"
    assert [r.method for r in sent] == ["GET", "POST", "GET", "POST", "GET"]
    assert all("sessionId" not in r.headers for r in sent[:4])
    assert [urlsplit(r.url).hostname for r in sent] == ["first.example.invalid"] * 2 + [REGION] * 3
    restored = EzvizClient(token=json.loads(json.dumps(snapshots[-1])), feature_code=feature)
    restored.close_session()
    replies.append(ROTATED)
    restored.enable_channel99()
    assert sent[-1].headers["sessionId"] == "first" and sent[-1].method == "PUT"
    assert [urlsplit(r.url).path for r in [sent[1], sent[3], sent[-1]]] == [
        "/v3/users/login/v6",
        "/v3/users/login/v6",
        "/v3/apigateway/login",
    ]
    for request in [sent[1], sent[3], sent[-1]]:
        form = parse_qs(request.body)
        assert form["cuName"] == ["SGFzc2lv"]
        assert json.loads(form["pushRegisterJson"][0]) == [{"channel": 99}]
        assert json.loads(form["pushExtJson"][0]) == {"language": "", "protoVer": "2"}
    assert all(identity(r) == BEANS and r.headers["featureCode"] == feature for r in sent)
    assert all(r.headers["osVersion"] == "13" for r in sent)
    assert restored.export_token()["push_profile"] == "beansview-channel99"
    assert all(
        s["push_register_json"] == '[{"channel":99}]' for s in [*snapshots, restored.export_token()]
    )
    # A broker reconnect after login, refresh, or token-only restore needs no extra HTTP.
    monkeypatch.setattr("pyezvizapi.push.mqtt.PushWorker.start", lambda _: None)
    for snapshot in (migrated, restored.export_token()):
        owner = EzvizClient(token=snapshot, feature_code=feature, on_token_updated=lambda _: None)
        push = owner.get_mqtt_client()
        push.connect()
        worker = push._push_worker  # noqa: SLF001
        assert worker is not None
        run = worker.factory()
        assert isinstance(run, Channel99Session) and run.prepare is not None
        run.prepare()


@pytest.mark.parametrize("brand", ["beansview", "ezviz"])
def test_camera_key_401_rebuilds_form_with_rotated_session(monkeypatch, brand):
    calls = []

    def send(_session, request, **_opts):
        path = urlsplit(request.url).path
        calls.append(path)
        reply = requests.Response()
        reply.status_code = 200
        if path == "/v3/apigateway/login":
            payload = ROTATED
        else:
            assert path == "/api/device/query/encryptkey"
            form = parse_qs(request.body)
            expected = "first" if len(calls) == 1 else "second"
            assert form["sessionId"] == [expected] and request.headers["sessionId"] == expected
            assert form["checkcode"] == ["001234"]
            assert form["clientType"] == [request.headers["clientType"]]
            assert form["clientNo"] == [request.headers["clientNo"]]
            reply.status_code = 401 if len(calls) == 1 else 200
            payload = {"resultCode": 0, "encryptkey": "synthetic"}
        reply._content = json.dumps(payload).encode()  # noqa: SLF001
        return reply

    monkeypatch.setattr(requests.Session, "send", send)
    client = EzvizClient(
        token={
            "api_url": REGION,
            "brand": brand,
            "session_id": "first",
            "rf_session_id": "refresh",
            "service_urls": {"sysConf": []},
        }
    )
    key = client.get_cam_key("TEST", smscode="001234")
    assert key == "synthetic"
    assert calls == [
        "/api/device/query/encryptkey",
        "/v3/apigateway/login",
        "/api/device/query/encryptkey",
    ]


@pytest.mark.parametrize(
    ("section", "key", "bad"),
    [
        ("loginSession", "rfSessionId", None),
        ("loginSession", "sessionId", False),
        ("loginUser", "username", ""),
        ("loginUser", "userId", True),
        ("loginArea", "apiDomain", []),
        ("loginSession", "rfSessionId", "missing"),
    ],
)
def test_malformed_relogin_does_not_switch_account_or_discard_keys(wire, section, key, bad):
    _, replies = wire
    feature = "ab" * 16
    snapshots: list[dict[str, Any]] = []
    state = {
        "identity": hashlib.sha256(f"MOBILE:NB:old:{feature}".encode()).hexdigest(),
        "device_id": "synthetic",
    }
    client = EzvizClient(
        "new",
        "synthetic",
        token={
            "brand": "beansview",
            "push_profile": "beansview-channel99",
            "user_id": "old",
            "username": "old",
            "feature_code": feature,
            "push_state": state,
            "api_url": REGION,
            "session_id": "old-session",
            "rf_session_id": "old-rf",
            "service_urls": {"pushDasDomain": "old-lbs.invalid"},
        },
        feature_code=feature,
        on_token_updated=snapshots.append,
    )
    response: dict[str, Any] = deepcopy(
        {**OK, "loginUser": {"username": "new-alias", "userId": "new"}}
    )
    if bad == "missing":
        response[section].pop(key)
    else:
        response[section][key] = bad
    replies.extend([{"meta": {"code": 403}}, KEY, response])
    with pytest.raises(PyEzvizError):
        client.enable_channel99()
    remaining = client.export_token()
    assert remaining["username"] == remaining["user_id"] == "old"
    assert remaining["push_state"] == state
    assert remaining["service_urls"] == {"pushDasDomain": "old-lbs.invalid"}
    assert remaining["session_id"] is None and not snapshots
    # A later complete reply may replace the identity, never carrying its old keys.
    replies.extend([KEY, {**OK, "loginUser": {"username": "new-alias", "userId": "new"}}, SERVICES])
    result = client.enable_channel99()
    assert result["user_id"] == "new"
    assert all("push_state" not in snap and snap["user_id"] == "new" for snap in snapshots)
