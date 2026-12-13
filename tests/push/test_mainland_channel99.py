"""Offline mainland channel-99 registration, reconnect and credential binding."""
# ruff: noqa: SLF001 -- run a single worker attempt with no live sockets

import hashlib
import json
from typing import Any
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from pyezvizapi.client import EzvizClient
from pyezvizapi.constants import MAINLAND_CHANNEL99_PROFILE, MAINLAND_PROFILE
from pyezvizapi.exceptions import EzvizAuthVerificationCode, EzvizPushFatalError
from pyezvizapi.push.longlink.auth import authenticate
from pyezvizapi.push.longlink.profile import profile_for_token
from pyezvizapi.push.longlink.session import Channel99Session
from pyezvizapi.push.mqtt import MQTTClient
from tests.push.test_branded_channel99 import PHONE
from tests.push.test_longlink_auth import TOKEN, Peer

MARKER = '[{"channel":99}]'
SERIAL = f"MOBILE:ys7:test-user:{PHONE}".encode()


def attempt(push: MQTTClient) -> Channel99Session:
    push.connect()
    assert push._push_worker is not None
    session = push._push_worker.factory()
    assert isinstance(session, Channel99Session)
    return session


def prepare(session: Channel99Session) -> None:
    assert session.prepare is not None
    session.prepare()


def saved() -> dict[str, Any]:
    return {
        "brand": "ezviz-cn",
        "api_url": "api.ys7.com",
        "push_profile": "ezviz-cn-channel99",
        "session_id": TOKEN,
        "rf_session_id": "old-refresh",
        "user_id": "test-user",
        "username": "test-alias",
        "feature_code": PHONE,
        "service_urls": {"pushDasDomain": "lbs.invalid", "pushDasPort": 8666},
    }


def registration_response(code: int | str, *, status: int = 200) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps({"meta": {"code": code}}).encode()
    return response


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr("pyezvizapi.push.mqtt.PushWorker.start", lambda _: None)
    monkeypatch.setattr(requests.Session, "send", lambda *_a, **_k: pytest.fail("unexpected HTTP"))
    monkeypatch.setattr("socket.create_connection", lambda *_a, **_k: pytest.fail("unexpected LBS"))


@pytest.mark.parametrize("expired", [False, True])
def test_mainland_update_is_form_only_and_not_repeated_after_success(monkeypatch, expired):
    token = saved()
    snapshots: list[dict[str, Any]] = []
    wire = []

    def send(_session, request, **kwargs):
        assert not kwargs["allow_redirects"]
        wire.append(request)
        response = requests.Response()
        response.status_code = 200
        data: dict[str, Any] = {"meta": {"code": 200}}
        if expired and len(wire) == 1:
            response.status_code = 401
        elif len(wire) == 2:
            data["sessionInfo"] = {"sessionId": "rotated", "refreshSessionId": "new-refresh"}
        response._content = json.dumps(data).encode()
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    owner = EzvizClient(token=token, feature_code=PHONE, on_token_updated=snapshots.append)
    run = attempt(owner.get_mqtt_client())
    prepare(run)
    assert run.is_current() and run.credentials_input() == ("rotated" if expired else TOKEN)
    assert snapshots[-1]["push_register_json"] == MARKER
    restored = EzvizClient(
        token=snapshots[-1], feature_code=PHONE, on_token_updated=snapshots.append
    )
    prepare(attempt(restored.get_mqtt_client()))
    assert [urlsplit(r.url).path for r in wire] == (
        ["/v3/push/token", "/v3/apigateway/login"] if expired else ["/v3/push/token"]
    )
    for r in wire:
        assert r.method == "PUT" and not urlsplit(r.url).query
        assert urlsplit(r.url).hostname == "api.ys7.com"
        assert r.headers["clientName"] == "Hassio"
        assert r.headers["Content-Type"] == "application/x-www-form-urlencoded"
        assert (r.headers["featureCode"], r.headers["clientNo"], r.headers["appId"]) == (
            PHONE,
            "web_site",
            "ys7",
        )
    assert wire[0].headers["sessionId"] == TOKEN and "refreshSession" not in wire[0].headers
    for name in ("customno", "language", "lang", "ssid"):
        assert name not in wire[0].headers
        if expired:
            assert name in wire[1].headers  # Never clear the session's refresh defaults.
    assert parse_qs(wire[0].body, keep_blank_values=True) == {"pushRegisterJson": [MARKER]}
    if expired:
        assert wire[1].headers["refreshSession"] == "old-refresh"
        assert parse_qs(wire[1].body)["pushRegisterJson"] == [MARKER]


def test_cached_mainland_registration_skips_http_session_copy(monkeypatch):
    token = {**saved(), "push_register_json": MARKER}
    push = MQTTClient(token, requests.Session(), feature_code=PHONE, on_token_updated=Mock())
    run = attempt(push)
    monkeypatch.setattr(
        push, "_channel99_http_session", lambda _: pytest.fail("unnecessary HTTP session copy")
    )
    assert run.prepare is not None
    endpoint = run.prepare()
    assert endpoint == ("lbs.invalid", 8666)


def test_mainland_saved_string_channel_updates_once_without_password(monkeypatch):
    token = {**saved(), "push_register_json": '[{"channel":"99"}]'}
    snapshots: list[dict[str, Any]] = []
    send = Mock(return_value=registration_response(200))
    monkeypatch.setattr(requests.Session, "send", send)
    push = MQTTClient(
        token, requests.Session(), feature_code=PHONE, on_token_updated=snapshots.append
    )
    prepare(attempt(push))
    prepare(attempt(push))
    restored = MQTTClient(
        json.loads(json.dumps(snapshots[0])),
        requests.Session(),
        feature_code=PHONE,
        on_token_updated=snapshots.append,
    )
    prepare(attempt(restored))
    send.assert_called_once()
    request = send.call_args.args[0]
    assert (request.method, request.url) == ("PUT", "https://api.ys7.com/v3/push/token")
    assert parse_qs(request.body) == {"pushRegisterJson": [MARKER]}
    assert token == {**saved(), "push_register_json": MARKER}
    assert snapshots == [token]


@pytest.mark.parametrize("second_code", [200, 404, 401])
def test_mainland_registration_retries_business_404_only_once(monkeypatch, second_code):
    token = saved()
    snapshots: list[dict[str, Any]] = []
    replies = [registration_response("404"), registration_response(second_code)]
    if second_code == 401:
        refreshed = registration_response(200)
        refreshed._content = json.dumps(
            {
                "meta": {"code": 200},
                "sessionInfo": {"sessionId": "rotated", "refreshSessionId": "new-refresh"},
            }
        ).encode()
        replies.append(refreshed)
    send = Mock(side_effect=replies)
    monkeypatch.setattr(requests.Session, "send", send)
    run = attempt(
        MQTTClient(token, requests.Session(), feature_code=PHONE, on_token_updated=snapshots.append)
    )
    wait = Mock(return_value=False)
    monkeypatch.setattr(run._closed, "wait", wait)
    if second_code == 404:
        with pytest.raises(EzvizPushFatalError, match="registration rejected"):
            prepare(run)
        assert token == saved() and not snapshots
    else:
        prepare(run)
        assert token["push_register_json"] == MARKER and snapshots == [token]
    wait.assert_called_once_with(5)
    wire = [call.args[0] for call in send.call_args_list]
    assert len(wire) == len(replies)
    for request in wire[:2]:
        assert (request.method, request.url) == ("PUT", "https://api.ys7.com/v3/push/token")
        assert parse_qs(request.body) == {"pushRegisterJson": [MARKER]}
        assert request.headers["sessionId"] == TOKEN
    if second_code == 401:
        assert urlsplit(wire[2].url).path == "/v3/apigateway/login"
        assert run.credentials_input() == "rotated"


def test_mainland_registration_http_404_is_fatal_without_retry(monkeypatch):
    token = saved()
    persist = Mock()
    send = Mock(return_value=registration_response(404, status=404))
    monkeypatch.setattr(requests.Session, "send", send)
    run = attempt(
        MQTTClient(token, requests.Session(), feature_code=PHONE, on_token_updated=persist)
    )
    wait = Mock(return_value=False)
    monkeypatch.setattr(run._closed, "wait", wait)
    with pytest.raises(EzvizPushFatalError, match="registration rejected"):
        prepare(run)
    wait.assert_not_called()
    send.assert_called_once()
    persist.assert_not_called()
    assert token == saved()


@pytest.mark.parametrize("shutdown", [True, False])
def test_mainland_registration_stops_if_closed_or_superseded_during_wait(monkeypatch, shutdown):
    token = saved()
    persist = Mock()
    send = Mock(return_value=registration_response(404))
    monkeypatch.setattr(requests.Session, "send", send)
    run = attempt(
        MQTTClient(token, requests.Session(), feature_code=PHONE, on_token_updated=persist)
    )

    def interrupt(delay):
        assert delay == 5
        if shutdown:
            run.close()
        else:
            token["session_id"] = "new-session"
        return run._closed.is_set()

    monkeypatch.setattr(run._closed, "wait", interrupt)
    assert run.prepare is not None and run.prepare() is None
    send.assert_called_once()
    persist.assert_not_called()
    assert "push_register_json" not in token


def test_mainland_keys_persist_separate_brand_with_unchanged_wire_namespace():
    token = saved()
    assert profile_for_token({"brand": "ezviz-cn", "api_url": token["api_url"]}) is MAINLAND_PROFILE
    assert profile_for_token(token) is MAINLAND_CHANNEL99_PROFILE
    snapshots: list[dict[str, Any]] = []
    push = MQTTClient(
        token, requests.Session(), feature_code=PHONE, on_token_updated=snapshots.append
    )
    run = attempt(push)
    assert run.serial == SERIAL
    credentials = authenticate(
        Peer(serial=SERIAL), run.serial, run.credentials_input(), run.state, run.save
    )
    assert run._client(credentials)._username == SERIAL
    assert [s["push_state"]["phase"] for s in snapshots] == ["creation_pending", "authenticated"]
    for snapshot in snapshots:
        assert snapshot["push_state"]["account_brand"] == "ezviz-cn"
        assert snapshot["push_state"]["identity"] == hashlib.sha256(SERIAL).hexdigest()
    restored = EzvizClient(token=snapshots[-1], feature_code=PHONE, on_token_updated=Mock())
    assert attempt(restored.get_mqtt_client()).state["device_id"] == credentials.device_id.hex()


def test_changed_host_stops_pending_registration_before_sending_credentials():
    token = saved()
    push = MQTTClient(token, requests.Session(), feature_code=PHONE, on_token_updated=Mock())
    run = attempt(push)
    token["api_url"] = "alternate.invalid"
    assert not run.is_current()
    prepare(run)


def test_mainland_refresh_challenge_stops_worker_without_retry(monkeypatch):
    calls = []

    def send(_session, request, **_kwargs):
        calls.append(urlsplit(request.url).path)
        response = requests.Response()
        response.status_code = 401 if len(calls) == 1 else 200
        response._content = b'{"meta":{"code":6002}}'
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    token = saved()
    persist = Mock()
    push = MQTTClient(token, requests.Session(), feature_code=PHONE, on_token_updated=persist)
    push.connect()
    worker = push._push_worker
    assert worker is not None
    monkeypatch.setattr(worker._stopped, "wait", lambda _: True)
    worker._run()
    with pytest.raises(EzvizPushFatalError, match="verification") as failure:
        push.raise_if_failed()
    assert isinstance(failure.value.__cause__, EzvizAuthVerificationCode)
    assert failure.value.__cause__.code == 6002
    assert calls == ["/v3/push/token", "/v3/apigateway/login"]
    assert token == saved() and push.get_push_diagnostics()["transient_failures"] == 0
    persist.assert_not_called()


def test_reconnect_uses_updated_discovery_not_superseded_endpoint():
    token = saved()
    push = MQTTClient(token, requests.Session(), feature_code=PHONE, on_token_updated=Mock())
    run = attempt(push)
    token["service_urls"]["pushDasDomain"] = "new-lbs.invalid"
    assert not run.is_current()
    prepare(run)
    assert attempt(push).endpoint == ("new-lbs.invalid", 8666)
