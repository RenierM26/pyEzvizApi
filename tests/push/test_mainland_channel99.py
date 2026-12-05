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
from pyezvizapi.push.longlink.auth import authenticate
from pyezvizapi.push.longlink.profile import profile_for_token
from pyezvizapi.push.mqtt import MQTTClient
from tests.push.test_branded_channel99 import PHONE, attempt
from tests.push.test_longlink_auth import TOKEN, Peer

MARKER = '[{"channel":"99"}]'
SERIAL = f"MOBILE:ys7:test-user:{PHONE}".encode()


def saved():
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
    run.prepare()
    assert run.is_current() and run.credentials_input() == ("rotated" if expired else TOKEN)
    assert snapshots[-1]["push_register_json"] == MARKER
    restored = EzvizClient(
        token=snapshots[-1], feature_code=PHONE, on_token_updated=snapshots.append
    )
    attempt(restored.get_mqtt_client()).prepare()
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
    assert parse_qs(wire[0].body) == {"pushRegisterJson": [MARKER]}
    if expired:
        assert wire[1].headers["refreshSession"] == "old-refresh"
        assert parse_qs(wire[1].body)["pushRegisterJson"] == [MARKER]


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
    run.prepare()
