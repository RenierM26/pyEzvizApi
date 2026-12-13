"""Offline Beans View 1.3.6.1023 wire and identity regressions."""
# ruff: noqa: SLF001 -- no live broker, sockets or real credentials

import hashlib
import json
from typing import Any
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import paho.mqtt.client as mqtt
import pytest
import requests

from pyezvizapi.client import EzvizClient
from pyezvizapi.exceptions import (
    EzvizAuthTokenExpired,
    EzvizPushFatalError,
    EzvizTokenPersistenceError,
    PyEzvizError,
)
from pyezvizapi.push.longlink import codec
from pyezvizapi.push.longlink.auth import authenticate
from pyezvizapi.push.mqtt import MQTTClient
from tests.push.test_longlink_auth import TOKEN, Peer
from tests.push.test_longlink_broker import connack, suback

PHONE = "ab" * 16
SERIAL = f"MOBILE:NB:user:{PHONE}".encode()


def saved() -> dict[str, Any]:
    return {
        "brand": "beansview",
        "push_profile": "beansview-channel99",
        "user_id": "user",
        "username": "alias",
        "feature_code": PHONE,
        "api_url": "api.example.invalid",
        "session_id": TOKEN,
        "rf_session_id": "rf",
        "service_urls": {"pushDasDomain": "lbs.example.invalid", "pushDasPort": "8777"},
    }


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr("pyezvizapi.push.mqtt.PushWorker.start", lambda _: None)
    monkeypatch.setattr(requests.Session, "send", lambda *_a, **_k: pytest.fail("unexpected HTTP"))
    monkeypatch.setattr(
        "socket.create_connection", lambda *_a, **_k: pytest.fail("unexpected socket")
    )


def attempt(push):
    push.connect()
    return push._push_worker.factory()


@pytest.mark.parametrize("expired_status", [401, 403, 200])
def test_registration_and_refresh_keep_branded_headers_path_query_and_persistence(
    monkeypatch, expired_status
):
    wire: list[requests.PreparedRequest] = []
    snapshots: list[dict[str, Any]] = []

    def send(_session, request, **opts):
        wire.append(request)
        assert opts["allow_redirects"] is False
        response = requests.Response()
        response.status_code = 200
        data: dict[str, Any]
        if len(wire) == 1:
            response.status_code = expired_status
            data = {"meta": {"code": "403"}}
        elif len(wire) == 2:
            data = {
                "meta": {"code": 200},
                "sessionInfo": {"sessionId": "new", "refreshSessionId": "rf2"},
            }
        else:
            pytest.fail("refresh already registered the current channel")
        response._content = json.dumps(data).encode()
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    owner = EzvizClient(token=saved(), feature_code=PHONE, on_token_updated=snapshots.append)
    run = attempt(owner.get_mqtt_client())
    run.prepare()
    attempt(owner.get_mqtt_client()).prepare()
    assert run.endpoint == ("lbs.example.invalid", 8777) and run.credentials_input() == "new"
    assert [(r.method, urlsplit(r.url).path) for r in wire] == [
        ("PUT", "/v3/push"),
        ("PUT", "/v3/apigateway/login"),
    ]
    for r in wire:
        assert urlsplit(r.url).hostname == "api.example.invalid"
        assert {
            k: r.headers[k]
            for k in ("appId", "customno", "clientType", "clientVersion", "clientNo", "featureCode")
        } == {
            "appId": "NB",
            "customno": "nb",
            "clientType": "2003",
            "clientVersion": "1.3.6.1023",
            "clientNo": "google",
            "featureCode": PHONE,
        }
    assert [r.headers["sessionId"] for r in wire] == [TOKEN, TOKEN]
    assert wire[0].body is None
    assert isinstance(wire[0].url, str)
    query = parse_qs(urlsplit(wire[0].url).query)
    assert query == {
        "pushRegisterJson": ['[{"channel":99}]'],
        "pushExtJson": ['{"language":"","protoVer":"2"}'],
    }
    assert not urlsplit(wire[1].url).query
    assert isinstance(wire[1].body, str)
    assert parse_qs(wire[1].body) == {
        **query,
        "featureCode": [PHONE],
        "refreshSessionId": ["rf"],
        "cuName": ["SGFzc2lv"],
    }
    assert snapshots[-1]["push_register_json"] == query["pushRegisterJson"][0]
    assert (
        snapshots[-1]["brand"] == "beansview"
        and snapshots[-1]["push_profile"] == "beansview-channel99"
    )


@pytest.mark.parametrize("status,meta", [(404, 404), (200, "400"), (307, 200), (200, None)])
def test_no_fallback_to_other_registration_on_rejection(monkeypatch, status, meta):
    calls = []

    def send(_session, request, **opts):
        calls.append(urlsplit(request.url).path)
        assert opts["allow_redirects"] is False
        r = requests.Response()
        r.url = request.url
        r.status_code = status
        r.headers["Location"] = "https://alternate.invalid/"
        r._content = json.dumps({"meta": {"code": meta}}).encode()
        return r

    monkeypatch.setattr(requests.Session, "send", send)
    push = MQTTClient(saved(), requests.Session(), feature_code=PHONE, on_token_updated=Mock())
    push.connect()
    worker = push._push_worker
    assert worker is not None
    # Exercise the real worker loop without starting a thread or waiting out backoff.
    monkeypatch.setattr(worker._stopped, "wait", lambda _: True)
    worker._run()
    with pytest.raises(EzvizPushFatalError, match="registration rejected"):
        push.raise_if_failed()
    assert calls == ["/v3/push"]
    assert push.get_push_diagnostics()["transient_failures"] == 0


def test_native_namespace_authentication_restore_subscription_and_alarm(monkeypatch):
    snapshots: list[dict[str, Any]] = []
    received: list[dict[str, Any]] = []
    owner = EzvizClient(token=saved(), feature_code=PHONE, on_token_updated=snapshots.append)
    push = owner.get_mqtt_client(on_message_callback=received.append)
    run = attempt(push)
    assert run.serial == SERIAL
    peer = Peer(serial=SERIAL)
    credentials = authenticate(peer, run.serial, run.credentials_input(), run.state, run.save)
    assert peer.commands == [1, 4, 10]
    assert [snap["push_state"]["phase"] for snap in snapshots] == [
        "creation_pending",
        "authenticated",
    ]
    restored = EzvizClient(
        token=json.loads(json.dumps(snapshots[-1])),
        feature_code=PHONE,
        on_token_updated=snapshots.append,
    )
    rotated = attempt(restored.get_mqtt_client())
    assert (
        rotated.serial == SERIAL and rotated.state["identity"] == hashlib.sha256(SERIAL).hexdigest()
    )
    assert rotated.state["device_id"] == credentials.device_id.hex()
    mqtt_client = run._client(credentials)
    assert mqtt_client._username == SERIAL and mqtt_client._client_id == credentials.device_id
    will = json.loads(codec.decrypt(credentials.session_key, bytes(mqtt_client._will_payload)))
    assert will["SubSerial"] == SERIAL.decode()
    assert mqtt_client._will_topic.rstrip(b"\0") == b"/Basic/pu2cenplt/" + SERIAL + b"/firstconnect"
    subscribe = Mock(return_value=(mqtt.MQTT_ERR_SUCCESS, 42))
    monkeypatch.setattr(mqtt_client, "subscribe", subscribe)
    connack(mqtt_client, 0)
    subscribe.assert_called_once_with("/" + SERIAL.decode() + "/#", qos=1)
    suback(mqtt_client, [1])
    assert run.ready.is_set()
    meta = b'{"Seq":1,"CmdVer":"1.0"}'
    body = b'{"alert":"test","ext":{"deviceSerial":"TEST-D210"}}'
    encrypted = codec.encrypt(credentials.session_key, len(meta).to_bytes(2, "big") + meta + body)
    msg = mqtt.MQTTMessage(topic=b"/" + SERIAL + b"/9000/1")
    msg.payload = encrypted
    mqtt_client.on_message(mqtt_client, None, msg)
    assert len(received) == 1 and push.messages_by_device["TEST-D210"] == received[0]
    wrong = mqtt.MQTTMessage(topic=b"/" + SERIAL.replace(b":NB:", b":ys7:") + b"/9000/1")
    wrong.payload = encrypted
    with pytest.raises(ValueError, match="Unexpected MQTT topic"):
        mqtt_client.on_message(mqtt_client, None, wrong)
    assert len(received) == 1


@pytest.mark.parametrize(
    "state",
    [
        {"device_id": "copied"},
        {
            "identity": hashlib.sha256(SERIAL.replace(b":NB:", b":ys7:")).hexdigest(),
            "device_id": "copied",
        },
        {
            "identity": hashlib.sha256(SERIAL.replace(b":user:", b":other:")).hexdigest(),
            "phase": "creation_pending",
        },
    ],
)
def test_foreign_or_unbound_saved_keys_never_reach_registration_or_lbs(state):
    token = saved()
    token["push_state"] = state
    push = MQTTClient(
        token,
        requests.Session(),
        feature_code=PHONE,
        on_token_updated=Mock(),
    )
    with pytest.raises(EzvizPushFatalError, match="identity"):
        push.connect()
    assert push.get_push_diagnostics()["attempts"] == 0


@pytest.mark.parametrize("marker", ["brand", "push_profile"])
def test_changed_brand_or_marker_invalidates_inflight_attempt(marker):
    token = saved()
    persist = Mock()
    push = MQTTClient(token, requests.Session(), feature_code=PHONE, on_token_updated=persist)
    run = attempt(push)
    token.pop(marker)
    assert not run.is_current()
    run.prepare()
    with pytest.raises(PyEzvizError, match="credentials changed"):
        run.save({"phase": "creation_pending"})
    persist.assert_not_called()
    worker = push._push_worker
    assert worker is not None
    with pytest.raises(PyEzvizError):
        worker.factory()


@pytest.mark.parametrize("user", ["x" * 33, "a:b", "", None])
def test_branded_login_refuses_unrepresentable_native_user_ids(user):
    token = saved()
    token["user_id"] = user
    push = MQTTClient(
        token,
        requests.Session(),
        feature_code=PHONE,
        on_token_updated=Mock(),
    )
    with pytest.raises(PyEzvizError):
        push.connect()


def test_new_installation_cannot_adopt_branded_push_token():
    with pytest.raises(EzvizAuthTokenExpired, match="feature code"):
        EzvizClient(token=saved(), feature_code="cd" * 16)


@pytest.mark.parametrize("previous", [None, '[{"channel":1}]'])
def test_update_once_then_skip_on_reconnect_and_disk_restore(monkeypatch, previous):
    token = saved()
    if previous is not None:
        token["push_register_json"] = previous
    snapshots: list[dict[str, Any]] = []
    push = MQTTClient(
        token, requests.Session(), feature_code=PHONE, on_token_updated=snapshots.append
    )
    calls = []

    def send(_session, request, **_opts):
        calls.append(urlsplit(request.url).path)
        response = requests.Response()
        response.status_code = 200
        response._content = b'{"meta":{"code":"200"}}'
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    attempt(push).prepare()
    attempt(push).prepare()
    restored = MQTTClient(
        json.loads(json.dumps(snapshots[-1])),
        requests.Session(),
        feature_code=PHONE,
        on_token_updated=snapshots.append,
    )
    attempt(restored).prepare()
    assert calls == ["/v3/push"] and len(snapshots) == 1
    assert token["push_register_json"] == snapshots[0]["push_register_json"] == '[{"channel":99}]'


@pytest.mark.parametrize("status,code", [(429, 400), (503, None), (200, "503"), (408, 200)])
def test_temporary_update_retried_then_broker_attempted(monkeypatch, status, code):
    updates = []

    def send(_session, request, **_opts):
        updates.append(urlsplit(request.url).path)
        response = requests.Response()
        response.status_code = status if len(updates) == 1 else 200
        response._content = json.dumps(
            {"meta": {"code": code if len(updates) == 1 else "200"}}
        ).encode()
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    # This sentinel ends the real worker as soon as it moves past HTTP; no socket opens.
    socket = Mock(side_effect=EzvizPushFatalError("offline LBS reached"))
    monkeypatch.setattr("socket.create_connection", socket)
    snapshots: list[dict[str, Any]] = []
    push = MQTTClient(
        saved(), requests.Session(), feature_code=PHONE, on_token_updated=snapshots.append
    )
    push.connect()
    worker = push._push_worker
    assert worker is not None
    monkeypatch.setattr(worker._stopped, "wait", Mock(side_effect=[False, True]))
    worker._run()
    with pytest.raises(EzvizPushFatalError, match="offline LBS reached"):
        push.raise_if_failed()
    assert updates == ["/v3/push"] * 2 and len(snapshots) == 1
    assert push.get_push_diagnostics()["transient_failures"] == 1
    socket.assert_called_once()


def test_branded_registration_business_404_is_not_retried(monkeypatch):
    response = requests.Response()
    response.status_code = 200
    response._content = b'{"meta":{"code":404}}'
    send = Mock(return_value=response)
    monkeypatch.setattr(requests.Session, "send", send)
    persist = Mock()
    run = attempt(
        MQTTClient(saved(), requests.Session(), feature_code=PHONE, on_token_updated=persist)
    )
    wait = Mock(return_value=False)
    monkeypatch.setattr(run._closed, "wait", wait)
    with pytest.raises(EzvizPushFatalError, match="registration rejected"):
        run.prepare()
    wait.assert_not_called()
    send.assert_called_once()
    persist.assert_not_called()


def test_failed_or_superseded_update_does_not_mark_registration_saved(monkeypatch):
    token = saved()
    saver = Mock(side_effect=OSError("storage unavailable"))
    push = MQTTClient(token, requests.Session(), feature_code=PHONE, on_token_updated=saver)
    response = requests.Response()
    response.status_code = 200
    response._content = b'{"meta":{"code":200}}'
    monkeypatch.setattr(requests.Session, "send", lambda *_a, **_k: response)
    with pytest.raises(EzvizTokenPersistenceError):
        attempt(push).prepare()
    assert "push_register_json" not in token

    def rotated(*_args, **_kwargs):
        token["session_id"] = "new-session"
        return response

    monkeypatch.setattr(requests.Session, "send", rotated)
    attempt(push).prepare()
    assert "push_register_json" not in token and saver.call_count == 1


@pytest.mark.parametrize(
    "binding", ["missing", "wrong_brand", "wrong_account", "wrong_installation"]
)
def test_saved_key_binding_rejected_before_login_transport_or_persistence(monkeypatch, binding):
    token = saved()
    serial = {
        "missing": b"",
        "wrong_brand": SERIAL.replace(b":NB:", b":ys7:"),
        "wrong_account": SERIAL.replace(b":user:", b":other:"),
        "wrong_installation": SERIAL.replace(PHONE.encode(), b"cd" * 16),
    }[binding]
    state = {"device_id": "synthetic"}
    if serial:
        state["identity"] = hashlib.sha256(serial).hexdigest()
    token["push_state"] = state
    token.pop("service_urls")  # The binding can and must be checked without discovery.
    persist = Mock()
    monkeypatch.setattr(requests, "session", lambda: pytest.fail("constructed transport"))
    with pytest.raises(EzvizPushFatalError, match="identity"):
        EzvizClient(token=token, feature_code=PHONE, on_token_updated=persist)
    persist.assert_not_called()


def test_in_memory_push_state_rechecked_before_refresh():
    owner = EzvizClient(token=saved(), feature_code=PHONE, on_token_updated=Mock())
    owner._token["push_state"] = {"identity": "changed"}
    with pytest.raises(EzvizPushFatalError, match="identity"):
        owner.enable_channel99()


@pytest.mark.parametrize(
    "status,code,temporary",
    [
        (404, 200, False),
        (307, 200, False),
        (200, "400", False),
        (200, None, False),
        (200, 200, False),  # a success without valid credentials
        (429, None, True),
        (503, None, True),
        (200, "503", True),
    ],
)
def test_refresh_failure_policy_reaches_worker_without_rotation(
    monkeypatch, status, code, temporary
):
    calls = []

    def send(_session, request, **opts):
        calls.append(urlsplit(request.url).path)
        assert opts["allow_redirects"] is False
        response = requests.Response()
        if len(calls) == 1:
            response.status_code = 200
            payload = {"meta": {"code": "401"}}
        else:
            response.status_code = status
            payload = {"meta": {"code": code}}
            if status == 307:  # never install even a success-looking redirect envelope
                payload["sessionInfo"] = {"sessionId": "wrong", "refreshSessionId": "wrong"}
        response._content = json.dumps(payload).encode()
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    token, store = saved(), Mock()
    push = MQTTClient(token, requests.Session(), feature_code=PHONE, on_token_updated=store)
    push.connect()
    worker = push._push_worker
    assert worker is not None
    monkeypatch.setattr(worker._stopped, "wait", lambda _: True)
    worker._run()
    if temporary:
        push.raise_if_failed()
        assert push.get_push_diagnostics()["transient_failures"] == 1
    else:
        with pytest.raises(EzvizPushFatalError):
            push.raise_if_failed()
        assert push.get_push_diagnostics()["transient_failures"] == 0
    assert calls == ["/v3/push", "/v3/apigateway/login"]
    assert token["session_id"] == TOKEN and "push_register_json" not in token
    store.assert_not_called()
