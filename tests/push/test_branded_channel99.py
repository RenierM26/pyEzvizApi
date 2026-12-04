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
from pyezvizapi.exceptions import EzvizAuthTokenExpired, EzvizPushFatalError, PyEzvizError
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
            data = {"meta": {"code": 403}}
        elif len(wire) == 2:
            data = {
                "meta": {"code": 200},
                "sessionInfo": {"sessionId": "new", "refreshSessionId": "rf2"},
            }
        else:
            assert len(wire) == 3 and snapshots[-1]["rf_session_id"] == "rf2"
            data = {"meta": {"code": 200}}
        response._content = json.dumps(data).encode()
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    owner = EzvizClient(token=saved(), feature_code=PHONE, on_token_updated=snapshots.append)
    run = attempt(owner.get_mqtt_client())
    run.prepare()
    assert run.endpoint == ("lbs.example.invalid", 8777) and run.credentials_input() == "new"
    assert [(r.method, urlsplit(r.url).path) for r in wire] == [
        ("PUT", "/v3/push"),
        ("PUT", "/v3/apigateway/login"),
        ("PUT", "/v3/push"),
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
    assert [r.headers["sessionId"] for r in wire] == [TOKEN, TOKEN, "new"]
    for r in (wire[0], wire[2]):
        assert r.body is None
        assert isinstance(r.url, str)
        query = parse_qs(urlsplit(r.url).query)
        assert query == {
            "pushRegisterJson": ['[{"channel":99}]'],
            "pushExtJson": ['{"language":"","protoVer":"2"}'],
        }
    assert not urlsplit(wire[1].url).query
    assert isinstance(wire[1].body, str)
    assert parse_qs(wire[1].body) == {**query, "featureCode": [PHONE], "refreshSessionId": ["rf"]}
    assert (
        snapshots[-1]["brand"] == "beansview"
        and snapshots[-1]["push_profile"] == "beansview-channel99"
    )


@pytest.mark.parametrize("status,meta", [(404, 404), (200, 400), (307, 200)])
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
    run = attempt(push)
    with pytest.raises((PyEzvizError, requests.HTTPError)):
        run.prepare()
    assert calls == ["/v3/push"]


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
