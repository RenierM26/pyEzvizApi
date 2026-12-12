"""MQTT wire profile and delivery semantics, with no external services."""
# ruff: noqa: SLF001

from collections.abc import Callable
import json
from threading import Event
from typing import cast
from unittest.mock import Mock

import paho.mqtt.client as mqtt
from paho.mqtt.enums import _ConnectionState
import pytest
import requests

from pyezvizapi.constants import DeviceSwitchType
from pyezvizapi.devices.intercom_events import normalize_intercom_event
from pyezvizapi.exceptions import EzvizPushFatalError
from pyezvizapi.push.longlink import codec as wire
from pyezvizapi.push.longlink.auth import PushCredentials
from pyezvizapi.push.longlink.session import Channel99Session
from pyezvizapi.push.mqtt import MQTTClient
from pyezvizapi.push.notifications import (
    DefenceSettingEvent,
    StatusLedEvent,
    SwitchStatusEvent,
    normalize_defence_setting_event,
    normalize_status_led_event,
    normalize_switch_status_event,
)
from pyezvizapi.push.paho import set_keepalive

SERIAL = b"MOBILE:ys7:synthetic-user:synthetic-phone"
KEY = bytes(range(16))


def make_message(topic: str, payload: bytes | bytearray) -> mqtt.MQTTMessage:
    result = mqtt.MQTTMessage(topic=topic.encode())
    # Paho types payload as bytes; this fixture also exercises bytearray delivery.
    result.payload = cast(bytes, payload)
    return result


def session(callback: Callable[[bytes], None]) -> Channel99Session:
    return Channel99Session(
        ("example.invalid", 8777), SERIAL, lambda: "token", {}, lambda state: None, callback
    )


def test_native_connect_profile() -> None:
    credentials = PushCredentials(bytes(range(32)), KEY, KEY, {})
    client = session(Mock())._client(credentials)
    assert client._client_id == credentials.device_id
    assert client._username == SERIAL
    assert client._password is None
    assert client._clean_session is True
    assert len(client._will_topic) == 128
    assert client._will_qos == 1
    assert client._will_retain is True
    will = json.loads(wire.decrypt(KEY, bytes(client._will_payload)))
    assert will["SubSerial"] == SERIAL.decode()


def test_diagnostics_exclude_endpoint_identity_and_credentials() -> None:
    connection = session(Mock())
    connection.ready.set()
    connection.last_connect_reason = 0
    snapshot = connection.diagnostics()
    assert snapshot == {
        "transport": "idle",
        "ready": True,
        "closed": False,
        "connect_reason": 0,
        "subscribe_reasons": None,
        "disconnect_reason": None,
        "loop_result": None,
        "failure_type": None,
    }
    assert "serial" not in snapshot
    assert "endpoint" not in snapshot


@pytest.mark.parametrize("mutable_payload", [False, True])
def test_direct_event_delivery_does_not_publish_application_reply(mutable_payload: bool) -> None:
    callback = Mock()
    client = Mock()
    body = b'{"ext":"synthetic,1,2,3,4","alert":"test"}'
    metadata = b'{"Seq":42,"CmdVer":"1.0"}'
    encrypted = wire.encrypt(KEY, len(metadata).to_bytes(2, "big") + metadata + body)
    message = make_message(
        topic=f"/{SERIAL.decode()}/9000/1",
        payload=bytearray(encrypted) if mutable_payload else encrypted,
    )
    session(callback)._receive(client, message, KEY)
    callback.assert_called_once_with(body)
    client.publish.assert_not_called()


def test_control_message_changes_keepalive_without_callback() -> None:
    callback = Mock()
    client = Mock()
    meta = b'{"Seq":1,"CmdVer":"1.0"}'
    body = b'{"KeepAlive":{"Interval":60}}'
    message = make_message(
        topic=f"/{SERIAL.decode()}/1000/1",
        payload=wire.encrypt(KEY, len(meta).to_bytes(2, "big") + meta + body),
    )
    session(callback)._receive(client, message, KEY)
    assert client._keepalive == 60
    callback.assert_not_called()
    client.publish.assert_not_called()


@pytest.mark.parametrize("dns_first", [True, False])
def test_control_bodies_do_not_replace_a_device_notification(dns_first: bool) -> None:
    """A control with no Interval leaves the negotiated keepalive unchanged."""
    serial = "TESTCAM001"
    notification = {
        "pushTime": 123456,
        "ext": {
            "x-type": "devStatus",
            "deviceSerial": serial,
            "localIndex": "0",
            "key": "switch_3",
            "value": True,
            "messageServerTime": 123450,
            "version": "synthetic",
        },
    }
    dns = {
        "HttpDNS": {
            "enable": 1,
            "httpDNS": "resolver.invalid",
            "exception": [{"addr": "example.invalid"}],
        }
    }
    keepalive = {"KeepAlive": {"Interval": 30}}
    controls = [dns, keepalive] if dns_first else [keepalive, dns]
    seen = Mock()
    broker = Mock(_keepalive=60)
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=seen)
        connection = session(sdk._handle_payload)
        for seq, obj in enumerate([notification, *controls], start=1):
            metadata = json.dumps(
                {"CmdVer": "1.0", "Seq": seq, "isCrypto": 0, "Compress": ""}
            ).encode()
            body = json.dumps(obj).encode()
            frame = wire.encrypt(KEY, len(metadata).to_bytes(2, "big") + metadata + body)
            domain = 9000 if obj is notification else 1000
            message = make_message(f"/{SERIAL.decode()}/{domain}/1", frame)
            connection._receive(broker, message, KEY)
            assert sdk.messages_by_device[serial] == notification
            if obj is dns and dns_first:
                assert broker._keepalive == 60

    assert broker._keepalive == 30
    seen.assert_called_once_with(notification)
    assert normalize_status_led_event(seen.call_args.args[0]) == StatusLedEvent(serial, True)
    broker.publish.assert_not_called()


def test_stop_during_registration_prevents_later_socket_creation(monkeypatch) -> None:
    connection = session(Mock())
    connection.prepare = connection.close
    create = Mock(side_effect=AssertionError("Must not open socket after stop"))
    monkeypatch.setattr("pyezvizapi.push.longlink.session.socket.create_connection", create)
    connection.run(Event())
    create.assert_not_called()


def test_superseded_identity_stops_before_registration():
    connection = session(Mock())
    connection.is_current = lambda: False
    prepare = Mock()
    connection.prepare = prepare
    connection.run(Event())
    prepare.assert_not_called()


@pytest.mark.parametrize("superseded", [False, True])
def test_prepare_rejection_is_fatal_only_for_current_credentials(
    monkeypatch, superseded
):
    current = True
    connection = session(Mock())
    connection.is_current = lambda: current

    def reject():
        nonlocal current
        if superseded:
            current = False
        raise EzvizPushFatalError("stale registration rejection")

    connection.prepare = reject
    create = Mock(side_effect=AssertionError("Must not open socket after registration failure"))
    monkeypatch.setattr("pyezvizapi.push.longlink.session.socket.create_connection", create)

    if superseded:
        connection.run(Event())
    else:
        with pytest.raises(EzvizPushFatalError, match="stale registration rejection"):
            connection.run(Event())
    create.assert_not_called()


@pytest.mark.parametrize("superseded", [False, True])
def test_auth_rejection_is_fatal_only_for_current_credentials(monkeypatch, superseded):
    current = True
    connection = session(Mock())
    connection.is_current = lambda: current

    class FakeLbs:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def close(self):
            return None

    monkeypatch.setattr(
        "pyezvizapi.push.longlink.session.socket.create_connection", lambda *_args, **_kwargs: Mock()
    )
    monkeypatch.setattr("pyezvizapi.push.longlink.session.LbsConnection", lambda _sock: FakeLbs())

    def reject(*_args, **_kwargs):
        nonlocal current
        if superseded:
            current = False
        raise EzvizPushFatalError("stale authentication rejection")

    monkeypatch.setattr("pyezvizapi.push.longlink.session.authenticate", reject)

    if superseded:
        connection.run(Event())
    else:
        with pytest.raises(EzvizPushFatalError, match="stale authentication rejection"):
            connection.run(Event())


def test_paho_adapter_changes_actual_ping_deadline(monkeypatch) -> None:
    monkeypatch.setattr(mqtt, "time_func", lambda: 100)
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
    client._state = _ConnectionState.MQTT_CS_CONNECTED
    client._sock = Mock()
    ping = Mock()
    monkeypatch.setattr(client, "_send_pingreq", ping)
    monkeypatch.setattr(mqtt, "time_func", lambda: 145)
    set_keepalive(client, 60)
    client._check_keepalive()
    ping.assert_not_called()
    monkeypatch.setattr(mqtt, "time_func", lambda: 160)
    client._check_keepalive()
    ping.assert_called_once()
    client._sock = None


def test_oversized_mutable_payload_is_rejected_before_snapshot() -> None:
    class OversizedPayload(bytearray):
        def __bytes__(self) -> bytes:
            raise AssertionError("Oversized payload must not be copied")

    callback = Mock()
    message = make_message(f"/{SERIAL.decode()}/9000/1", OversizedPayload(65537))
    session(callback)._receive(Mock(), message, KEY)
    callback.assert_not_called()


@pytest.mark.parametrize("family", ["alarm", "call", "control"])
def test_encrypted_intercom_notification_reaches_decoded_cache_without_reply(family):
    """Synthetic encrypted broker frame -> SDK callback/cache -> event adapter."""
    if family == "alarm":
        ext = ",".join(["1", "2026-11-15 12:00:00", "INTERCOM", "0", "10242", "", "", "", "Card", "0", "", "0", "", "0", "", "event-id", ""])
    elif family == "call":
        ext = ",".join(["14", "2026-11-15+12:00:00", "INTERCOM", "0", "1", "call-id", "0", "", "0", "", "0"])
    else:
        ext = json.dumps({"x-type": "devStatus", "version": "v4", "deviceSerial": "INTERCOM", "localIndex": "0", "key": "switch_611", "value": False})
    body = json.dumps({"ext": ext}).encode()
    metadata = b'{"Seq":42,"CmdVer":"1.0"}'
    frame = wire.encrypt(KEY, len(metadata).to_bytes(2, "big") + metadata + body)
    seen = Mock()
    sdk = MQTTClient({"username": "test"}, requests.Session(), on_message_callback=seen)
    connection = session(sdk._handle_payload)
    broker = Mock()
    connection._receive(broker, make_message(f"/{SERIAL.decode()}/9000/1", frame), KEY)
    seen.assert_called_once()
    decoded = seen.call_args.args[0]
    assert sdk.messages_by_device["INTERCOM"] == decoded
    event = normalize_intercom_event(decoded)
    if family == "alarm":
        assert event is not None and event.method == "rfid"
        assert event.event_id == "event-id"
    else:
        assert event is None
    broker.publish.assert_not_called()


@pytest.mark.parametrize("alarm_first", [True, False])
def test_husky_alarm_and_led_share_one_notification_route(alarm_first: bool) -> None:
    """Encrypted mixed events keep distinct schemas regardless of arrival order."""
    serial = "TESTCAM001"
    alarm = ",".join(
        ["1", "2026-12-12 11:00:00", serial, "1", "10002", "", "", "", "", "0",
         "synthetic-file", "", "", "", "", "synthetic-message"]
    )
    led = {
        "x-type": "devStatus",
        "deviceSerial": serial,
        "localIndex": "0",
        "key": "switch_3",
        "value": False,
    }
    payloads = [alarm, led] if alarm_first else [led, alarm]
    seen = Mock()
    broker = Mock()
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=seen)
        connection = session(sdk._handle_payload)
        topic = f"/{SERIAL.decode()}/9000/1"
        for seq, ext in enumerate(payloads, start=1):
            metadata = json.dumps({"Seq": seq, "CmdVer": "1.0"}).encode()
            body = json.dumps({"ext": ext}).encode()
            frame = wire.encrypt(KEY, len(metadata).to_bytes(2, "big") + metadata + body)
            connection._receive(broker, make_message(topic, frame), KEY)

    assert seen.call_count == 2
    received_alarm, received_led = [
        call.args[0] for call in (seen.call_args_list if alarm_first else seen.call_args_list[::-1])
    ]
    assert received_alarm["ext"]["channel_type"] == 1
    assert received_alarm["ext"]["channel_no"] == 1
    assert received_alarm["ext"]["alert_type_code"] == 10002
    assert received_alarm["ext"]["msgId"] == "synthetic-message"
    assert normalize_status_led_event(received_alarm) is None
    assert received_led["ext"] == led
    assert normalize_status_led_event(received_led) == StatusLedEvent(serial, False)
    assert sdk.messages_by_device[serial] == seen.call_args.args[0]
    broker.publish.assert_not_called()


@pytest.mark.parametrize("encode_ext", [False, True])
@pytest.mark.parametrize(
    ("key", "value", "switch", "defence"),
    [
        ("switch_22", False, SwitchStatusEvent("TESTCAM001", DeviceSwitchType.SOUND, False), None),
        ("defence_setting", {"status": 1}, None, DefenceSettingEvent("TESTCAM001", True)),
        ("switch_10", True, None, None),
    ],
)
def test_husky_notification_dispatch_is_separate_from_setting_recognition(
    encode_ext: bool,
    key: str,
    value: object,
    switch: SwitchStatusEvent | None,
    defence: DefenceSettingEvent | None,
) -> None:
    """Even an unmapped setting reaches the callback on the notification route."""
    ext = {
        "x-type": "devStatus",
        "deviceSerial": "TESTCAM001",
        "localIndex": "0",
        "key": key,
        "value": value,
    }
    body = json.dumps({"ext": json.dumps(ext) if encode_ext else ext}).encode()
    metadata = b'{"Seq":17,"CmdVer":"1.0"}'
    frame = wire.encrypt(KEY, len(metadata).to_bytes(2, "big") + metadata + body)
    seen = Mock()
    broker = Mock()
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=seen)
        connection = session(sdk._handle_payload)
        # Synthetic, unhandled domain: the same JSON alone cannot trigger a callback.
        connection._receive(broker, make_message(f"/{SERIAL.decode()}/9999/1", frame), KEY)
        seen.assert_not_called()
        assert not sdk.messages_by_device
        connection._receive(broker, make_message(f"/{SERIAL.decode()}/9000/1", frame), KEY)

    seen.assert_called_once_with({"ext": ext})
    decoded = seen.call_args.args[0]
    assert sdk.messages_by_device["TESTCAM001"] == decoded
    assert normalize_switch_status_event(decoded) == switch
    assert normalize_defence_setting_event(decoded) == defence
    assert normalize_status_led_event(decoded) is None
    broker.publish.assert_not_called()
