"""MQTT wire profile and delivery semantics, with no external services."""
# ruff: noqa: SLF001

from collections.abc import Callable
import json
import logging
import struct
from threading import Event
from typing import cast
from unittest.mock import Mock

import paho.mqtt.client as mqtt
from paho.mqtt.enums import _ConnectionState
import pytest
import requests

from pyezvizapi.constants import DeviceSwitchType
from pyezvizapi.devices.camera_events import normalize_camera_event
from pyezvizapi.devices.channels import camera_channel_notification
from pyezvizapi.devices.intercom_events import normalize_intercom_call, normalize_intercom_event
from pyezvizapi.exceptions import EzvizPushFatalError
from pyezvizapi.push.longlink import codec as wire
from pyezvizapi.push.longlink.auth import PushCredentials
from pyezvizapi.push.longlink.session import Channel99Session
from pyezvizapi.push.mqtt import MQTTClient
from pyezvizapi.push.notifications import (
    DefenceSettingEvent,
    DeviceStatusEvent,
    LockStatusEvent,
    StatusLedEvent,
    SwitchStatusEvent,
    normalize_defence_setting_event,
    normalize_device_status_event,
    normalize_lock_status_event,
    normalize_status_led_event,
    normalize_switch_status_event,
    summarize_notification,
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


def _envelope(domain: int, command: int, body: bytes, *, seq: int = 17) -> mqtt.MQTTMessage:
    metadata = json.dumps(
        {"Seq": seq, "CmdVer": "private-version", "isCrypto": 0, "Compress": ""}
    ).encode()
    frame = wire.encrypt(KEY, len(metadata).to_bytes(2, "big") + metadata + body)
    return make_message(f"/{SERIAL.decode()}/{domain}/{command}", frame)


def _notification_message(seq: int, payload: dict[str, object]) -> mqtt.MQTTMessage:
    return _envelope(9000, 1, json.dumps(payload).encode(), seq=seq)


@pytest.mark.parametrize("encode_ext", [False, True])
def test_feature_domains_survive_notification_dispatch(encode_ext: bool) -> None:
    """A feature namespace belongs to ext, not the MQTT route or the latest-message cache."""
    serial = "TESTCAM001"
    received: list[dict[str, object]] = []
    broker = Mock()
    properties = {}
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=received.append)
        connection = session(sdk._handle_payload)
        for seq, domain in enumerate(("BatteryMgr", "OtherDomain"), start=1):
            ext = {
                "x-type": "devStatus",
                "version": "v4",
                "deviceSerial": serial,
                "localIndex": "1",
                "domain": domain,
                "key": "BatteryStatus",
                "timestamp": 123,
                "value": {"example": 17},
            }
            message = _notification_message(seq, {"ext": json.dumps(ext) if encode_ext else ext})
            connection._receive(broker, message, KEY)
            assert len(received) == seq
            assert received[-1] == sdk.messages_by_device[serial] == {"ext": ext}
            event = normalize_device_status_event(received[-1])
            assert event is not None and event.timestamp == 123
            properties[event.property_id] = event.value

    assert properties == {
        (serial, 1, "BatteryMgr", "BatteryStatus"): {"example": 17},
        (serial, 1, "OtherDomain", "BatteryStatus"): {"example": 17},
    }
    broker.publish.assert_not_called()


@pytest.mark.parametrize("enabled", [False, True], ids=["off", "on"])
@pytest.mark.parametrize("feature_first", [False, True], ids=["v3-first", "v4-first"])
def test_h9c_indicator_reports_remain_distinct(enabled: bool, feature_first: bool) -> None:
    """One LED change can produce two callbacks, but only one legacy LED event."""
    serial = "TESTCAM001"
    common = {"x-type": "devStatus", "deviceSerial": serial, "localIndex": "0"}
    switch = {
        "pushTime": 102,
        "ext": {
            **common,
            "version": "v3",
            "key": "switch_3",
            "value": enabled,
            "messageServerTime": 101,
        },
    }
    feature = {
        "pushTime": 203,
        "ext": {
            **common,
            "version": "v4",
            "domain": "IndicatorLight",
            "key": "IndicatorLightCfg",
            "value": {"enabled": enabled, "mode": "lightKeepOn"},
            "timestamp": 201,
            "messageServerTime": 202,
        },
    }
    reports = [feature, switch] if feature_first else [switch, feature]
    received: list[dict[str, object]] = []
    broker = Mock()
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=received.append)
        connection = session(sdk._handle_payload)
        for seq, report in enumerate(reports, start=1):
            connection._receive(broker, _notification_message(seq, report), KEY)
            assert sdk.messages_by_device[serial] == report

    assert received == reports
    legacy, qualified = received[::-1] if feature_first else received
    v3 = normalize_device_status_event(legacy)
    v4 = normalize_device_status_event(qualified)
    assert v3 is not None and v3.version == "v3"
    assert v3.property_id == (serial, 0, None, "switch_3")
    assert v3.value is enabled
    assert (v3.timestamp, v3.message_server_time, v3.push_time) == (None, 101, 102)
    assert normalize_status_led_event(legacy) == StatusLedEvent(serial, enabled)
    assert v4 is not None and v4.version == "v4"
    assert v4.property_id == (serial, 0, "IndicatorLight", "IndicatorLightCfg")
    assert v4.value == {"enabled": enabled, "mode": "lightKeepOn"}
    assert (v4.timestamp, v4.message_server_time, v4.push_time) == (201, 202, 203)
    assert normalize_switch_status_event(qualified) is None
    assert normalize_status_led_event(qualified) is None
    broker.publish.assert_not_called()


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
            domain = 9000 if obj is notification else 1000
            message = _envelope(domain, 1, json.dumps(obj).encode(), seq=seq)
            connection._receive(broker, message, KEY)
            assert sdk.messages_by_device[serial] == notification
            if obj is dns and dns_first:
                assert broker._keepalive == 60

    assert broker._keepalive == 30
    seen.assert_called_once_with(notification)
    assert normalize_device_status_event(seen.call_args.args[0]) == DeviceStatusEvent(
        serial, 0, "switch_3", True, 123450, 123456, "synthetic"
    )
    assert normalize_status_led_event(seen.call_args.args[0]) == StatusLedEvent(serial, True)
    broker.publish.assert_not_called()


@pytest.mark.parametrize("alarm_first", [True, False])
def test_husky_alarm_and_led_share_one_notification_route(alarm_first: bool) -> None:
    """Encrypted mixed events keep distinct schemas regardless of arrival order."""
    serial = "TESTCAM001"
    alarm = ",".join(
        [
            "1",
            "2026-12-12 11:00:00",
            serial,
            "1",
            "10002",
            "",
            "",
            "",
            "",
            "0",
            "synthetic-file",
            "",
            "",
            "",
            "",
            "synthetic-message",
        ]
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
        for seq, ext in enumerate(payloads, start=1):
            connection._receive(broker, _notification_message(seq, {"ext": ext}), KEY)

    assert seen.call_count == 2
    received_alarm, received_led = [
        call.args[0] for call in (seen.call_args_list if alarm_first else seen.call_args_list[::-1])
    ]
    assert received_alarm["ext"]["channel_type"] == 1
    assert received_alarm["ext"]["channel_no"] == 1
    assert received_alarm["ext"]["alert_type_code"] == 10002
    assert received_alarm["ext"]["msgId"] == "synthetic-message"
    motion = normalize_camera_event(received_alarm)
    assert motion is not None and motion.channel == 1 and motion.serial == serial
    assert motion.source == "channel99" and motion.message_id == "synthetic-message"
    assert motion.alarm_ref is None
    assert normalize_camera_event(received_led) is None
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
        (
            "switch_10",
            True,
            SwitchStatusEvent("TESTCAM001", DeviceSwitchType.INFRARED_LIGHT, True),
            None,
        ),
        (
            "switch_1",
            False,
            SwitchStatusEvent("TESTCAM001", DeviceSwitchType.ALARM_TONE, False),
            None,
        ),
        (
            "switch_702",
            True,
            SwitchStatusEvent("TESTCAM001", DeviceSwitchType.LOGO_WATERMARK, True),
            None,
        ),
        ("switch_999", True, None, None),
        ("switch_451", 2, None, None),
        ("future_property", {"status": 1}, None, None),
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
    seen = Mock()
    broker = Mock()
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=seen)
        connection = session(sdk._handle_payload)
        # Synthetic, unhandled domain: the same JSON alone cannot trigger a callback.
        connection._receive(broker, _envelope(9999, 1, body), KEY)
        seen.assert_not_called()
        assert not sdk.messages_by_device
        connection._receive(broker, _envelope(9000, 1, body), KEY)

    seen.assert_called_once_with({"ext": ext})
    decoded = seen.call_args.args[0]
    assert sdk.messages_by_device["TESTCAM001"] == decoded
    event = normalize_device_status_event(decoded)
    assert event == DeviceStatusEvent("TESTCAM001", 0, key, value)
    assert event is not None
    if key == "switch_999":
        assert event.switch_id == 999
        assert event.switch_type is None
    if key == "switch_451":
        assert event.switch_type is DeviceSwitchType.DETECTION_TYPE
        assert type(event.value) is int
    assert normalize_switch_status_event(decoded) == switch
    assert normalize_defence_setting_event(decoded) == defence
    assert normalize_status_led_event(decoded) is None
    broker.publish.assert_not_called()


def test_structure_diagnostics_redact_topic_and_unknown_fields(caplog) -> None:
    seen, broker = Mock(), Mock()
    caplog.set_level(logging.DEBUG, logger="pyezvizapi.mqtt")
    ext = {
        "x-type": "devStatus",
        "deviceSerial": "TESTCAM001",
        "localIndex": "0",
        "msgId": "private-id",
        "alert_type_code": "private-code",
        "key": "private-key",
        "value": {"status": 1, "private-field": "private-value"},
    }
    body = json.dumps({"ext": json.dumps(ext)}).encode()
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=seen)
        connection = session(sdk._handle_payload)
        caplog.set_level(logging.INFO, logger="pyezvizapi.push.structure")
        connection._receive(broker, _envelope(9999, 5, body), KEY)
        assert not caplog.messages
        caplog.set_level(logging.DEBUG, logger="pyezvizapi.push.structure")
        connection._receive(broker, _envelope(9999, 5, body), KEY)
        connection._receive(broker, _envelope(1000, 1, b"{}"), KEY)
        seen.assert_not_called()
        assert not sdk.messages_by_device
        connection._receive(broker, _envelope(9000, 1, body), KEY)
    seen.assert_called_once_with({"ext": ext})
    broker.publish.assert_not_called()
    assert caplog.messages == [
        f"envelope domain=9999 command=5 bytes={len(body)}",
        "envelope domain=1000 command=1 bytes=2",
        f"envelope domain=9000 command=1 bytes={len(body)}",
        "notification family=devStatus key=other value_type=object[integer,string]",
    ]


@pytest.mark.parametrize(
    ("ext", "expected"),
    [
        ("1,private", "1"),
        ("14,private", "14"),
        ("42,private", "42"),
        ("private,private", "other"),
        (
            {"x-type": "devStatus", "key": "switch_999", "value": False},
            "devStatus key=switch_999 value_type=boolean",
        ),
        (
            {"x-type": "devStatus", "key": "switch_987654321", "value": None},
            "devStatus key=other value_type=null",
        ),
        ({"x-type": "devStatus", "key": ["private"]}, "devStatus key=other value_type=missing"),
        (
            {"x-type": "devStatus", "domain": "private", "key": "switch_3", "value": True},
            "devStatus key=other value_type=boolean",
        ),
        ({"x-type": "devStatus", "key": "switch_03"}, "devStatus key=other value_type=missing"),
        ({"x-type": "private"}, "other"),
        ([], "other"),
    ],
)
def test_structure_diagnostics_classify_without_logging_content(ext, expected, caplog) -> None:
    caplog.set_level(logging.DEBUG, logger="pyezvizapi.push.structure")
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http)
        sdk._handle_payload(json.dumps({"ext": ext}).encode())
    assert caplog.messages == [f"notification family={expected}"]


@pytest.mark.parametrize("command", [0x5FFF, 0x6000, 0x6FFF, 0x7000])
def test_mobile_range_traces_lengths_without_delivering_notification(command: int, caplog) -> None:
    caplog.set_level(logging.DEBUG, logger="pyezvizapi.push.structure")
    seen, broker = Mock(), Mock()
    header = struct.pack(">IIIII32sI", 0, 7, 8, 3, 5, b"private-id", 0)
    body = header + b"abcdefghtrailing"
    session(seen)._receive(broker, _envelope(9000, command, body), KEY)
    seen.assert_not_called()
    expected = [f"envelope domain=9000 command={command} bytes={len(body)}"]
    if 0x6000 <= command <= 0x6FFF:
        expected.append("mobile first_bytes=3 second_bytes=5 trailing_bytes=8")
        topic, payload = wire.encode_application_ack(KEY, 9000, command + 1, 17)
        broker.publish.assert_called_once_with(topic, payload, qos=0)
    else:
        broker.publish.assert_not_called()
    assert caplog.messages == expected


@pytest.mark.parametrize("cut", [1, 9])
def test_truncated_mobile_frames_do_not_send_replies(cut: int) -> None:
    seen, broker = Mock(), Mock()
    body = struct.pack(">IIIII32sI", 0, 7, 8, 3, 5, b"private-id", 0) + b"abcdefgh"
    with pytest.raises(ValueError, match="Truncated mobile"):
        session(seen)._receive(broker, _envelope(9000, 0x6000, body[:-cut]), KEY)
    seen.assert_not_called()
    broker.publish.assert_not_called()


@pytest.mark.parametrize("encoded", [True, False])
def test_conflicting_serial_is_not_normalized_as_another_device(encoded: bool) -> None:
    ext = {
        "x-type": "devStatus",
        "deviceSerial": "TESTCAM001",
        "device_serial": "TESTCAM002",
        "localIndex": "0",
        "key": "switch_3",
        "value": False,
    }
    seen = Mock()
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=seen)
        message = _notification_message(1, {"ext": json.dumps(ext) if encoded else ext})
        session(sdk._handle_payload)._receive(Mock(), message, KEY)
    # Preserve the raw callback and existing cache priority. Never infer state
    # for a different serial from that same payload.
    seen.assert_called_once_with({"ext": ext})
    assert list(sdk.messages_by_device) == ["TESTCAM002"]
    payload = seen.call_args.args[0]
    assert normalize_device_status_event(payload) is None
    assert normalize_status_led_event(payload) is None


@pytest.mark.parametrize(
    "body",
    [
        b"not-json",
        b"\xff",
        b"[]",
        b'{"ext":"{bad"}',
        pytest.param(b'{"ext":{}}', id="outer-recursion-error"),
        pytest.param(b'{"ext":"{}"}', id="inner-recursion-error"),
    ],
)
def test_bad_notification_does_not_interrupt_delivery(body: bytes, monkeypatch) -> None:
    # JSON's nesting limit varies by interpreter. Simulate hitting it at
    # either the outer object (bytes) or a stringified ext (str).
    loads = json.loads

    def limited_loads(data):
        if data in (b'{"ext":{}}', "{}"):
            raise RecursionError
        return loads(data)

    monkeypatch.setattr(json, "loads", limited_loads)
    seen, broker = Mock(), Mock()
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=seen)
        connection = session(sdk._handle_payload)
        connection._receive(broker, _envelope(9000, 1, body), KEY)
        connection._receive(
            broker, _notification_message(2, {"ext": {"deviceSerial": "CAM1"}}), KEY
        )
    seen.assert_called_once_with({"ext": {"deviceSerial": "CAM1"}})
    broker.publish.assert_not_called()


@pytest.mark.parametrize("enabled", [True, False])
def test_h9c_recording_mode_report(enabled: bool) -> None:
    """An unqualified recording switch is not a RecordStorage feature object."""
    ext = {
        "x-type": "devStatus",
        "version": "v3",
        "deviceSerial": "TESTCAM001",
        "localIndex": "0",
        "key": "switch_29",
        "value": enabled,
    }
    received: list[dict[str, object]] = []
    broker = Mock()
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=received.append)
        session(sdk._handle_payload)._receive(broker, _notification_message(1, {"ext": ext}), KEY)
    assert received == [{"ext": ext}]
    assert normalize_switch_status_event(received[0]) == SwitchStatusEvent(
        "TESTCAM001", DeviceSwitchType.ALL_DAY_VIDEO, enabled, channel=0
    )
    assert normalize_status_led_event(received[0]) is None
    broker.publish.assert_not_called()


@pytest.mark.parametrize("mainland", [False, True])
@pytest.mark.parametrize("reverse", [False, True])
def test_call_and_device_updates_share_cache_not_callback_history(
    reverse: bool, mainland: bool
) -> None:
    """A lock can report several unrelated events during one doorbell test."""
    messages = [
        "14,2026-11-15+12:40:00,LOCK,1,0,private-call,1,private-url,0,,0",
        "3,10016,2026-11-15 12:40:01,LOCK,1,private-info,,0",
    ]
    if reverse:
        messages.reverse()
    broker, seen = Mock(), Mock()
    with requests.Session() as http:
        token = {"username": "test"}
        if mainland:
            token.update(brand="ezviz-cn", api_url="api.ys7.com")
        sdk = MQTTClient(token, http, on_message_callback=seen)
        connection = session(sdk._handle_payload)
        connection._receive(broker, _envelope(9000, 1, b"not-json"), KEY)
        for seq, raw in enumerate(messages, start=1):
            connection._receive(broker, _notification_message(seq, {"ext": raw}), KEY)
            assert seen.call_count == seq
            assert sdk.messages_by_device == {"LOCK": seen.call_args.args[0]}
    received = [item.args[0] for item in seen.call_args_list]
    if reverse:
        received.reverse()
    call, device = received
    event = normalize_intercom_call(call)
    assert event is not None and event.is_incoming and event.calling_type == 0
    assert normalize_intercom_call(device) is None
    assert all(normalize_intercom_event(item) is None for item in received)
    assert summarize_notification(call, target_serial="LOCK") == {
        "target": "match",
        "channel_type": 14,
        "calling_type": 0,
        "calling_status": 1,
        "has_calling_id": True,
        "analysis_type": 0,
    }
    assert summarize_notification(device, target_serial="LOCK") == {
        "target": "match",
        "channel_type": 3,
        "device_event_code": 10016,
        "calling_type": 0 if mainland else None,
    }
    broker.publish.assert_not_called()


def test_call_status_updates_retain_call_identity_without_repeating_incoming() -> None:
    seen, broker = Mock(), Mock()
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=seen)
        connection = session(sdk._handle_payload)
        for status in (1, 2, 3):
            raw = f"14,time,LOCK,1,4,call-id,{status},,0,,0"
            connection._receive(broker, _notification_message(status, {"ext": raw}), KEY)
            assert seen.call_count == status
            call = normalize_intercom_call(sdk.messages_by_device["LOCK"])
            assert call is not None and call.calling_id == "call-id"
            assert call.calling_status == status and call.is_incoming is (status == 1)
    broker.publish.assert_not_called()


@pytest.mark.parametrize("brand", ["ezviz", "ezviz-cn", "beansview"])
def test_notification_layout_follows_account_not_wire_fields(brand: str) -> None:
    """Replay identical frames with conflicting slots and misleading envelope metadata."""
    mainland = brand == "ezviz-cn"
    token = {"username": "test", "brand": brand}
    if mainland:
        token["api_url"] = "api.ys7.com"
    messages = [
        "3,10016,time,LOCK",
        "3,10016,time,LOCK,1,7,42,0",
        "1,time,LOCK,1,2701,,,,,0,private-id,0,,1,private-analysis,,image,,,2701",
        "14,time,LOCK,1,0,private-call,1,url,0,,0,analysis,name,caller,cn-info,intl-info",
    ]
    broker, seen = Mock(), Mock()
    with requests.Session() as http:
        sdk = MQTTClient(token, http, on_message_callback=seen)
        connection = session(sdk._handle_payload)
        for seq, raw in enumerate(messages, start=1):
            payload: dict[str, object] = {"ext": raw, "brand": "ezviz" if mainland else "ezviz-cn"}
            connection._receive(broker, _notification_message(seq, payload), KEY)
            assert seen.call_count == seq
            if (seq == 1 and brand != "ezviz") or (seq == 2 and brand == "beansview"):
                assert not sdk.messages_by_device
            else:
                assert sdk.messages_by_device == {"LOCK": seen.call_args.args[0]}
    short, device, alarm, call = [item.args[0] for item in seen.call_args_list]
    if brand == "ezviz":
        assert short["ext"]["channel_no"] == -1
    if brand == "beansview":
        assert device["ext"] == {"channel_type": "3", "raw_fields": messages[1].split(",")[1:]}
    else:
        assert device["ext"]["subType"] == (7 if mainland else 42)
        assert device["ext"].get("calling_type") == (0 if mainland else None)
    assert normalize_intercom_event(device) is None
    assert alarm["ext"]["file_id"] == "private-id" and alarm["ext"]["msgId"] == ""
    assert alarm["ext"]["subType"] == 2701
    event = normalize_intercom_event(alarm)
    if mainland:
        assert event is not None and event.event_id == "private-id"
        assert alarm["ext"]["analysisResult"] == "private-analysis"
    else:
        assert event is None
        assert (
            not {"alarmId", "analysisType", "analysisResult", "alarmFileId"} & alarm["ext"].keys()
        )
    assert call["ext"]["custom_info"] == ("cn-info" if mainland else "intl-info")
    incoming = normalize_intercom_call(call)
    assert incoming is not None and incoming.is_incoming and incoming.calling_type == 0
    assert summarize_notification(call, target_serial="LOCK") == {
        "target": "match",
        "channel_type": 14,
        "calling_type": 0,
        "calling_status": 1,
        "analysis_type": 0,
        "has_calling_id": True,
    }
    broker.publish.assert_not_called()


@pytest.mark.parametrize("mainland", [False, True])
@pytest.mark.parametrize("encoded_value", [False, True])
def test_unattributed_callback_before_lock_report_stays_unattributed(
    mainland: bool, encoded_value: bool
) -> None:
    """A nearby report must not lend its identity to an opaque frame."""
    token = {"username": "test"}
    if mainland:
        token.update(brand="ezviz-cn", api_url="api.ys7.com")
    value = {"door": "0", "signal": 7}
    ext = {
        "x-type": "devStatus",
        "version": "v3",
        "deviceSerial": "LOCK",
        "localIndex": "0",
        "key": "lock_status",
        "value": json.dumps(value) if encoded_value else value,
    }
    received: list[dict[str, object]] = []
    broker = Mock()
    with requests.Session() as http:
        sdk = MQTTClient(token, http, on_message_callback=received.append)
        connection = session(sdk._handle_payload)
        first = _notification_message(1, {"deviceSerial": "LOCK", "ext": "4,private,LOCK,0"})
        connection._receive(broker, first, KEY)
        assert not sdk.messages_by_device
        second = _notification_message(2, {"ext": json.dumps(ext)})
        connection._receive(broker, second, KEY)
        assert sdk.messages_by_device == {"LOCK": {"ext": ext}}

    unknown, report = received
    assert normalize_lock_status_event(unknown) is None
    assert summarize_notification(unknown, target_serial="LOCK", include_structure=True) == {
        "target": "unattributed",
        "reason": "no_ext_serial",
        "outer_serial_present": True,
        "channel_type": 4,
        "opaque_tail_length": 3,
    }
    assert report == {"ext": ext}
    assert normalize_lock_status_event(report) == LockStatusEvent("LOCK", 0, door=0, signal=7)
    broker.publish.assert_not_called()


@pytest.mark.parametrize("mainland", [True, False])
def test_system_message_identity_and_following_status(mainland: bool) -> None:
    token = {"username": "test"}
    if mainland:
        token.update(brand="ezviz-cn", api_url="api.ys7.com")
    received: list[dict[str, object]] = []
    broker = Mock()
    prefix = ",".join(["4", "10069", "private-time", *([""] * 10), "7", ""])
    metadata = "type=2701|dev=LOCK|pic=0|smartType=9"
    report = {
        "x-type": "devStatus",
        "deviceSerial": "LOCK",
        "version": "v3",
        "key": "lock_status",
        "localIndex": "0",
        "value": {"door": 0},
    }
    with requests.Session() as http:
        sdk = MQTTClient(token, http, on_message_callback=received.append)
        conn = session(sdk._handle_payload)
        unattributed: list[dict[str, object]] = [
            {"ext": prefix + metadata, "deviceSerial": "OTHER"},
            {"ext": prefix + metadata + "|dev=OTHER"},
            {"ext": prefix, "deviceSerial": "LOCK"},
        ]
        for seq, msg in enumerate(unattributed, 1):
            conn._receive(broker, _notification_message(seq, msg), KEY)
            assert not sdk.messages_by_device
            assert summarize_notification(received[-1], target_serial="LOCK") == {
                "target": "unattributed"
            }
        conn._receive(
            broker,
            _notification_message(
                4,
                {
                    "ext": prefix + metadata,
                    "deviceSerial": "LOCK",
                    "brand": "ezviz" if mainland else "ezviz-cn",
                },
            ),
            KEY,
        )
        assert sdk.messages_by_device == {"LOCK": received[3]}
        summary = summarize_notification(received[3], target_serial="LOCK", include_structure=True)
        assert summary["system_event_code"] == 10069
        assert summary["smart_type"] == (9 if mainland else None)
        assert summary["metadata_type"] == (None if mainland else 2701)
        conn._receive(broker, _notification_message(5, {"ext": json.dumps(report)}), KEY)
        assert len(received) == 5
        assert normalize_lock_status_event(received[-1]) == LockStatusEvent("LOCK", 0, door=0)
        assert sdk.messages_by_device == {"LOCK": {"ext": report}}
    broker.publish.assert_not_called()


@pytest.mark.parametrize("mainland", [False, True])
@pytest.mark.parametrize("raw", ["2,time,LOCK,1,2701,id,0", "3,20,time,LOCK,1,0"])
def test_leave_and_device_updates_cannot_overwrite_a_conflicting_device(
    mainland: bool, raw: str
) -> None:
    token = {"username": "test"}
    if mainland:
        token.update(brand="ezviz-cn", api_url="api.ys7.com")
    received: list[dict[str, object]] = []
    broker = Mock()
    with requests.Session() as http:
        sdk = MQTTClient(token, http, on_message_callback=received.append)
        conn = session(sdk._handle_payload)
        for seq, outer in enumerate(("LOCK", "OTHER"), 1):
            frame = _notification_message(seq, {"deviceSerial": outer, "ext": raw})
            conn._receive(broker, frame, KEY)
            assert sdk.messages_by_device == {"LOCK": received[0]}
    valid, conflict = received
    assert summarize_notification(valid, target_serial="LOCK")["target"] == "match"
    assert (
        summarize_notification(conflict, target_serial="LOCK", include_structure=True)["reason"]
        == "conflicting_identifiers"
    )
    assert normalize_intercom_call(valid) is None and normalize_intercom_event(valid) is None
    broker.publish.assert_not_called()


@pytest.mark.parametrize(
    "ext",
    [
        "1,time,LOCK,1,2701,,,,,,alarm-id,,,,,message-id",
        "14,time,LOCK,1,0,call-id,1",
        {
            "x-type": "devStatus",
            "deviceSerial": "LOCK",
            "localIndex": "0",
            "key": "lock_status",
            "version": "v3",
            "value": {"lock": 0},
        },
    ],
    ids=["alarm", "call", "status"],
)
def test_conflicting_envelope_keeps_callback_not_cache_or_event(ext: object) -> None:
    received: list[dict[str, object]] = []
    broker = Mock()
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=received.append)
        conn = session(sdk._handle_payload)
        for seq, outer in enumerate(("LOCK", "OTHER"), 1):
            frame = _notification_message(seq, {"deviceSerial": outer, "ext": ext})
            conn._receive(broker, frame, KEY)

    valid, conflict = received
    assert summarize_notification(valid, target_serial="LOCK")["target"] == "match"
    assert summarize_notification(conflict, target_serial="LOCK") == {"target": "unattributed"}
    assert normalize_intercom_event(conflict) is None
    assert normalize_intercom_call(conflict) is None
    assert normalize_lock_status_event(conflict) is None
    assert sdk.messages_by_device == {"LOCK": valid}
    broker.publish.assert_not_called()


def test_motion_from_a_conflicting_envelope_does_not_target_another_camera() -> None:
    received: list[dict[str, object]] = []
    broker = Mock()
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=received.append)
        conn = session(sdk._handle_payload)
        for seq, outer in enumerate(("CAM", "OTHER"), 1):
            data: dict[str, object] = {"deviceSerial": outer, "ext": "1,time,CAM,1,10002"}
            conn._receive(broker, _notification_message(seq, data), KEY)

    valid, conflict = received
    assert normalize_camera_event(valid) is not None
    assert normalize_camera_event(conflict) is None
    assert sdk.messages_by_device == {"CAM": valid}
    broker.publish.assert_not_called()


def test_conflicting_alarm_image_reaches_callback_but_not_camera_channel() -> None:
    inventory = {"resourceInfos": [{"resourceIdentifier": "Video", "localIndex": 1}]}
    image = "https://example.invalid/alarm.jpg"
    ext = f"1,time,CAM,1,10002,,,,,,,,,,,alarm-id,{image}"
    received: list[dict[str, object]] = []
    broker = Mock()
    with requests.Session() as http:
        sdk = MQTTClient({"username": "test"}, http, on_message_callback=received.append)
        conn = session(sdk._handle_payload)
        for seq, outer in enumerate(("CAM", "OTHER"), 1):
            frame = _notification_message(seq, {"deviceSerial": outer, "ext": ext})
            conn._receive(broker, frame, KEY)

    valid, conflict = received
    assert conflict["ext"] == valid["ext"]
    assert sdk.messages_by_device == {"CAM": valid}
    alarm = camera_channel_notification(inventory, valid)
    assert alarm is not None and alarm.channel.key == "Video:1"
    assert alarm.event_id == "alarm-id" and alarm.image_url == image
    assert camera_channel_notification(inventory, conflict) is None
