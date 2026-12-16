"""Channel-99 delivery counters at the real Paho callback, without a network."""
# ruff: noqa: SLF001 -- exercise the production session factory and Paho callbacks

from concurrent.futures import ThreadPoolExecutor
import json
import struct
from unittest.mock import Mock

import pytest
import requests

from pyezvizapi.push.longlink import codec as wire
from pyezvizapi.push.longlink.auth import PushCredentials
from pyezvizapi.push.longlink.session import Channel99Session
from pyezvizapi.push.mqtt import MQTTClient
from tests.push.test_branded_channel99 import saved as beans_token
from tests.push.test_channel99_client import push_session, token
from tests.push.test_longlink_session import KEY, make_message
from tests.push.test_mainland_channel99 import saved as mainland_token

EMPTY = dict.fromkeys(
    (
        "received",
        "inactive",
        "oversized",
        "invalid_envelope",
        "envelopes",
        "control",
        "direct",
        "binary",
        "unhandled",
        "invalid_binary",
        "invalid_control",
        "invalid_body",
        "decode_errors",
        "decoded",
        "no_callback",
        "callback_attempts",
        "callback_errors",
    ),
    0,
)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr("pyezvizapi.push.mqtt.PushWorker.start", lambda _: None)
    monkeypatch.setattr(requests.Session, "send", lambda *_a, **_k: pytest.fail("unexpected HTTP"))
    monkeypatch.setattr(
        "socket.create_connection", lambda *_a, **_k: pytest.fail("unexpected socket")
    )


def counts(listener: MQTTClient) -> dict[str, int]:
    return listener.get_push_diagnostics(include_delivery=True)["delivery"]


def deliver(session: Channel99Session, broker: Mock, body: bytes, route: str = "9000/1") -> None:
    client = session._client(PushCredentials(bytes(range(32)), KEY, KEY, {}))
    assert client.on_message is not None
    meta = b'{"Seq":17,"CmdVer":"private-version"}'
    encrypted = wire.encrypt(KEY, len(meta).to_bytes(2, "big") + meta + body)
    message = make_message(f"/{session.serial.decode()}/{route}", encrypted)
    client.on_message(broker, None, message)


@pytest.mark.parametrize("saved", [token, mainland_token, beans_token])
def test_delivery_counts_across_attempts_and_isolated_snapshots(saved):
    callback, broker = Mock(), Mock()
    credentials = saved()
    with requests.Session() as http:
        listener = MQTTClient(
            credentials,
            http,
            on_message_callback=callback,
            on_token_updated=Mock(),
            feature_code=credentials["feature_code"],
        )
        assert counts(listener) == EMPTY
        assert "delivery" not in listener.get_push_diagnostics()
        listener.connect()
        first = push_session(listener)
        deliver(first, broker, b'{"KeepAlive":{"Interval":60}}', "1000/1")
        assert broker._keepalive == 60
        deliver(first, broker, b"private", "9999/12567")
        deliver(first, broker, b"[]")
        deliver(first, broker, b"not-json")
        deliver(first, broker, b'{"ext":"{bad"}')
        callback.assert_not_called()
        assert not listener.messages_by_device
        before = counts(listener)
        assert before == dict(
            EMPTY,
            received=5,
            envelopes=5,
            control=1,
            unhandled=1,
            direct=3,
            invalid_body=2,
            decode_errors=1,
        )
        first.close()
        deliver(first, broker, b"{}")
        second = push_session(listener)
        ext = {"x-type": "devStatus", "key": "private", "value": "secret", "deviceSerial": "LOCK"}
        deliver(second, broker, json.dumps({"ext": ext}).encode())
        callback.assert_called_once_with({"ext": ext})
        assert listener.messages_by_device == {"LOCK": {"ext": ext}}
        broker.publish.assert_not_called()
        assert before["received"] == 5
        before["direct"] = 999
        listener.stop()
        assert "delivery" not in listener.get_push_diagnostics()
        assert counts(listener) == dict(
            EMPTY,
            received=7,
            inactive=1,
            envelopes=6,
            control=1,
            unhandled=1,
            direct=4,
            invalid_body=2,
            decode_errors=1,
            decoded=1,
            callback_attempts=1,
        )
        assert counts(MQTTClient(credentials, http)) == EMPTY
        assert "delivery" not in credentials


def test_receipt_before_validation_and_missing_callback():
    broker = Mock()
    with requests.Session() as http:
        listener = MQTTClient(token(), http, on_token_updated=Mock())
        listener.connect()
        session = push_session(listener)
        client = session._client(PushCredentials(bytes(range(32)), KEY, KEY, {}))
        assert client.on_message is not None
        client.on_message(broker, None, make_message("private", bytes(65537)))
        with pytest.raises(ValueError, match="Unexpected MQTT topic"):
            client.on_message(broker, None, make_message("private", b"bad"))
        with pytest.raises(ValueError, match="Invalid ciphertext length"):
            client.on_message(
                broker, None, make_message(f"/{session.serial.decode()}/9000/1", b"bad")
            )
        assert counts(listener) == dict(EMPTY, received=3, oversized=1, invalid_envelope=2)
        deliver(push_session(listener), broker, b'{"ext":"4,private"}')
        assert counts(listener) == dict(
            EMPTY,
            received=4,
            oversized=1,
            invalid_envelope=2,
            envelopes=1,
            direct=1,
            decoded=1,
            no_callback=1,
        )
        broker.publish.assert_not_called()


def test_control_and_binary_errors_propagate_and_only_valid_binary_gets_reply():
    broker, callback = Mock(), Mock()
    with requests.Session() as http:
        listener = MQTTClient(token(), http, on_message_callback=callback, on_token_updated=Mock())
        listener.connect()
        with pytest.raises(ValueError, match="Invalid control"):
            deliver(push_session(listener), broker, b"[]", "1000/1")
        with pytest.raises(ValueError, match="Truncated mobile"):
            deliver(push_session(listener), broker, b"short", "9000/24576")
        broker.publish.assert_not_called()
        binary = struct.pack(">IIIII32sI", 0, 7, 8, 3, 5, b"private-id", 0) + b"abcdefgh"
        deliver(push_session(listener), broker, binary, "9000/28671")
        broker.publish.assert_called_once_with(
            *wire.encode_application_ack(KEY, 9000, 0x7000, 17), qos=0
        )
        callback.assert_not_called()
        assert counts(listener) == dict(
            EMPTY,
            received=3,
            envelopes=3,
            control=1,
            invalid_control=1,
            binary=2,
            invalid_binary=1,
        )


def test_callback_can_read_counts_and_failure_does_not_block_next_delivery():
    snapshots = []

    def observer(_payload):
        snapshots.append(counts(listener))
        if len(snapshots) == 1:
            raise RuntimeError("private failure")

    with requests.Session() as http:
        listener = MQTTClient(token(), http, on_message_callback=observer, on_token_updated=Mock())
        listener.connect()
        session = push_session(listener)
        for _ in range(2):
            deliver(session, Mock(), b"{}")
        assert snapshots == [
            dict(EMPTY, received=1, envelopes=1, direct=1, decoded=1, callback_attempts=1),
            dict(
                EMPTY,
                received=2,
                envelopes=2,
                direct=2,
                decoded=2,
                callback_attempts=2,
                callback_errors=1,
            ),
        ]
        assert counts(listener) == snapshots[-1]


def test_concurrent_snapshots_do_not_lose_counts():
    with requests.Session() as http, ThreadPoolExecutor(max_workers=4) as pool:
        listener = MQTTClient(token(), http, on_token_updated=Mock())
        listener.connect()
        session = push_session(listener)

        def receive(_index):
            deliver(session, Mock(), b"{}")
            return counts(listener)

        for snapshot in pool.map(receive, range(64)):
            assert snapshot["received"] >= snapshot["envelopes"] == snapshot["direct"]
            assert snapshot["direct"] >= snapshot["decoded"] >= snapshot["no_callback"]
        assert counts(listener) == dict(
            EMPTY, received=64, envelopes=64, direct=64, decoded=64, no_callback=64
        )
