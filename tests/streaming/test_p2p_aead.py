"""Offline synthetic AEAD tests; not DTLS or camera interoperability."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import struct
from typing import Literal

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._p2p_aead import P2PAeadPackets

_EXPORTER = bytes(range(64))
_BODY = b"synthetic"


def _peer(role="client", **changes):
    options = dict(role=role, send_salt=0, receive_salt=0, max_packets=100)
    options.update(changes)
    return P2PAeadPackets(_EXPORTER, **options)


def _wire(counter, *, salt=0, key=_EXPORTER[:32], body=_BODY):
    header = struct.pack("!IQ", salt, counter)
    return header + ChaCha20Poly1305(key).encrypt(header, body, header)


@pytest.mark.parametrize("size", [1, 160, 1024, 1600])
def test_directions_and_independent_wire_calculation(size):
    client, server = _peer(), _peer("server")
    body = b"x" * size
    packet = client.seal(body)
    assert packet == _wire(0, body=body)
    opened = server.open(packet)
    assert opened == body
    reply = server.seal(body)
    assert reply != packet
    assert reply == _wire(0, key=_EXPORTER[32:], body=body)
    opened = client.open(reply)
    assert opened == body
    with pytest.raises(PyEzvizError):
        client.open(packet)  # Reflection is not the opposite direction.


@pytest.mark.parametrize("index", range(37))
def test_every_header_body_tag_byte_authenticated_without_replay_poisoning(index):
    packet = _wire(0)
    changed = bytearray(packet)
    changed[index] ^= 1
    server = _peer("server")
    with pytest.raises(PyEzvizError):
        server.open(bytes(changed))
    opened = server.open(packet)
    assert opened == _BODY


def test_reorder_window_and_large_authenticated_counter_jump():
    server = _peer("server")
    for counter in [5, 3, 4, 64, 1, 63]:
        opened = server.open(_wire(counter))
        assert opened == _BODY
    for counter in [1, 3, 4, 5, 63, 64, 0]:
        with pytest.raises(PyEzvizError, match="replay"):
            server.open(_wire(counter))
    opened = server.open(_wire(2**64 - 1))
    assert opened == _BODY
    with pytest.raises(PyEzvizError):
        server.open(_wire(64))


def test_forged_high_counter_does_not_move_receive_window():
    server = _peer("server")
    wrong = _wire(2**64 - 1, key=b"x" * 32)
    with pytest.raises(PyEzvizError):
        server.open(wrong)
    opened = server.open(_wire(0))
    assert opened == _BODY


@pytest.mark.parametrize("role", ["client", "server"])
def test_fresh_key_epoch_rejects_old_packet_without_poisoning_replay(role):
    fresh_exporter = bytes(range(64, 128))
    receiver = P2PAeadPackets(
        fresh_exporter, role=role, send_salt=7, receive_salt=7, max_packets=10
    )
    old_key = _EXPORTER[32:] if role == "client" else _EXPORTER[:32]
    fresh_key = fresh_exporter[32:] if role == "client" else fresh_exporter[:32]
    with pytest.raises(PyEzvizError):
        receiver.open(_wire(0, salt=7, key=old_key))
    packet = _wire(0, salt=7, key=fresh_key)
    opened = receiver.open(packet)
    assert opened == _BODY
    with pytest.raises(PyEzvizError, match="replay"):
        receiver.open(packet)


def test_salt_changes_cannot_evict_old_replay_state():
    server = _peer("server")
    opened = server.open(_wire(0))
    assert opened == _BODY
    for salt in range(1, 10):
        with pytest.raises(PyEzvizError):
            server.open(_wire(0, salt=salt))
    with pytest.raises(PyEzvizError, match="replay"):
        server.open(_wire(0))


def test_packet_budgets_and_close_are_terminal():
    client, server = _peer(max_packets=1), _peer("server", max_packets=1)
    opened = server.open(client.seal(_BODY))
    assert opened == _BODY
    with pytest.raises(PyEzvizError):
        client.seal(b"y")
    with pytest.raises(PyEzvizError):
        server.open(_wire(1))
    client.close()
    client.close()
    with pytest.raises(PyEzvizError):
        client.open(_wire(0, key=_EXPORTER[32:]))


def test_senders_do_not_reuse_a_nonce_with_concurrent_calls():
    client = _peer()
    with ThreadPoolExecutor(max_workers=4) as workers:
        packets = list(workers.map(lambda _: client.seal(b"x"), range(80)))
    assert sorted(struct.unpack("!IQ", p[:12])[1] for p in packets) == list(range(80))


@pytest.mark.parametrize(
    "changes",
    [
        {"send_salt": -1},
        {"send_salt": True},
        {"receive_salt": 2**32},
        {"max_packets": 0},
        {"max_packets": True},
        {"role": "invalid"},
    ],
)
def test_invalid_epoch_configuration(changes):
    with pytest.raises(ValueError):
        _peer(**changes)


@pytest.mark.parametrize("key", [b"", b"x" * 64, bytes(range(63)), bytearray(range(64))])
def test_invalid_exporter_material(key):
    with pytest.raises(ValueError):
        P2PAeadPackets(key, role="client", send_salt=0, receive_salt=0, max_packets=10)


@pytest.mark.parametrize("body", [b"", b"x" * 1601, bytearray(b"x"), "x"])
def test_bad_plaintext_does_not_consume_nonce(body):
    client = _peer()
    with pytest.raises(PyEzvizError):
        client.seal(body)
    sealed = client.seal(b"x")
    assert sealed == _wire(0, body=b"x")


@pytest.mark.parametrize("packet", [b"", b"x" * 28, b"x" * 1629, bytearray(b"x"), "secret"])
def test_packet_bounds_and_no_secret_errors(packet):
    with pytest.raises(PyEzvizError) as caught:
        _peer().open(packet)
    assert "secret" not in str(caught.value)
    assert "synthetic" not in repr(_peer())


def test_no_wrap_at_counter_limit(monkeypatch):
    client = _peer(max_packets=2**64 - 1)
    monkeypatch.setattr(client, "_counter", 2**64 - 2)
    packet = client.seal(_BODY)
    assert packet == _wire(2**64 - 2)
    with pytest.raises(PyEzvizError, match="new keys"):
        client.seal(_BODY)


def test_concurrent_duplicate_receive_releases_plaintext_once():
    server = _peer("server")
    packet = _wire(0)

    def attempt(_):
        try:
            return server.open(packet)
        except PyEzvizError:
            return None

    with ThreadPoolExecutor(max_workers=4) as workers:
        results = list(workers.map(attempt, range(20)))
    assert results.count(_BODY) == 1
    assert results.count(None) == 19


@pytest.mark.parametrize("operation", ["seal", "open"])
def test_unexpected_crypto_failure_poisoning_and_redaction(monkeypatch, operation):
    class BrokenCrypto:
        def encrypt(self, *args):
            raise RuntimeError("SECRET BACKEND STATE")

        def decrypt(self, *args):
            raise RuntimeError("SECRET BACKEND STATE")

    peer = _peer()
    monkeypatch.setattr(peer, "_send" if operation == "seal" else "_receive", BrokenCrypto())
    value = _BODY if operation == "seal" else _wire(0, key=_EXPORTER[32:])
    with pytest.raises(PyEzvizError) as caught:
        getattr(peer, operation)(value)
    assert "SECRET" not in str(caught.value)
    assert caught.value.__suppress_context__
    with pytest.raises(PyEzvizError, match="closed"):
        peer.seal(_BODY)
    with pytest.raises(PyEzvizError, match="closed"):
        peer.open(_wire(0))


_NATIVE = json.loads(
    (Path(__file__).parents[1] / "fixtures/stream/p2p_aead_native_vectors.json").read_text()
)


@pytest.mark.parametrize("row", _NATIVE["rows"])
def test_sdk_subset_matches_real_native_vectors(row, monkeypatch):
    key = bytes.fromhex(_NATIVE["synthetic_exporter_hex"])
    plain = bytes.fromhex(row["plain_hex"])
    wire = bytes.fromhex(row["wire_hex"])
    role: Literal["client", "server"] = "server" if row["role"] else "client"
    sender = P2PAeadPackets(
        key, role=role, send_salt=row["salt"], receive_salt=0, max_packets=2**64 - 1
    )
    receiver = P2PAeadPackets(
        key,
        role="client" if row["role"] else "server",
        send_salt=0,
        receive_salt=row["salt"],
        max_packets=100,
    )
    # Inject boundary counters only in this test; the API cannot reset a nonce.
    monkeypatch.setattr(sender, "_counter", row["counter"])
    if not plain or row["counter"] == 2**64 - 1:
        with pytest.raises(PyEzvizError):
            sender.seal(plain)
    else:
        sealed = sender.seal(plain)
        assert sealed == wire
    if plain:
        opened = receiver.open(wire)
        assert opened == plain
    else:
        # Native primitive permits empty, but the actual Talk wrapper does not.
        with pytest.raises(PyEzvizError):
            receiver.open(wire)
