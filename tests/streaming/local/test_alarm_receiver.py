"""Exercise the passive receiver with synthetic loopback streams only."""

from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import socket

import pytest

from pyezvizapi.streaming.local.alarm_receiver import (
    LanAlarmReceiver,
    husky_channel_one_motion_records,
    husky_upload_matches_serial,
    husky_upload_section_sizes,
)


@contextmanager
def connected(receiver: LanAlarmReceiver) -> Iterator[socket.socket]:
    with socket.create_connection(receiver.address, timeout=2) as sock:
        yield sock


def test_split_stream_and_separate_connections() -> None:
    with LanAlarmReceiver(expected_peer="127.0.0.1") as rx, ThreadPoolExecutor(1) as pool:
        for secret in (b"first synthetic payload", b"second synthetic payload"):
            future = pool.submit(rx.receive, timeout=2)
            with connected(rx) as sender:
                sender.sendall(secret[:6])
                sender.sendall(secret[6:])
                sender.shutdown(socket.SHUT_WR)
                assert not sender.recv(1)  # passive receiver never sends application bytes
            capture = future.result(2)
            assert capture.payload == secret
            assert capture.peer == "127.0.0.1"
            assert capture.end_reason == "eof"
            assert "synthetic" not in repr(capture)


def test_limit_does_not_wait_for_sender_to_close() -> None:
    with LanAlarmReceiver(max_bytes=4) as rx, connected(rx) as sender:
        sender.sendall(b"0123456789")
        result = rx.receive(timeout=2)
        assert (result.payload, result.end_reason) == (b"0123", "limit")


def test_no_matching_connection_times_out() -> None:
    with (
        LanAlarmReceiver(expected_peer="192.0.2.55") as rx,
        connected(rx),
        pytest.raises(TimeoutError),
    ):
        rx.receive(timeout=0.05)


def test_aborted_pending_connection_does_not_end_receive(monkeypatch: pytest.MonkeyPatch) -> None:
    accept = socket.socket.accept
    attempts = 0

    def accept_after_abort(sock: socket.socket) -> tuple[socket.socket, tuple[str, int]]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise ConnectionAbortedError
        return accept(sock)

    monkeypatch.setattr(socket.socket, "accept", accept_after_abort)
    with LanAlarmReceiver() as rx, connected(rx) as sender:
        sender.sendall(b"next")
        sender.shutdown(socket.SHUT_WR)
        result = rx.receive(timeout=1)
    assert (result.payload, result.end_reason) == (b"next", "eof")


@pytest.mark.parametrize("payload", [b"", b"partial"])
def test_open_stream_deadline_returns_prefix(payload: bytes) -> None:
    with LanAlarmReceiver() as rx, connected(rx) as sender:
        sender.sendall(payload)
        result = rx.receive(timeout=0.1)
        assert (result.payload, result.end_reason) == (payload, "timeout")


def test_empty_connection_is_not_a_decoded_event() -> None:
    with LanAlarmReceiver() as rx, connected(rx) as sender:
        sender.shutdown(socket.SHUT_WR)
        result = rx.receive(timeout=1)
        assert (result.payload, result.end_reason) == (b"", "eof")


def test_requires_context_and_closes_after_exception() -> None:
    rx = LanAlarmReceiver()
    with pytest.raises(RuntimeError, match="not listening"):
        _ = rx.address
    with pytest.raises(RuntimeError, match="already listening"), rx, rx:
        pytest.fail("re-entered")
    with pytest.raises(RuntimeError, match="not listening"):
        rx.receive()


@pytest.mark.parametrize("host", ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "localhost"])
def test_refuses_unsuitable_bind(host: str) -> None:
    with pytest.raises(ValueError):
        LanAlarmReceiver(bind_host=host)


def test_lan_bind_requires_specific_peer() -> None:
    with pytest.raises(ValueError, match="expected_peer"):
        LanAlarmReceiver(bind_host="192.0.2.5")
    with pytest.raises(ValueError):
        LanAlarmReceiver(bind_host="192.0.2.5", expected_peer="0.0.0.0")


@pytest.mark.parametrize("size", [-1, 0, True, 1048577])
def test_invalid_size(size: int) -> None:
    with pytest.raises(ValueError, match="max_bytes"):
        LanAlarmReceiver(max_bytes=size)


@pytest.mark.parametrize("port", [-1, True, 65536])
def test_invalid_port(port: int) -> None:
    with pytest.raises(ValueError, match="port"):
        LanAlarmReceiver(port=port)


@pytest.mark.parametrize("seconds", [-1, 0, True, float("nan"), float("inf"), 301, 10**1000])
def test_invalid_timeout(seconds: float) -> None:
    with LanAlarmReceiver() as rx, pytest.raises(ValueError, match="timeout"):
        rx.receive(timeout=seconds)


@pytest.mark.parametrize("disconnect", [ConnectionResetError, ConnectionAbortedError])
def test_reset_after_accept_preserves_prefix(
    monkeypatch: pytest.MonkeyPatch, disconnect: type[OSError]
) -> None:
    def read(size: int) -> bytes:
        assert size > 0
        try:
            return next(chunks)
        except StopIteration:
            raise disconnect from None

    chunks = iter([b"prefix"])
    with LanAlarmReceiver() as rx, connected(rx):
        monkeypatch.setattr(socket.socket, "recv", lambda self, size: read(size))
        result = rx.receive(timeout=1)
    assert (result.payload, result.end_reason) == (b"prefix", "reset")


@pytest.mark.parametrize("first,second", [(35, 232), (59, 332), (83, 432)])
def test_observed_section_shapes(first: int, second: int) -> None:

    raw = bytearray(first + second)
    raw[:8] = first.to_bytes(4, "little") + b"\xff\0\x02\x3f"
    raw[first : first + 4] = second.to_bytes(4, "little")
    assert husky_upload_section_sizes(bytes(raw)) == (first, second)
    for bad in (raw + b"x", raw[:-1], bytes(4) + raw[4:], raw[:4] + bytes(4) + raw[8:]):
        assert husky_upload_section_sizes(bytes(bad)) is None
    raw[first] ^= 1
    assert husky_upload_section_sizes(bytes(raw)) is None


@pytest.mark.parametrize("first,second", [(35, 232), (59, 332), (83, 432)])
def test_matches_serial_at_verified_section_offset(first: int, second: int) -> None:
    raw = bytearray(first + second)
    raw[:8] = first.to_bytes(4, "little") + b"\xff\0\x02\x3f"
    raw[first : first + 4] = second.to_bytes(4, "little")
    raw[first + 12 : first + 17] = b"EZVIZ"
    raw[first + 44 : first + 53] = b"A12345678"
    if (first, second) == (59, 332):
        # Framing is known, but the serial location was not verified live.
        assert not husky_upload_matches_serial(bytes(raw), "A12345678")
        return
    assert husky_upload_matches_serial(bytes(raw), "A12345678")
    assert not husky_upload_matches_serial(bytes(raw), "a12345678")
    assert not husky_upload_matches_serial(bytes(raw[:-1]), "A12345678")
    # A marker/serial pair elsewhere is not the verified field.
    raw[first + 13 : first + 54] = raw[first + 12 : first + 53]
    assert not husky_upload_matches_serial(bytes(raw), "A12345678")


@pytest.mark.parametrize(
    "serial", ["", "12345678", "1234567890", "A1234567!", "A1234567é", b"A12345678"]
)
def test_serial_match_requires_full_ascii_serial(serial: str) -> None:
    with pytest.raises(ValueError, match="nine ASCII"):
        husky_upload_matches_serial(b"", serial)


@pytest.mark.parametrize("count,expected", [(1, 1), (2, None), (3, 3)])
def test_channel_one_motion_records(count: int, expected: int | None) -> None:
    first = 11 + count * 24
    second = 132 + count * 100
    raw = bytearray(first + second)
    raw[:8] = first.to_bytes(4, "little") + b"\xff\0\x02\x3f"
    raw[first : first + 4] = second.to_bytes(4, "little")
    raw[first + 12 : first + 17] = b"EZVIZ"
    for index in range(count):
        raw[11 + 24 * index] = 3
        raw[27 + 24 * index] = 2
        raw[first + 135 + 100 * index] = 3
        raw[first + 200 + 100 * index] = 1
    assert husky_channel_one_motion_records(bytes(raw)) == expected
    for offset in (4, 11, first - 1, first + 12, first + 135, first + 200, len(raw) - 1):
        other = raw.copy()
        other[offset] ^= 1
        assert husky_channel_one_motion_records(bytes(other)) is None
    assert husky_channel_one_motion_records(bytes(raw[:-1])) is None
    assert husky_channel_one_motion_records(bytes(raw) + b"x") is None
