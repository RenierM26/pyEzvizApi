"""Adversarial finite duplex checks: synthetic bytes and loopback TLS only."""

# Test wire shapes, fault injection and private state intentionally explicit.
# ruff: noqa: PLR2004, SLF001

from __future__ import annotations

from collections import deque
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from dataclasses import replace
import selectors
import socket
import ssl
import struct
from threading import Event, Timer
import time
from typing import Literal, cast

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud import _tts_duplex
from pyezvizapi.streaming.cloud._tts import build_tts_full_duplex_audio
from pyezvizapi.streaming.cloud._tts_duplex import (
    TtsDuplexLimits,
    TtsDuplexOutcome,
    exchange_tts_tls,
)
from pyezvizapi.streaming.cloud._tts_session import TtsSessionCancelled
from pyezvizapi.streaming.cloud._tts_tls_io import TtsTlsIO, adopt_verified_tts_tls
from tests.streaming.test_tts_tls_io import (
    contexts as contexts,  # noqa: PLC0414 - shared synthetic CA fixture
    deadline,
    peer,
    read_exact,
    silent,
    trusted as trusted,  # noqa: PLC0414 - shared synthetic CA fixture
)

_HEADER = struct.Struct("!IIII")
_HOST = "relay.fixture.invalid"
_LIMITS = TtsDuplexLimits(20, 100_000, 20, 100_000)
_STOP = _HEADER.pack(2, 2, 7, 0)


def _audio(body: bytes) -> bytes:
    return _HEADER.pack(3, 0x4100, 0, len(body)) + body


def _exchange(
    io: TtsTlsIO,
    outgoing: tuple[bytes, ...] = (),
    *,
    limits: TtsDuplexLimits = _LIMITS,
    end: float | None = None,
    cancelled: Event | None = None,
) -> TtsDuplexOutcome:
    return exchange_tts_tls(
        io,
        outgoing,
        mode="tls_plain",
        limits=limits,
        deadline=deadline() if end is None else end,
        cancelled=Event() if cancelled is None else cancelled,
    )


def test_peer_silence_does_not_block_complete_upload(trusted: ssl.SSLContext) -> None:
    outgoing = (b"one", b"two", b"three")
    expected = b"".join(map(build_tts_full_duplex_audio, outgoing))

    def serve(connection: socket.socket, finish: Event) -> bytes:
        # No response until upload completes: a blocking recv-first shim fails.
        data = read_exact(connection, len(expected))
        for byte in _audio(b"downstream") + _STOP:
            connection.sendall(bytes([byte]))
        assert finish.wait(3)
        return data

    with peer(trusted, serve) as (tcp, result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        outcome = _exchange(io, outgoing)
        assert outcome.reason == "stop_response"
        assert [record.body for record in outcome.records] == [b"downstream", b""]
        assert outcome.records[-1].status == 7  # not interpreted as ACK/success
        assert outcome.sent_records == 3 and outcome.sent_bytes == len(expected)
        assert outcome.local_closed and outcome.outbound_intact
        assert io.local_closed
        with pytest.raises(PyEzvizError, match="closed"):
            io.sendall(b"never STOP", deadline(), Event())
    assert result.result() == expected


def test_both_directions_progress_under_real_tcp_backpressure(trusted: ssl.SSLContext) -> None:
    count = 160
    bodies = tuple(bytes([i % 256]) * 8192 for i in range(count))
    inbound = tuple(bytes([(i + 17) % 256]) * 8192 for i in range(count))
    expected = b"".join(map(build_tts_full_duplex_audio, bodies))

    def serve(connection: socket.socket, finish: Event) -> bytes:
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # Deliberately write much more than a socket window before reading.
        # Serial send-all/read-all on both sides would stop making progress.
        for body in inbound:
            connection.sendall(_audio(body))
        data = read_exact(connection, len(expected))
        connection.sendall(_STOP)
        assert finish.wait(3)
        return data

    with peer(trusted, serve) as (tcp, result):
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        limits = TtsDuplexLimits(count + 1, len(expected) + 16, count, len(expected))
        outcome = _exchange(io, bodies, limits=limits)
        assert outcome.reason == "stop_response"
        assert tuple(record.body for record in outcome.records[:-1]) == inbound
        assert outcome.sent_records == count
        assert outcome.sent_bytes == len(expected)
        assert outcome.received_bytes == len(expected) + 16
        assert outcome.local_closed and outcome.outbound_intact
    assert result.result() == expected


@pytest.mark.parametrize("cancel", [False, True])
def test_silent_peer_deadline_and_cancellation(trusted: ssl.SSLContext, cancel: bool) -> None:
    stop = Event()
    timer = Timer(0.06, stop.set)
    with peer(trusted, silent) as (tcp, _):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        started = time.monotonic()
        if cancel:
            timer.start()
        try:
            result = _exchange(io, end=deadline(2 if cancel else 0.06), cancelled=stop)
        finally:
            timer.cancel()
            if cancel:
                timer.join()
        assert result.reason == ("cancelled" if cancel else "timeout")
        assert time.monotonic() - started < 0.6
        assert result.local_closed and result.received_bytes == 0


@pytest.mark.parametrize("cancel", [False, True])
def test_write_backpressure_is_bounded(trusted: ssl.SSLContext, cancel: bool) -> None:
    stop = Event()
    timer = Timer(0.06, stop.set)
    with peer(trusted, silent) as (tcp, _):
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        bodies = (b"x" * 8192,) * 2048
        if cancel:
            timer.start()
        try:
            result = _exchange(
                io,
                bodies,
                limits=TtsDuplexLimits(2, 64, 2048, 20_000_000),
                end=deadline(2 if cancel else 0.08),
                cancelled=stop,
            )
        finally:
            timer.cancel()
            if cancel:
                timer.join()
        assert result.reason == ("cancelled" if cancel else "timeout")
        assert result.local_closed and result.sent_records < len(bodies)
        assert not result.outbound_intact


@pytest.mark.parametrize(
    "wire,reason,record_count,consumed",
    [
        (_audio(b"a") + _audio(b"b"), "receive_limit", 1, 17),
        (_HEADER.pack(3, 0, 0, 30), "receive_limit", 0, 16),
        (_HEADER.pack(3, 0, 0, 0), "failed", 0, 16),
        (_HEADER.pack(3, 0, 0, 0x2C01), "failed", 0, 16),
        (_HEADER.pack(7, 0, 0, 2), "failed", 0, 16),
        (_HEADER.pack(2, 1, 0, 0), "failed", 0, 16),
        (_HEADER.pack(4, 3, 0, 1), "failed", 0, 16),
        (_HEADER.pack(4, 3, 11, 0), "notification", 1, 16),
    ],
)
def test_receive_limits_and_invalid_headers(
    trusted: ssl.SSLContext, wire: bytes, reason: str, record_count: int, consumed: int
) -> None:
    def serve(connection: socket.socket, finish: Event) -> None:
        connection.sendall(wire)
        assert finish.wait(3)

    with peer(trusted, serve) as (tcp, _):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        result = _exchange(io, limits=TtsDuplexLimits(1, 32, 1, 32))
        assert result.reason == reason and len(result.records) == record_count
        assert result.received_bytes == consumed
        assert result.local_closed


@pytest.mark.parametrize("wire", [b"", b"abc", _HEADER.pack(3, 0, 0, 5) + b"abc"])
def test_clean_tls_eof_vs_partial_talk_record(trusted: ssl.SSLContext, wire: bytes) -> None:
    def serve(connection: socket.socket, _finish: Event) -> None:
        connection.sendall(wire)
        assert isinstance(connection, ssl.SSLSocket)
        with suppress(ssl.SSLError):
            connection.unwrap().close()

    with peer(trusted, serve) as (tcp, _):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        result = _exchange(io)
        assert result.reason == ("truncated" if wire else "eof")
        assert result.local_closed and result.received_bytes == len(wire)


def test_abrupt_tls_eof_is_failure(trusted: ssl.SSLContext) -> None:
    with peer(trusted, lambda _conn, _finish: None) as (tcp, _):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        result = _exchange(io)
        assert result.reason == "failed" and result.local_closed


@pytest.mark.parametrize(
    "outgoing,limits",
    [
        ((b"",), _LIMITS),
        ((b"x" * 0x2C01,), _LIMITS),
        ((bytearray(b"x"),), _LIMITS),
        ([b"x"], _LIMITS),
        ((b"x", b"y"), replace(_LIMITS, max_outbound_records=1)),
        ((b"xx",), replace(_LIMITS, max_outbound_bytes=17)),
    ],
)
def test_argument_rejection_does_not_consume(
    trusted: ssl.SSLContext, outgoing: tuple[bytes, ...], limits: TtsDuplexLimits
) -> None:
    with peer(trusted, silent) as (tcp, _):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        with pytest.raises(ValueError):
            _exchange(io, outgoing, limits=limits)
        assert not io.local_closed
        io.close(deadline())


@pytest.mark.parametrize("value", [True, 0, -1, 1.0, float("inf")])
def test_invalid_limits(value: int) -> None:
    with pytest.raises(ValueError):
        TtsDuplexLimits(value, 100, 1, 100)
    with pytest.raises(ValueError):
        TtsDuplexLimits(1, 15, 1, 100)


def test_overlap_rejected_without_closing_active_pump(trusted: ssl.SSLContext) -> None:
    seen = Event()
    stop = Event()

    def serve(connection: socket.socket, finish: Event) -> None:
        assert read_exact(connection, 17) == build_tts_full_duplex_audio(b"x")
        seen.set()
        assert finish.wait(3)

    with peer(trusted, serve) as (tcp, _), ThreadPoolExecutor(max_workers=1) as pool:
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        pending = pool.submit(_exchange, io, (b"x",), cancelled=stop)
        try:
            assert seen.wait(1)
            for operation in (
                lambda: io.recv(1, deadline(), Event()),
                lambda: io.sendall(b"x", deadline(), Event()),
                lambda: io.close(deadline()),
                lambda: _exchange(io),
            ):
                with pytest.raises(PyEzvizError, match="owner is busy"):
                    operation()
            assert not io.local_closed
        finally:
            stop.set()
        assert pending.result(timeout=1).reason == "cancelled"
        assert io.local_closed


class _ScriptedSocket:
    """No network: strict short/WANT/error schedule for SSL contract probes."""

    def __init__(self) -> None:
        self.reads: deque[bytes | BaseException] = deque()
        self.sends: deque[int | BaseException] = deque()
        self.buffers: list[bytes] = []
        self.inside = False

    def recv(self, size: int) -> bytes:
        assert not self.inside, "simultaneous SSL calls"
        self.inside = True
        try:
            item = self.reads.popleft() if self.reads else ssl.SSLWantReadError()
            if isinstance(item, BaseException):
                raise item
            assert len(item) <= size
            return item
        finally:
            self.inside = False

    def send(self, data: bytes) -> int:
        assert not self.inside, "simultaneous SSL calls"
        self.inside = True
        try:
            self.buffers.append(data)
            item = self.sends.popleft() if self.sends else len(data)
            if isinstance(item, BaseException):
                raise item
            return item
        finally:
            self.inside = False


class _Lease:
    def __init__(self, connection: _ScriptedSocket) -> None:
        self.connection = connection
        self.local_closed = False

    @contextmanager
    def consume_nonblocking(self) -> Iterator[ssl.SSLSocket]:
        try:
            yield cast(ssl.SSLSocket, self.connection)
        finally:
            self.local_closed = True


class _Ready:
    masks: list[int]

    def __init__(self) -> None:
        self.masks = []

    def __enter__(self) -> _Ready:
        return self

    def __exit__(self, *_args: object) -> None:
        pass

    def register(self, _connection: ssl.SSLSocket, _mask: int) -> None:
        pass

    def modify(self, _connection: ssl.SSLSocket, mask: int) -> None:
        self.masks.append(mask)

    def select(self, _timeout: float) -> list[tuple[None, int]]:
        return [(None, selectors.EVENT_READ | selectors.EVENT_WRITE)]


def test_wants_retry_exact_buffers_cross_direction_and_partial_send(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connection = _ScriptedSocket()
    connection.reads.extend(
        [
            ssl.SSLWantWriteError(),
            ssl.SSLWantReadError(),
            ssl.SSLWantReadError(),
            ssl.SSLWantReadError(),
            ssl.SSLWantReadError(),
            ssl.SSLWantReadError(),
            _STOP,
        ]
    )
    connection.sends.extend([ssl.SSLWantReadError(), ssl.SSLWantWriteError(), 3])
    ready = _Ready()
    monkeypatch.setattr(selectors, "DefaultSelector", lambda: ready)
    result = _exchange(cast(TtsTlsIO, _Lease(connection)), (b"abc",))
    assert result.reason == "stop_response" and result.local_closed
    assert result.sent_records == 1 and result.sent_bytes == 19
    assert connection.buffers[0] is connection.buffers[1]
    assert connection.buffers[1] is connection.buffers[2]
    assert connection.buffers[3] == build_tts_full_duplex_audio(b"abc")[3:]
    assert selectors.EVENT_READ | selectors.EVENT_WRITE in ready.masks


def test_uncertain_partial_send_never_retried_or_followed_by_stop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connection = _ScriptedSocket()
    connection.sends.extend([3, OSError("synthetic-secret-do-not-leak")])
    monkeypatch.setattr(selectors, "DefaultSelector", _Ready)
    result = _exchange(cast(TtsTlsIO, _Lease(connection)), (b"abc", b"later"))
    assert result.reason == "failed" and result.local_closed
    assert result.sent_bytes == 3 and result.sent_records == 0
    assert not result.outbound_intact
    assert len(connection.buffers) == 2
    assert "secret" not in repr(result) and "abc" not in repr(result)


def test_post_call_deadline_uses_absolute_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = _ScriptedSocket()
    connection.sends.extend([3])
    monkeypatch.setattr(selectors, "DefaultSelector", _Ready)
    now = 0.0

    def clock() -> float:
        nonlocal now
        now += 1
        return now

    monkeypatch.setattr(time, "monotonic", clock)
    result = _exchange(cast(TtsTlsIO, _Lease(connection)), (b"abc",), end=5.5)
    assert result.reason == "timeout" and result.local_closed
    assert result.sent_bytes == 3 and len(connection.buffers) == 1
    assert not result.outbound_intact


def test_baseexception_releases_actual_lease_and_preserves_primary(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_close = ssl.SSLSocket.close

    def interrupt(_self: object, _connection: object) -> str:
        raise KeyboardInterrupt("primary")

    def fail_close(connection: ssl.SSLSocket) -> None:
        real_close(connection)
        if connection.server_hostname == _HOST:
            raise OSError("secondary close failure")

    with peer(trusted, silent) as (tcp, _):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        monkeypatch.setattr(_tts_duplex._Pump, "run", interrupt)
        monkeypatch.setattr(ssl.SSLSocket, "close", fail_close)
        with pytest.raises(KeyboardInterrupt, match="primary"):
            _exchange(io)
        assert not io.local_closed  # cleanup raised despite actual fixture close
        with pytest.raises(PyEzvizError, match="local close failed"):
            io.close(deadline())


def test_close_failure_preserves_timeout_and_is_unconfirmed(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_close = ssl.SSLSocket.close

    def fail_close(connection: ssl.SSLSocket) -> None:
        real_close(connection)
        if connection.server_hostname == _HOST:
            raise OSError("synthetic-secret")

    with peer(trusted, silent) as (tcp, _):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        monkeypatch.setattr(ssl.SSLSocket, "close", fail_close)
        result = _exchange(io, end=deadline(0.02))
        assert result.reason == "timeout" and not result.local_closed
        assert "secret" not in repr(result)


@pytest.mark.parametrize("progress", [0, -1, 1000])
def test_invalid_write_progress_aborts_without_retry(
    monkeypatch: pytest.MonkeyPatch, progress: int
) -> None:
    connection = _ScriptedSocket()
    connection.sends.append(progress)
    monkeypatch.setattr(selectors, "DefaultSelector", _Ready)
    result = _exchange(cast(TtsTlsIO, _Lease(connection)), (b"abc",))
    assert result.reason == "failed" and result.local_closed
    assert not result.outbound_intact and result.sent_bytes == 0
    assert len(connection.buffers) == 1


def test_buffered_tls_data_is_attempted_before_select(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = _ScriptedSocket()
    connection.reads.extend([_HEADER.pack(3, 0, 0, 3), b"abc", _STOP])

    def forbidden(_self: object, _timeout: float) -> object:
        pytest.fail("SSL-buffered records were delayed by a readiness wait")

    monkeypatch.setattr(selectors, "DefaultSelector", _Ready)
    monkeypatch.setattr(_Ready, "select", forbidden)
    result = _exchange(cast(TtsTlsIO, _Lease(connection)), (b"other",))
    assert result.reason == "stop_response" and result.sent_records == 1
    assert [record.body for record in result.records] == [b"abc", b""]


@pytest.mark.parametrize("mode", ["device_ecdh_envelopes", "", "verified_tls"])
def test_tls_does_not_infer_plain_inner_control_profile(mode: str) -> None:
    lease = _Lease(_ScriptedSocket())
    with pytest.raises(ValueError, match="Explicit plain"):
        exchange_tts_tls(
            cast(TtsTlsIO, lease),
            (),
            mode=cast(Literal["tls_plain"], mode),
            limits=_LIMITS,
            deadline=deadline(),
            cancelled=Event(),
        )
    assert not lease.local_closed


@pytest.mark.parametrize("end", [float("inf"), float("nan"), True])
def test_nonfinite_or_boolean_deadline_rejected_before_lease(end: float) -> None:
    lease = _Lease(_ScriptedSocket())
    with pytest.raises(ValueError, match="Finite absolute"):
        _exchange(cast(TtsTlsIO, lease), end=end)
    assert not lease.local_closed


@pytest.mark.parametrize("outgoing", [(), (b"never sent",)])
def test_precancelled_validation_leaves_ownership_with_caller(
    monkeypatch: pytest.MonkeyPatch, outgoing: tuple[bytes, ...]
) -> None:
    connection = _ScriptedSocket()
    stop = Event()
    stop.set()
    monkeypatch.setattr(selectors, "DefaultSelector", _Ready)
    lease = _Lease(connection)
    with pytest.raises(TtsSessionCancelled):
        _exchange(cast(TtsTlsIO, lease), outgoing, cancelled=stop)
    assert not lease.local_closed and not connection.buffers


def test_fragment_progress_never_renews_absolute_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = _ScriptedSocket()
    # Never stall: even continuous valid read progress must respect the budget.
    connection.reads.extend(bytes([byte]) for byte in _audio(b"abc") * 5)
    monkeypatch.setattr(selectors, "DefaultSelector", _Ready)
    now = 0.0

    def clock() -> float:
        nonlocal now
        now += 1
        return now

    monkeypatch.setattr(time, "monotonic", clock)
    result = _exchange(cast(TtsTlsIO, _Lease(connection)), end=10.5)
    assert result.reason == "timeout" and result.local_closed
    assert result.received_bytes == 4 and result.records == ()


@pytest.mark.parametrize("cancel", [False, True])
def test_validation_scan_observes_budget_and_cancel_before_admission(
    monkeypatch: pytest.MonkeyPatch, cancel: bool
) -> None:
    # If the scan goes past the first few bodies, the late invalid object raises
    # ValueError instead. This proves early exit rather than a post-scan check.
    bodies = cast(tuple[bytes, ...], (b"x",) * 100 + (object(),))
    stop = Event()
    lease = _Lease(_ScriptedSocket())
    ticks = 0

    def clock() -> float:
        nonlocal ticks
        ticks += 1
        if cancel and ticks == 4:
            stop.set()
        return float(ticks)

    monkeypatch.setattr(time, "monotonic", clock)
    with pytest.raises(TtsSessionCancelled if cancel else TimeoutError):
        _exchange(
            cast(TtsTlsIO, lease),
            bodies,
            limits=TtsDuplexLimits(1, 16, 101, 2000),
            end=1000 if cancel else 3.5,
            cancelled=stop,
        )
    assert ticks == 4
    assert not lease.local_closed and not lease.connection.buffers
    assert not lease.connection.reads


def test_expired_empty_batch_retains_real_adapter_ownership(trusted: ssl.SSLContext) -> None:
    with peer(trusted, silent) as (tcp, _):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        with pytest.raises(TimeoutError):
            _exchange(io, end=deadline(-1))
        assert not io.local_closed
        io.close(deadline())
        assert io.local_closed
