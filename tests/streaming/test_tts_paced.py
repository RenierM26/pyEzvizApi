"""Deterministic single-owner lifecycle faults; no network or external credentials."""

# Private wire/state probes and synthetic fixtures are intentional.
# ruff: noqa: PLR2004

from __future__ import annotations

from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from itertools import pairwise
import selectors
import ssl
import struct
from threading import Event
import time
from typing import cast

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode
from pyezvizapi.streaming.cloud._tts_duplex import TtsDuplexLimits
from pyezvizapi.streaming.cloud._tts_paced import TtsPacedOutcome, exchange_tts_paced
from pyezvizapi.streaming.cloud._tts_session import TtsSessionCancelled
from pyezvizapi.streaming.cloud._tts_tls_io import TtsTlsIO

_HEADER = struct.Struct("!IIII")
_LIMITS = TtsDuplexLimits(30, 100_000, 30, 100_000)
_URL = "tts://fixture.invalid/opaque-test-url"
_UNITS = (b"a" * 160, b"b" * 160, b"c" * 160)


def wire(kind: int, selector: int, body: bytes = b"", status: int = 0) -> bytes:
    return _HEADER.pack(kind, selector, status, len(body)) + body


class Clock:
    now = 10.0


class Socket:
    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.incoming = bytearray()
        self.outgoing = bytearray()
        self.frames: list[tuple[float, int, int, bytes]] = []
        self.start_reply = wire(2, 1, b"audio_code_value=1;")
        self.audio_reply = b""
        self.stop_reply = wire(2, 2, status=77)
        self.actions: deque[int | BaseException] = deque()
        self.buffers: list[bytes] = []
        self.send_cost = 0.0
        self.read_cost = 0.0
        self.read_max = 100_000
        self.after_start = False
        self.after_audio = False
        self.eof = False
        self.received = 0
        self.inside = False

    def recv(self, size: int) -> bytes:
        assert not self.inside
        self.inside = True
        try:
            self.clock.now += self.read_cost
            if not self.incoming:
                if self.eof:
                    return b""
                raise ssl.SSLWantReadError
            size = min(size, self.read_max)
            value = bytes(self.incoming[:size])
            del self.incoming[:size]
            self.received += len(value)
            return value
        finally:
            self.inside = False

    def send(self, data: bytes) -> int:
        assert not self.inside
        self.inside = True
        try:
            self.buffers.append(data)
            action = self.actions.popleft() if self.actions else len(data)
            if isinstance(action, BaseException):
                raise action
            self.clock.now += self.send_cost
            self.outgoing.extend(data[:action])
            while len(self.outgoing) >= 16:
                kind, selector, _, size = _HEADER.unpack(self.outgoing[:16])
                if len(self.outgoing) < 16 + size:
                    break
                body = bytes(self.outgoing[16 : 16 + size])
                del self.outgoing[: 16 + size]
                self.frames.append((self.clock.now, kind, selector, body))
                if selector == 4 and not self.after_start:
                    self.incoming.extend(self.start_reply)
                    self.after_start = True
                elif kind == 3 and not self.after_audio:
                    self.incoming.extend(self.audio_reply)
                    self.after_audio = True
                elif kind == 1 and selector == 2:
                    self.incoming.extend(self.stop_reply)
            return action
        finally:
            self.inside = False


class Lease:
    def __init__(self, connection: Socket) -> None:
        self.connection = connection
        self.entries = 0
        self.local_closed = False
        self.busy = False
        self.fail_close = False

    @contextmanager
    def consume_nonblocking(self) -> Iterator[ssl.SSLSocket]:
        if self.busy:
            raise PyEzvizError("busy")
        self.entries += 1
        try:
            yield cast(ssl.SSLSocket, self.connection)
        finally:
            if self.fail_close:
                raise OSError("private-close-detail")
            self.local_closed = True


@pytest.fixture
def rig(monkeypatch: pytest.MonkeyPatch) -> tuple[Clock, Socket, Lease]:
    clock = Clock()
    connection = Socket(clock)

    class Selector:
        def __enter__(self) -> Selector:
            return self

        def __exit__(self, *_args: object) -> None:
            pass

        def register(self, _connection: object, _mask: int) -> None:
            pass

        def modify(self, _connection: object, _mask: int) -> None:
            pass

        def select(self, timeout: float) -> list[tuple[None, int]]:
            assert 0 < timeout <= 0.05
            clock.now += min(timeout, 0.001)
            return [(None, selectors.EVENT_READ | selectors.EVENT_WRITE)]

    monkeypatch.setattr(time, "monotonic", lambda: clock.now)
    monkeypatch.setattr(selectors, "DefaultSelector", Selector)
    return clock, connection, Lease(connection)


def exchange(
    lease: Lease,
    outgoing: tuple[bytes, ...] = _UNITS,
    *,
    limits: TtsDuplexLimits = _LIMITS,
    end: float = 12,
    cancelled: Event | None = None,
    max_lateness: float = 0.01,
) -> TtsPacedOutcome:
    return exchange_tts_paced(
        cast(TtsTlsIO, lease),
        _URL,
        outgoing,
        timestamp=1,
        uuid="synthetic-client",
        audio_code=TtsAudioCode(1, "audio_code_value"),
        mode="tls_plain",
        limits=limits,
        deadline=end,
        cancelled=Event() if cancelled is None else cancelled,
        max_lateness=max_lateness,
    )


def test_joined_pacing_reads_during_gaps_and_last_duration(
    rig: tuple[Clock, Socket, Lease],
) -> None:
    _, connection, lease = rig
    connection.audio_reply = wire(3, 0x4100, b"independent" * 16) + wire(2, 5, b"mic")
    result = exchange(lease)
    assert result.reason == "stop_response"
    assert result.start_write_completed and result.start_response_accepted and result.codec_matched
    assert result.stop_attempted and result.stop_write_completed and result.outbound_intact
    assert result.sent_audio_records == 3 and result.sent_audio_bytes == 480
    assert result.sent_records == 5 and lease.entries == 1 and result.local_closed
    assert [item[1:3] for item in connection.frames] == [
        (1, 4),
        (3, 0x4100),
        (3, 0x4100),
        (3, 0x4100),
        (1, 2),
    ]
    times = [item[0] for item in connection.frames[1:]]
    assert times == pytest.approx([10, 10.02, 10.04, 10.06])
    assert tuple(item[3] for item in connection.frames[1:-1]) == _UNITS
    assert [item.event for item in result.records] == [
        "audio",
        "microphone_response",
        "stop_response",
    ]
    assert result.records[-1].status == 77
    assert result.sent_bytes == sum(16 + len(frame[3]) for frame in connection.frames)
    assert result.received_bytes == connection.received
    assert "opaque-test-url" not in repr(result) and "independent" not in repr(result)


def test_empty_batch_still_joins_start_stop(rig: tuple[Clock, Socket, Lease]) -> None:
    _, connection, lease = rig
    result = exchange(lease, ())
    assert result.stop_write_completed and result.sent_audio_records == 0
    assert [f[1:3] for f in connection.frames] == [(1, 4), (1, 2)]


@pytest.mark.parametrize(
    "reply,accepted,reason,read_count",
    [
        (wire(2, 1, b"audio_code_value=2;"), True, "codec_mismatch", 35),
        (wire(2, 1, b"audio_code_value=7;"), True, "codec_mismatch", 35),
        (wire(2, 1, b"invalid;"), True, "failed", 24),
        (wire(2, 1, b"audio_code_value=1;audio_code_value=1;"), True, "failed", 54),
        (wire(2, 1), False, "failed", 16),
        (wire(2, 1, b"ignored", status=6), False, "failed", 16),
        (wire(4, 3), False, "failed", 16),
        (wire(6, 1, b"wrapped"), False, "failed", 16),
        (_HEADER.pack(2, 1, 0, 65537), False, "failed", 16),
    ],
)
def test_strict_start_never_sends_media_or_cleanup_stop(
    rig: tuple[Clock, Socket, Lease], reply: bytes, accepted: bool, reason: str, read_count: int
) -> None:
    _, connection, lease = rig
    connection.start_reply = reply
    result = exchange(lease)
    assert result.reason == reason and result.start_response_accepted == accepted
    assert result.received_bytes == read_count
    assert result.sent_audio_records == 0 and not result.stop_attempted and result.local_closed
    assert len(connection.frames) == 1


@pytest.mark.parametrize("terminal", [wire(2, 2), wire(4, 3), wire(2, 3)])
def test_terminal_during_pacing_suppresses_remaining_audio_and_stop(
    rig: tuple[Clock, Socket, Lease], terminal: bytes
) -> None:
    _, connection, lease = rig
    connection.audio_reply = terminal
    result = exchange(lease)
    assert result.reason in {"stop_response", "notification"}
    assert result.sent_audio_records == 1 and not result.stop_attempted
    assert result.local_closed


def test_late_progress_never_catches_up_or_rebases(rig: tuple[Clock, Socket, Lease]) -> None:
    _, connection, lease = rig
    connection.send_cost = 0.006
    result = exchange(lease, max_lateness=0.01)
    assert result.reason == "pacing_late" and not result.stop_attempted
    # First unit completed within tolerance. A second write takes cumulative
    # lateness beyond the fixed epoch; its successful local bytes remain counted.
    audio = [frame[0] for frame in connection.frames if frame[1] == 3]
    assert len(audio) == 2 and audio[1] - audio[0] >= 0.02
    assert result.sent_audio_records == 2 and result.outbound_intact


def test_read_flood_cannot_bypass_pacing_tolerance(rig: tuple[Clock, Socket, Lease]) -> None:
    _, connection, lease = rig
    connection.read_cost = 0.012
    connection.audio_reply = wire(2, 5, b"mic") * 20
    result = exchange(lease)
    assert result.reason == "pacing_late" and 1 <= result.sent_audio_records <= 3
    times = [frame[0] for frame in connection.frames if frame[1] == 3]
    assert all(b - a >= 0.02 for a, b in pairwise(times))
    assert not result.stop_attempted and result.local_closed


def test_want_retries_preserve_buffer_then_short_write(rig: tuple[Clock, Socket, Lease]) -> None:
    _, connection, lease = rig
    connection.actions.extend([ssl.SSLWantReadError(), ssl.SSLWantWriteError(), 3])
    result = exchange(lease)
    assert result.stop_write_completed
    assert connection.buffers[0] is connection.buffers[1] is connection.buffers[2]
    assert connection.buffers[3] == connection.buffers[0][3:]


@pytest.mark.parametrize("stage", ["start", "audio", "stop"])
def test_partial_write_failure_never_appends_stop_or_retry(
    rig: tuple[Clock, Socket, Lease], stage: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, connection, lease = rig
    original = connection.send
    failed = False

    def send(data: bytes) -> int:
        nonlocal failed
        target = {"start": 4, "audio": 0x4100, "stop": 2}[stage]
        if not failed and len(data) >= 16 and _HEADER.unpack(data[:16])[1] == target:
            connection.actions.extend([3, OSError("secret-write")])
            failed = True
        return original(data)

    monkeypatch.setattr(connection, "send", send)
    result = exchange(lease)
    assert result.reason == "failed" and result.local_closed and not result.outbound_intact
    assert not result.stop_write_completed
    assert result.stop_attempted == (stage == "stop")
    assert result.sent_audio_records == (3 if stage == "stop" else 0)
    assert "secret" not in repr(result)


@pytest.mark.parametrize("during", ["start", "pacing", "stop"])
@pytest.mark.parametrize("cancel", [False, True])
def test_one_deadline_and_cancellation_in_each_phase(
    rig: tuple[Clock, Socket, Lease],
    during: str,
    cancel: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock, connection, lease = rig
    event = Event()
    original = connection.recv
    if during == "start":
        connection.start_reply = b""
    if during == "stop":
        connection.stop_reply = b""
    cutoff = {"start": 10.01, "pacing": 10.01, "stop": 10.08}[during]

    def recv(size: int) -> bytes:
        if cancel and clock.now >= cutoff:
            event.set()
        return original(size)

    monkeypatch.setattr(connection, "recv", recv)
    result = exchange(lease, end=12 if cancel else cutoff, cancelled=event)
    assert result.reason == ("cancelled" if cancel else "timeout")
    assert result.stop_write_completed == (during == "stop")
    assert result.local_closed
    assert clock.now < cutoff + 0.002


@pytest.mark.parametrize(
    "limits",
    [
        replace(_LIMITS, max_inbound_records=1),
        replace(_LIMITS, max_inbound_bytes=16),
        replace(_LIMITS, max_inbound_bytes=35),
    ],
)
def test_start_uses_receive_budget_without_body_overread(
    rig: tuple[Clock, Socket, Lease], limits: TtsDuplexLimits
) -> None:
    _, connection, lease = rig
    result = exchange(lease, limits=limits)
    assert result.reason == "receive_limit" and result.sent_audio_records == 0
    assert result.received_bytes <= limits.max_inbound_bytes
    assert not result.stop_attempted and result.local_closed
    assert result.received_bytes == connection.received


def test_start_also_counts_against_post_start_record_limit(
    rig: tuple[Clock, Socket, Lease],
) -> None:
    _, connection, lease = rig
    connection.audio_reply = wire(2, 5, b"mic") + wire(2, 5, b"unread")
    result = exchange(lease, limits=replace(_LIMITS, max_inbound_records=2))
    assert result.reason == "receive_limit" and len(result.records) == 1
    assert connection.incoming == wire(2, 5, b"unread")
    assert not result.stop_attempted


def test_audio_code_subclass_is_rejected_without_field_access(
    rig: tuple[Clock, Socket, Lease],
) -> None:
    """The exact-type gate must precede arbitrary subclass attribute hooks."""

    unexpected_reads: list[str] = []

    class CallbackCode(TtsAudioCode):
        def __getattribute__(self, name: str) -> object:
            if name in {"value", "source"}:
                unexpected_reads.append(name)
                raise AttributeError(name)
            return super().__getattribute__(name)

    _, connection, lease = rig
    with pytest.raises(ValueError, match=r"Explicit ordinary G\.711 audio code required"):
        exchange_tts_paced(
            cast(TtsTlsIO, lease),
            _URL,
            _UNITS,
            timestamp=1,
            uuid="synthetic-client",
            audio_code=CallbackCode(1, "audio_code_value"),
            mode="tls_plain",
            limits=_LIMITS,
            deadline=12,
            cancelled=Event(),
        )
    assert not unexpected_reads
    assert lease.entries == 0 and not lease.local_closed
    assert connection.frames == []


@pytest.mark.parametrize("body", [b"x", b"x" * 159, b"x" * 161, b"x" * 320, bytearray(160)])
def test_invalid_units_do_not_consume(rig: tuple[Clock, Socket, Lease], body: bytes) -> None:
    _, _, lease = rig
    with pytest.raises(ValueError):
        exchange(lease, (body,))
    assert lease.entries == 0 and not lease.local_closed


@pytest.mark.parametrize(
    "limits",
    [replace(_LIMITS, max_outbound_records=4), replace(_LIMITS, max_outbound_bytes=528)],
)
def test_both_control_frames_are_admitted_before_consumption(
    rig: tuple[Clock, Socket, Lease], limits: TtsDuplexLimits
) -> None:
    _, _, lease = rig
    with pytest.raises(ValueError):
        exchange(lease, limits=limits)
    assert lease.entries == 0


@pytest.mark.parametrize("lateness", [True, 0, -1, float("inf"), float("nan"), 1.01])
def test_finite_pacing_tolerance(rig: tuple[Clock, Socket, Lease], lateness: float) -> None:
    _, _, lease = rig
    with pytest.raises(ValueError):
        exchange(lease, max_lateness=lateness)
    assert lease.entries == 0


@pytest.mark.parametrize("cancel", [False, True])
def test_prevalidation_deadline_cancel_empty_batch(
    rig: tuple[Clock, Socket, Lease], cancel: bool
) -> None:
    _, _, lease = rig
    event = Event()
    if cancel:
        event.set()
    with pytest.raises(TtsSessionCancelled if cancel else TimeoutError):
        exchange(lease, (), end=10, cancelled=event)
    assert lease.entries == 0


def test_owner_rejection_preserves_existing_owner(rig: tuple[Clock, Socket, Lease]) -> None:
    _, _, lease = rig
    lease.busy = True
    with pytest.raises(PyEzvizError, match="busy"):
        exchange(lease)
    assert lease.entries == 0 and not lease.local_closed


@pytest.mark.parametrize("failed", [False, True])
def test_cleanup_failure_preserves_primary(rig: tuple[Clock, Socket, Lease], failed: bool) -> None:
    _, connection, lease = rig
    lease.fail_close = True
    if failed:
        connection.start_reply = b""
    result = exchange(lease, end=10.1)
    assert result.reason == ("timeout" if failed else "close_failed")
    assert not result.local_closed


def test_fragmented_start_and_audio_no_reader_handoff(rig: tuple[Clock, Socket, Lease]) -> None:
    _, connection, lease = rig
    connection.read_max = 1
    connection.audio_reply = wire(3, 0x4100, b"x" * 160)
    result = exchange(lease)
    assert result.stop_write_completed and lease.entries == 1
    assert result.records[0].body == b"x" * 160


def test_baseexception_cleanup_propagates(rig: tuple[Clock, Socket, Lease]) -> None:
    _, connection, lease = rig
    connection.actions.append(KeyboardInterrupt("primary"))
    with pytest.raises(KeyboardInterrupt, match="primary"):
        exchange(lease)
    assert lease.local_closed and lease.entries == 1


@pytest.mark.parametrize("value", [True, 0, 7, 19, 99, -1])
def test_declared_codec_must_be_g711(rig: tuple[Clock, Socket, Lease], value: int) -> None:
    _, _, lease = rig
    with pytest.raises(ValueError, match=r"G\.711"):
        exchange_tts_paced(
            cast(TtsTlsIO, lease),
            _URL,
            _UNITS,
            timestamp=1,
            uuid="fixture",
            audio_code=TtsAudioCode(value, "audio_code_value"),
            mode="tls_plain",
            limits=_LIMITS,
            deadline=12,
            cancelled=Event(),
        )
    assert lease.entries == 0


def test_explicit_plain_mode_is_required(rig: tuple[Clock, Socket, Lease]) -> None:
    _, _, lease = rig
    with pytest.raises(ValueError, match="Explicit plain"):
        exchange_tts_paced(
            cast(TtsTlsIO, lease),
            _URL,
            _UNITS,
            timestamp=1,
            uuid="fixture",
            audio_code=TtsAudioCode(1, "audio_code_value"),
            mode="device_ecdh_envelopes",  # type: ignore[arg-type]
            limits=_LIMITS,
            deadline=12,
            cancelled=Event(),
        )
    assert lease.entries == 0


def test_supported_text_codec_matches_caller_enum(rig: tuple[Clock, Socket, Lease]) -> None:
    _, connection, lease = rig
    connection.start_reply = wire(2, 1, b"audio_code_type=G711_MU;")
    result = exchange(lease)
    assert result.codec_matched and result.stop_write_completed


@pytest.mark.parametrize(
    "bad", [wire(2, 1, b"duplicate"), wire(7, 0, b"wrapped"), wire(3, 0), wire(4, 3, b"not-empty")]
)
def test_invalid_poststart_record_precludes_stop(
    rig: tuple[Clock, Socket, Lease], bad: bytes
) -> None:
    _, connection, lease = rig
    connection.audio_reply = bad
    result = exchange(lease)
    assert result.reason == "failed" and result.sent_audio_records == 1
    assert result.received_bytes == len(connection.start_reply) + 16
    assert not result.stop_attempted and result.local_closed


@pytest.mark.parametrize("prefix", [b"", b"abc", _HEADER.pack(2, 1, 0, 20) + b"partial"])
def test_start_eof_is_not_acceptance(
    rig: tuple[Clock, Socket, Lease], prefix: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, connection, lease = rig
    connection.start_reply = prefix
    original = connection.send

    def send(data: bytes) -> int:
        sent = original(data)
        connection.eof = True
        return sent

    monkeypatch.setattr(connection, "send", send)
    result = exchange(lease)
    assert result.reason == ("truncated" if prefix else "eof")
    assert not result.start_response_accepted and not result.stop_attempted
    assert result.local_closed


@pytest.mark.parametrize("cancel", [False, True])
def test_validation_loop_is_interruptible(
    rig: tuple[Clock, Socket, Lease], monkeypatch: pytest.MonkeyPatch, cancel: bool
) -> None:
    clock, _, lease = rig
    event = Event()
    checks = 0

    def now() -> float:
        nonlocal checks
        checks += 1
        if checks == 3:
            if cancel:
                event.set()
            else:
                clock.now = 12
        return clock.now

    monkeypatch.setattr(time, "monotonic", now)
    with pytest.raises(TtsSessionCancelled if cancel else TimeoutError):
        exchange(lease, cancelled=event)
    assert lease.entries == 0


@pytest.mark.parametrize("cancel", [False, True])
def test_post_ssl_call_budget_observed_before_any_more_bytes(
    rig: tuple[Clock, Socket, Lease], monkeypatch: pytest.MonkeyPatch, cancel: bool
) -> None:
    clock, connection, lease = rig
    event = Event()
    original = connection.send

    def send(data: bytes) -> int:
        count = original(data)
        if cancel:
            event.set()
        else:
            clock.now = 12
        return count

    monkeypatch.setattr(connection, "send", send)
    result = exchange(lease, cancelled=event)
    assert result.reason == ("cancelled" if cancel else "timeout")
    assert result.start_write_completed and result.sent_records == 1
    assert not result.stop_attempted and result.local_closed


def test_tolerated_lateness_does_not_shorten_next_interval(
    rig: tuple[Clock, Socket, Lease],
) -> None:
    _, connection, lease = rig
    connection.send_cost = 0.003
    result = exchange(lease, max_lateness=0.1)
    assert result.stop_write_completed
    times = [f[0] for f in connection.frames[1:]]
    assert all(b - a >= 0.02 for a, b in pairwise(times))
    assert times == pytest.approx([10.006, 10.029, 10.052, 10.075])
