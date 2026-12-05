"""Offline session integration: fake streams and local socketpair only."""

from __future__ import annotations

from collections.abc import Callable
from io import BytesIO
import socket
import struct
from threading import Event, Thread
import time

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import TtsStartParameters, build_tts_full_duplex_audio
from pyezvizapi.streaming.cloud._tts_session import TtsSession, TtsSessionCancelled

_PARAMETERS = TtsStartParameters(1, 0, 3, 1700000000, "offline-fixture")
_URL = "tts://fixture.invalid/talk?authssn=secret-fixture"


def frame(kind: int, selector: int, status: int = 0, body: bytes = b"") -> bytes:
    return struct.pack("!IIII", kind, selector, status, len(body)) + body


def accepted(body: bytes = b"audio_code_value=1;") -> bytes:
    return frame(2, 1, body=body)


class FakeIO:
    def __init__(self, incoming: bytes, fragment: int = 4096) -> None:
        self.incoming = BytesIO(incoming)
        self.fragment = fragment
        self.sent: list[bytes] = []
        self.read_deadlines: list[float] = []
        self.send_deadlines: list[float] = []
        self.close_deadlines: list[float] = []
        self.on_recv: Callable[[], None] | None = None
        self.on_send: Callable[[], None] | None = None
        self.on_close: Callable[[], None] | None = None

    def recv(self, size: int, deadline: float, cancelled: Event) -> bytes:
        assert not cancelled.is_set()
        self.read_deadlines.append(deadline)
        if self.on_recv:
            self.on_recv()
        return self.incoming.read(min(size, self.fragment))

    def sendall(self, data: bytes, deadline: float, cancelled: Event) -> None:
        assert not cancelled.is_set()
        self.sent.append(data)
        self.send_deadlines.append(deadline)
        if self.on_send:
            self.on_send()

    def close(self, deadline: float) -> None:
        self.close_deadlines.append(deadline)
        if self.on_close:
            self.on_close()


def session(io: FakeIO, **kwargs: int) -> TtsSession:
    return TtsSession(
        io,
        _URL,
        _PARAMETERS,
        max_records=kwargs.get("max_records", 20),
        max_wire_bytes=kwargs.get("max_wire_bytes", 100_000),
        cleanup_timeout=0.5,
    )


def selectors(io: FakeIO) -> list[tuple[int, int]]:
    return [struct.unpack("!II", data[:8]) for data in io.sent]


def test_start_handoff_audio_write_and_interleaved_records() -> None:
    io = FakeIO(
        accepted()
        + frame(3, 0x4100, 91, b"audio-one")
        + frame(2, 5, 43, b"unsolicited-mic")
        + frame(2, 5, 43, b"duplicate-mic")
        + frame(3, 99, 73, b"audio-two")
        + frame(2, 2, 7)
        + frame(2, 2, 0)
        + b"unread",
        fragment=1,
    )
    talk = session(io)
    assert talk.state == "new"
    negotiated = talk.start(timeout=2)
    assert negotiated.value == 1
    assert talk.state == "active"
    assert io.incoming.tell() == len(accepted())  # no startup read-ahead
    assert len(set(io.read_deadlines + io.send_deadlines)) == 1
    talk.send_audio(b"outgoing-encoded-body", timeout=2)
    assert io.sent[-1] == build_tts_full_duplex_audio(b"outgoing-encoded-body")
    for index, event in enumerate(["audio", "microphone_response", "microphone_response", "audio"]):
        record = talk.read_next(timeout=2)
        assert record is not None and record.event == event and record.sequence == index
        assert talk.state == "active"
    result = talk.close(timeout=2, wait_for_stop=True)
    assert talk.state == "closed" and result.finalized and result.local_closed
    assert result.reason == "stop_response" and result.terminal_record is not None
    assert result.terminal_record.status == 7  # not interpreted as success
    assert not hasattr(result, "acknowledged")
    assert result.start_write_completed and result.start_response_accepted
    assert result.stop_write_completed and result.outbound_intact
    unread = io.incoming.read()
    assert unread == frame(2, 2, 0) + b"unread"  # no second STOP consume
    assert selectors(io) == [(1, 4), (3, 0x4100), (1, 2)]
    assert len(io.close_deadlines) == 1
    repeated_close = talk.close(timeout=2)
    assert repeated_close is result


@pytest.mark.parametrize("fragment", [1, 3, 7, 16, 1000])
def test_close_grace_discards_interleaved_records_with_no_delivery_callback(fragment: int) -> None:
    io = FakeIO(
        accepted() + frame(3, 0x4100, body=b"audio") + frame(2, 5, 41, b"mic") + frame(2, 2),
        fragment,
    )
    talk = session(io)
    talk.start(timeout=2)
    result = talk.close(timeout=2, wait_for_stop=True)
    assert result.reason == "stop_response" and result.discarded_records == 2
    assert result.stop_write_completed and result.local_closed


@pytest.mark.parametrize(
    "wire",
    [b"", frame(4, 3), frame(2, 3), frame(6, 1), frame(2, 1, 5), frame(2, 1, 6)],
)
def test_rejected_or_uncorrelated_start_closes_without_stop_or_fallback(wire: bytes) -> None:
    io = FakeIO(wire)
    talk = session(io)
    with pytest.raises(PyEzvizError):
        talk.start(timeout=2)
    result = talk.close(timeout=2)
    assert result.local_closed and talk.state == "closed"
    assert result.start_write_completed and not result.start_response_accepted
    assert not result.stop_attempted and selectors(io) == [(1, 4)]
    assert "secret-fixture" not in repr(result)
    assert len(io.close_deadlines) == 1


@pytest.mark.parametrize("body", [b"", b"ack", b"audio_code_value=1;audio_code_value=2;"])
def test_accepted_start_metadata_failure_still_attempts_stop(body: bytes) -> None:
    io = FakeIO(accepted(body))
    talk = session(io)
    with pytest.raises(PyEzvizError):
        talk.start(timeout=2)
    result = talk.close(timeout=2)
    assert result.start_response_accepted and result.stop_write_completed
    assert result.local_closed and selectors(io) == [(1, 4), (1, 2)]


@pytest.mark.parametrize(
    "wire",
    [
        accepted()[:8],
        accepted()[:-1],
        struct.pack("!IIII", 2, 1, 0, 65537),
    ],
)
def test_truncated_or_oversize_start_is_ambiguous_not_a_remote_stop(wire: bytes) -> None:
    io = FakeIO(wire, 1)
    talk = session(io)
    with pytest.raises(PyEzvizError):
        talk.start(timeout=2)
    result = talk.close(timeout=2)
    assert result.start_write_completed and not result.start_response_accepted
    assert not result.stop_write_completed and result.local_closed


@pytest.mark.parametrize(
    "wire",
    [
        accepted(),  # duplicate start is not a new transaction
        frame(2, 7),
        frame(6, 2, body=b"wrapped"),
        frame(7, 0x4100, body=b"cipher"),
        frame(2, 2, body=b"nonempty-terminal"),
        frame(3, 3, body=b"conflict"),
        frame(3, 0x4100, body=b"partial")[:-1],
        struct.pack("!IIII", 3, 0x4100, 0, 0x2C01),
    ],
)
def test_post_start_errors_poison_owner_without_resynchronizing(wire: bytes) -> None:
    io = FakeIO(accepted() + wire)
    talk = session(io)
    talk.start(timeout=2)
    with pytest.raises(PyEzvizError):
        talk.read_next(timeout=2)
    count = len(io.read_deadlines)
    with pytest.raises(PyEzvizError, match="invalid in this state"):
        talk.read_next(timeout=2)
    assert len(io.read_deadlines) == count
    result = talk.close(timeout=2)
    assert result.local_closed and result.stop_write_completed


@pytest.mark.parametrize(
    ("wire", "reason"),
    [(frame(2, 2, 19), "stop_response"), (frame(4, 2, 73), "notification"), (b"", "eof")],
)
def test_unsolicited_terminal_or_eof_never_claims_stop_sent(wire: bytes, reason: str) -> None:
    io = FakeIO(accepted() + wire)
    talk = session(io)
    talk.start(timeout=2)
    record = talk.read_next(timeout=2)
    result = talk.close(timeout=2)
    assert result.reason == reason and result.terminal_record is record
    assert result.local_closed and not result.stop_attempted
    assert selectors(io) == [(1, 4)]


@pytest.mark.parametrize("budget", ["records", "bytes"])
def test_close_grace_is_bounded_even_when_peer_never_sends_stop(budget: str) -> None:
    audio = frame(3, 0x4100, body=b"encoded")
    io = FakeIO(accepted() + audio * 20)
    talk = session(
        io, **({"max_records": 1} if budget == "records" else {"max_wire_bytes": len(audio)})
    )
    talk.start(timeout=2)
    result = talk.close(timeout=2, wait_for_stop=True)
    assert result.reason == "failed" and result.discarded_records == 1
    assert result.local_closed and result.stop_write_completed
    assert io.incoming.tell() == len(accepted()) + len(audio)


class Clock:
    now = 100.0

    def monotonic(self) -> float:
        return self.now

    def advance(self) -> None:
        self.now += 0.3


@pytest.mark.parametrize("stage", ["start", "record", "stop"])
def test_shared_deadline_is_not_reset_by_fragments(
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
) -> None:
    clock = Clock()
    monkeypatch.setattr("pyezvizapi.streaming.cloud._tts_session.time", clock)
    io = FakeIO(accepted() + frame(3, 0x4100, body=b"audio") + frame(2, 2), 1)
    talk = session(io)
    if stage != "start":
        talk.start(timeout=2)
    io.on_recv = clock.advance
    if stage == "stop":
        result = talk.close(timeout=1, wait_for_stop=True)
        assert result.deadline_exceeded
    else:
        with pytest.raises(TimeoutError):
            if stage == "start":
                talk.start(timeout=1)
            else:
                talk.read_next(timeout=1)
        result = talk.close(timeout=1)
    assert result.reason == "timeout" and result.local_closed
    assert len(set(io.read_deadlines[-4:])) == 1


def test_cancel_accepted_session_sends_one_stop_without_reading() -> None:
    io = FakeIO(accepted() + frame(2, 2))
    talk = session(io)
    talk.start(timeout=2)
    talk.cancel()
    with pytest.raises(TtsSessionCancelled):
        talk.read_next(timeout=2)
    result = talk.close(timeout=2, wait_for_stop=True)
    assert result.reason == "cancelled" and result.stop_write_completed
    assert result.local_closed and io.incoming.tell() == len(accepted())
    assert selectors(io) == [(1, 4), (1, 2)]


def test_cancel_before_start_and_idle_close() -> None:
    io = FakeIO(accepted())
    talk = session(io)
    talk.cancel()
    with pytest.raises(TtsSessionCancelled):
        talk.start(timeout=2)
    result = talk.close(timeout=2)
    assert result.local_closed
    assert not io.sent and not io.read_deadlines


def fail() -> None:
    raise OSError("secret-fixture body and credential")


@pytest.mark.parametrize("stage", ["start", "audio", "stop"])
def test_uncertain_write_never_retries_or_appends_stop(stage: str) -> None:
    io = FakeIO(accepted())
    talk = session(io)
    if stage != "start":
        talk.start(timeout=2)
    io.on_send = fail
    if stage == "stop":
        result = talk.close(timeout=2)
    else:
        with pytest.raises(PyEzvizError, match="send failed") as error:
            if stage == "start":
                talk.start(timeout=2)
            else:
                talk.send_audio(b"encoded", timeout=2)
        assert "secret-fixture" not in str(error.value) and error.value.__suppress_context__
        result = talk.close(timeout=2)
    assert result.local_closed and not result.outbound_intact
    assert not result.stop_write_completed
    assert (
        selectors(io)
        == {
            "start": [(1, 4)],
            "audio": [(1, 4), (3, 0x4100)],
            "stop": [(1, 4), (1, 2)],
        }[stage]
    )
    repeated_close = talk.close(timeout=2)
    assert repeated_close is result


def test_read_adapter_failure_is_sanitized_and_cleanup_failure_is_honest() -> None:
    io = FakeIO(accepted())
    talk = session(io)
    talk.start(timeout=2)
    io.on_recv = fail
    io.on_close = fail
    with pytest.raises(PyEzvizError, match="receive failed") as error:
        talk.read_next(timeout=2)
    assert "secret-fixture" not in str(error.value) and error.value.__suppress_context__
    result = talk.close(timeout=2)
    assert result.reason == "local_close_failed" and result.finalized and not result.local_closed
    assert result.stop_write_completed and len(io.close_deadlines) == 1


def test_late_cleanup_callback_reports_overrun_not_forced_termination(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = Clock()
    monkeypatch.setattr("pyezvizapi.streaming.cloud._tts_session.time", clock)
    io = FakeIO(accepted())
    talk = session(io)
    talk.start(timeout=2)
    io.on_close = lambda: setattr(clock, "now", clock.now + 10)
    result = talk.close(timeout=1)
    assert result.local_closed and result.deadline_exceeded


def test_late_stop_write_records_normal_return_and_still_closes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = Clock()
    monkeypatch.setattr("pyezvizapi.streaming.cloud._tts_session.time", clock)
    io = FakeIO(accepted())
    talk = session(io)
    talk.start(timeout=2)
    io.on_send = lambda: setattr(clock, "now", clock.now + 10)
    result = talk.close(timeout=1, wait_for_stop=True)
    assert result.reason == "timeout" and result.stop_write_completed
    assert result.deadline_exceeded and result.local_closed


def test_unknown_codec_does_not_silently_select_an_encoder() -> None:
    io = FakeIO(accepted(b"audio_code_value=123;"))
    talk = session(io)
    negotiated = talk.start(timeout=2)
    assert negotiated.value == 123
    with pytest.raises(PyEzvizError, match="no verified app media preset"):
        talk.send_audio(b"encoded", timeout=2)
    assert selectors(io) == [(1, 4), (1, 2)]
    result = talk.close(timeout=2)
    assert result.local_closed


@pytest.mark.parametrize("body", [b"", b"a" * 0x2C01, bytearray(b"body")])
def test_invalid_audio_body_never_writes_media(body: bytes) -> None:
    io = FakeIO(accepted())
    talk = session(io)
    talk.start(timeout=2)
    with pytest.raises(ValueError, match="audio body"):
        talk.send_audio(body, timeout=2)
    assert selectors(io) == [(1, 4), (1, 2)]


def test_reentrant_receiver_and_duplicate_start_are_rejected_without_extra_io() -> None:
    io = FakeIO(accepted() + frame(3, 0x4100, body=b"encoded"))
    talk = session(io)

    def reenter() -> None:
        with pytest.raises(PyEzvizError, match="owner is busy"):
            talk.read_next(timeout=1)
        with pytest.raises(PyEzvizError, match="owner is busy"):
            talk.start(timeout=1)

    io.on_recv = reenter
    talk.start(timeout=2)
    with pytest.raises(PyEzvizError, match="invalid in this state"):
        talk.start(timeout=2)
    record = talk.read_next(timeout=2)
    assert record is not None
    result = talk.close(timeout=2)
    assert result.local_closed


def test_close_reports_busy_without_racing_noncooperative_transport() -> None:
    io = FakeIO(accepted() + frame(3, 0x4100, body=b"encoded"))
    talk = session(io)
    talk.start(timeout=2)
    entered, release = Event(), Event()
    errors: list[Exception] = []

    def blocked() -> None:
        entered.set()
        released = release.wait(3)
        assert released

    io.on_recv = blocked

    def run() -> None:
        try:
            talk.read_next(timeout=2)
        except Exception as error:
            errors.append(error)

    worker = Thread(target=run)
    worker.start()
    try:
        receive_started = entered.wait(2)
        assert receive_started
        result = talk.close(timeout=0.02)
        assert not result.finalized and result.reason == "owner_busy"
        assert not result.local_closed and not io.close_deadlines
        assert talk.close_outcome is None
    finally:
        release.set()
        worker.join(3)
    assert not worker.is_alive()
    assert len(errors) == 1 and isinstance(errors[0], TtsSessionCancelled)
    result = talk.close(timeout=1)
    assert result.finalized and result.local_closed and result.stop_write_completed
    assert len(io.close_deadlines) == 1


def test_close_wakes_cooperative_adapter_via_its_cancellation_event() -> None:
    io = FakeIO(accepted())
    talk = session(io)
    talk.start(timeout=2)
    entered = Event()
    errors: list[Exception] = []

    def receive(size: int, deadline: float, cancelled: Event) -> bytes:
        entered.set()
        was_cancelled = cancelled.wait(max(0, deadline - time.monotonic()))
        assert was_cancelled
        return b""

    io.recv = receive  # type: ignore[method-assign]

    def run() -> None:
        try:
            talk.read_next(timeout=2)
        except Exception as error:
            errors.append(error)

    worker = Thread(target=run)
    worker.start()
    try:
        receive_started = entered.wait(1)
        assert receive_started
        result = talk.close(timeout=1)
        assert result.finalized and result.local_closed
    finally:
        talk.cancel()
        worker.join(3)
    assert not worker.is_alive()
    assert len(errors) == 1 and isinstance(errors[0], TtsSessionCancelled)


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan"), True, 1e100])
def test_invalid_timeouts_do_not_touch_transport(timeout: float) -> None:
    io = FakeIO(accepted())
    talk = session(io)
    for operation in (talk.start, talk.read_next, talk.close):
        with pytest.raises(ValueError):
            operation(timeout=timeout)
    assert not io.sent and not io.read_deadlines and not io.close_deadlines


def test_socketpair_fragmented_start_bidirectional_records_and_local_release() -> None:
    """Real local stream plumbing, not TLS, camera or audible qualification."""
    client, peer = socket.socketpair()
    errors: list[Exception] = []

    class SocketIO:
        def recv(self, size: int, deadline: float, cancelled: Event) -> bytes:
            while not cancelled.is_set():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError
                client.settimeout(min(left, 0.01))
                try:
                    return client.recv(min(size, 3))
                except TimeoutError:
                    continue
            raise TtsSessionCancelled("cancelled")

        def sendall(self, data: bytes, deadline: float, cancelled: Event) -> None:
            # Nonblocking writes plus polling also need cooperative cancellation
            # in a production adapter; this tiny local fixture uses short writes.
            client.settimeout(max(0.001, deadline - time.monotonic()))
            assert not cancelled.is_set()
            client.sendall(data)

        def close(self, deadline: float) -> None:
            client.close()

    def read_frame() -> tuple[int, int, bytes]:
        def exact(size: int) -> bytes:
            result = bytearray()
            while len(result) < size:
                chunk = peer.recv(size - len(result))
                assert chunk
                result.extend(chunk)
            return bytes(result)

        kind, selector, status, size = struct.unpack("!IIII", exact(16))
        assert status == 0 and size < 2048
        return kind, selector, exact(size)

    def serve() -> None:
        try:
            peer.settimeout(2)
            start = read_frame()
            assert start[:2] == (1, 4)
            for byte in accepted():
                peer.sendall(bytes([byte]))
            audio = read_frame()
            assert audio == (3, 0x4100, b"outgoing")
            peer.sendall(frame(3, 0x4100, body=b"incoming"))
            stop = read_frame()
            assert stop == (1, 2, _URL.encode())
            peer.sendall(frame(2, 2, 7))
            trailing = peer.recv(1)
            assert not trailing
        except Exception as error:
            errors.append(error)
        finally:
            peer.close()

    worker = Thread(target=serve)
    worker.start()
    try:
        talk = TtsSession(SocketIO(), _URL, _PARAMETERS, max_records=5, max_wire_bytes=2000)
        talk.start(timeout=2)
        talk.send_audio(b"outgoing", timeout=2)
        record = talk.read_next(timeout=2)
        assert record is not None and record.body == b"incoming"  # noqa: PLR2004
        result = talk.close(timeout=2, wait_for_stop=True)
        assert result.local_closed and result.reason == "stop_response"
        assert result.terminal_record is not None and result.terminal_record.status == 7
    finally:
        client.close()
        worker.join(3)
    assert not worker.is_alive() and not errors


@pytest.mark.parametrize("stage", ["start", "audio", "read"])
def test_adapter_timeout_is_sanitized_and_partial_write_is_not_retried(stage: str) -> None:
    io = FakeIO(accepted())
    talk = session(io)
    if stage != "start":
        talk.start(timeout=2)

    def timed_out() -> None:
        raise TimeoutError("secret-fixture")

    if stage == "read":
        io.on_recv = timed_out
    else:
        io.on_send = timed_out
    with pytest.raises(TimeoutError) as error:
        if stage == "start":
            talk.start(timeout=2)
        elif stage == "audio":
            talk.send_audio(b"encoded", timeout=2)
        else:
            talk.read_next(timeout=2)
    assert "secret-fixture" not in str(error.value) and error.value.__suppress_context__
    result = talk.close(timeout=2)
    assert result.local_closed and result.reason == "timeout"
    assert result.stop_attempted is (stage == "read")


@pytest.mark.parametrize("partial", [True, False])
def test_cancel_during_media_write_only_sends_stop_if_write_completed(partial: bool) -> None:
    io = FakeIO(accepted())
    talk = session(io)
    talk.start(timeout=2)

    def cancelled() -> None:
        talk.cancel()
        io.on_send = None
        if partial:
            raise OSError("write interrupted")

    io.on_send = cancelled
    with pytest.raises(TtsSessionCancelled):
        talk.send_audio(b"encoded", timeout=2)
    result = talk.close(timeout=2)
    assert result.local_closed and result.reason == "cancelled"
    assert result.stop_write_completed is not partial
    assert result.outbound_intact is not partial
    assert selectors(io) == ([(1, 4), (3, 0x4100)] + ([] if partial else [(1, 2)]))


def test_close_new_session_performs_only_one_local_release() -> None:
    io = FakeIO(b"")
    talk = session(io)
    result = talk.close(timeout=2, wait_for_stop=True)
    assert result.local_closed and result.finalized and talk.state == "closed"
    assert not result.start_write_completed and not result.stop_attempted
    assert not io.read_deadlines and not io.sent
    repeated_close = talk.close(timeout=2)
    assert repeated_close is result and len(io.close_deadlines) == 1
