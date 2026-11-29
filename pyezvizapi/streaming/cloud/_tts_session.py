"""Private ordinary Talk lifecycle engine with caller-owned, injected I/O.

No sockets, workers or credential acquisition live here. The default profile
requires independently verified TLS outside fixtures. The explicitly selected
legacy adapter translates native envelopes without claiming authentication.
Microphone requests and automatic transport fallback are not implemented.
"""

from __future__ import annotations

from abc import abstractmethod
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import math
from threading import TIMEOUT_MAX, Event, Lock
import time
from typing import Literal, Protocol

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import (
    TtsStartParameters,
    build_tts_extended_start,
    build_tts_full_duplex_audio,
    build_tts_stop,
    read_tts_start_reply,
)
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode, parse_tts_audio_code
from pyezvizapi.streaming.cloud._tts_demux import TtsReceivedRecord, TtsRecordDemux
from pyezvizapi.streaming.cloud._tts_media import tts_media_preset

type TtsSessionState = Literal["new", "starting", "active", "stopping", "closed"]


class TtsSessionIO(Protocol):
    """Exclusive borrowed transport contract, using absolute monotonic seconds.

    recv returns at most size bytes (empty means EOF); sendall returns only
    after writing the complete buffer or raises (partial write is then unknown).
    Both must honor deadline and cooperatively observe cancelled while blocked.
    close must attempt local release even with an expired deadline, without
    waiting past it; normal return asserts local resource release only.

    The engine checks deadlines/cancellation before AND after calls, including
    every fragment, but cannot preempt arbitrary Python callbacks or blocking
    system calls. A violating adapter can delay the operation/cleanup thread
    indefinitely. There is no thread cancellation, background worker or promise
    of forcibly bounded callbacks. No other reader/writer may use this I/O.
    """

    @abstractmethod
    def recv(self, size: int, deadline: float, cancelled: Event) -> bytes:
        """Receive at most size bytes before the deadline or cancellation."""

    @abstractmethod
    def sendall(self, data: bytes, deadline: float, cancelled: Event) -> None:
        """Write all data before the deadline or cancellation, or raise."""

    @abstractmethod
    def close(self, deadline: float) -> None:
        """Release local resources without waiting past the deadline."""


class TtsSessionCancelled(PyEzvizError):
    """Cooperative cancellation; not proof that an adapter was interrupted."""


@dataclass(frozen=True)
class TtsCloseOutcome:
    """Local observations, never a remote acknowledgement or audio-drain proof.

    finalized means the one cleanup attempt ended, NOT that resources closed.
    A nonfinal owner_busy result permits another close call to collect the final
    result; it does not spawn cleanup or claim that a stuck owner was stopped.
    stop_write_completed means sendall returned normally, not peer receipt.
    terminal_record is only a wire shape observed in this phase, not a
    correlated reply: ordinary Talk exposes no transaction ID here. Fields on
    a nonfinal outcome are a provisional snapshot, not completed cleanup facts.
    primary_failure preserves a failed operation's sanitized cause even when
    reason is replaced by a STOP/local-close cleanup failure. Neither contains
    raw exception messages, and normal explicit close has no primary_failure.
    """

    finalized: bool
    reason: str
    local_closed: bool = False
    stop_attempted: bool = False
    stop_write_completed: bool = False
    terminal_record: TtsReceivedRecord | None = None
    discarded_records: int = 0
    deadline_exceeded: bool = False
    start_write_completed: bool = False
    start_response_accepted: bool = False
    outbound_intact: bool = True
    primary_failure: str | None = None


def _deadline(timeout: float) -> float:
    if isinstance(timeout, bool) or not math.isfinite(timeout) or not 0 < timeout <= TIMEOUT_MAX:
        raise ValueError("Positive finite ordinary Talk timeout required")
    deadline = time.monotonic() + timeout
    if not math.isfinite(deadline):
        raise ValueError("Ordinary Talk deadline overflow")
    return deadline


class TtsSession:
    """Single-use synchronous start/active/stop engine for exclusive adapters.

    start and read_next are exclusive operations; overlapping/reentrant calls
    fail without doing I/O. One lock spans the startup parser and post-start
    demux, so no second reader or read-ahead exists at the handoff. Callers pump
    records explicitly: there are no queues or arbitrary delivery callbacks.

    Each operation has one deadline covering all fragments and writes.
    Failure/cancellation additionally gets cleanup_timeout for best-effort STOP
    and local close, with no further reads. close has one total budget covering
    owner wait, STOP write and optional bounded receive grace; expired budgets
    still invoke the nonwaiting local-close contract. Adapter compliance is
    required for elapsed-time bounds. Cancellation is sticky and prevents reuse.
    """

    def __init__(
        self,
        io: TtsSessionIO,
        url: str,
        parameters: TtsStartParameters,
        *,
        max_records: int,
        max_wire_bytes: int,
        cleanup_timeout: float = 1.0,
        legacy_compatibility: bool = False,
        cancelled: Event | None = None,
    ) -> None:
        _deadline(cleanup_timeout)
        # Native MakeStartMsgEx appends offers to its JSON URL copy; STOP
        # retains the original active URL (MakeStopMsg). Do not modify both.
        start_url = f"{url}&devecdh=1&tls=0" if legacy_compatibility else url
        self._start = build_tts_extended_start(
            start_url, timestamp=parameters.timestamp, uuid=parameters.uuid
        )
        self._stop = build_tts_stop(url)
        self._io = io
        self._cleanup_timeout = cleanup_timeout
        self._owner = Lock()
        self._cancelled = cancelled if cancelled is not None else Event()
        self._closing = Event()
        self._state: TtsSessionState = "new"
        self._deadline = 0.0
        self._accepted = False
        self._start_written = False
        self._outbound_intact = True
        self._audio_code: TtsAudioCode | None = None
        self._outcome: TtsCloseOutcome | None = None
        self._demux = TtsRecordDemux(
            self._receive,
            mode="legacy_compatibility" if legacy_compatibility else "tls_plain",
            max_records=max_records,
            max_wire_bytes=max_wire_bytes,
        )

    @property
    def state(self) -> TtsSessionState:
        """Current local lifecycle, not a statement about camera state."""
        return self._state

    @property
    def audio_code(self) -> TtsAudioCode | None:
        """Explicit startup enum metadata only; no encoder/decoder qualification."""
        return self._audio_code

    @property
    def close_outcome(self) -> TtsCloseOutcome | None:
        """Final cleanup observation, absent while an owner remains blocked."""
        return self._outcome

    def cancel(self) -> None:
        """Signal cooperative cancellation; idle callers must still call close."""
        self._cancelled.set()

    def _check(self) -> None:
        if self._cancelled.is_set():
            raise TtsSessionCancelled("Ordinary Talk session cancelled")
        if time.monotonic() >= self._deadline:
            raise TimeoutError("Ordinary Talk session deadline elapsed")

    def _receive(self, size: int) -> bytes:
        self._check()
        try:
            chunk = self._io.recv(size, self._deadline, self._cancelled)
        except TimeoutError:
            raise TimeoutError("Ordinary Talk receive timed out") from None
        except Exception:
            # Adapters may include credentials, URLs or media in their errors.
            if self._cancelled.is_set():
                raise TtsSessionCancelled("Ordinary Talk session cancelled") from None
            raise PyEzvizError("Ordinary Talk receive failed") from None
        self._check()
        if not isinstance(chunk, bytes):
            raise PyEzvizError("Ordinary Talk reader must return bytes")
        return chunk

    def _write(self, data: bytes) -> None:
        self._check()
        self._outbound_intact = False
        try:
            self._io.sendall(data, self._deadline, self._cancelled)
        except TimeoutError:
            raise TimeoutError("Ordinary Talk send timed out") from None
        except Exception:
            if self._cancelled.is_set():
                raise TtsSessionCancelled("Ordinary Talk session cancelled") from None
            raise PyEzvizError("Ordinary Talk send failed") from None
        self._outbound_intact = True

    @contextmanager
    def _operation(self, expected: TtsSessionState, timeout: float) -> Iterator[None]:
        deadline = _deadline(timeout)
        if not self._owner.acquire(blocking=False):
            raise PyEzvizError("Ordinary Talk session owner is busy")
        try:
            if self._state != expected or self._closing.is_set():
                raise PyEzvizError("Ordinary Talk operation is invalid in this state")
            self._deadline = deadline
            try:
                self._check()
                yield
            except BaseException as error:
                reason = self._failure_reason(error)
                self._finish(
                    reason,
                    _deadline(self._cleanup_timeout),
                    send_stop=self._accepted and self._outbound_intact,
                    primary_failure=reason,
                )
                raise
        finally:
            self._owner.release()

    @staticmethod
    def _failure_reason(error: BaseException) -> str:
        if isinstance(error, TtsSessionCancelled):
            return "cancelled"
        if isinstance(error, TimeoutError):
            return "timeout"
        return "failed"

    def start(self, *, timeout: float) -> TtsAudioCode:
        """Accept only the first complete plain (2,1,0) reply, then parse codec.

        No notification-as-success, redirect, fallback, retry or invented ID.
        Acceptance is recorded before metadata parsing so a metadata failure
        cannot suppress best-effort STOP/local cleanup of an accepted start.
        """
        with self._operation("new", timeout):
            self._state = "starting"
            self._write(self._start)
            self._start_written = True
            self._check()
            reply = read_tts_start_reply(self._receive)
            if reply is None or (reply.kind, reply.selector) != (2, 1):
                raise PyEzvizError("Unexpected ordinary Talk start response")
            if reply.status != 0:
                raise PyEzvizError("Ordinary Talk start rejected")
            self._accepted = True
            self._audio_code = parse_tts_audio_code(reply)
            self._check()
            self._state = "active"
            return self._audio_code

    def send_audio(self, body: bytes, *, timeout: float) -> None:
        """Write one already-encoded record, not concurrent/paced live duplex.

        Require an explicit source-backed preset and a conservative 0x2c00
        body cap (local policy, not a proven outbound peer limit). This does not
        encode, inspect codec syntax, assemble units or establish decodability.
        An uncertain/partial send poisons outbound framing: cleanup closes
        locally without appending STOP to a potentially incomplete audio record.
        """
        with self._operation("active", timeout):
            assert self._audio_code is not None
            tts_media_preset(self._audio_code)
            if not isinstance(body, bytes) or not 1 <= len(body) <= 0x2C00:
                raise ValueError("Invalid ordinary Talk session audio body")
            self._write(build_tts_full_duplex_audio(body))
            self._check()

    def read_next(self, *, timeout: float) -> TtsReceivedRecord | None:
        """Pump one record; terminal records/EOF close locally before returning.

        Audio remains opaque. Mic replies are unsolicited observations, never
        matched to a request or used to change session state. Duplicated start
        replies and unknown/wrapped records fail closed through the demux.
        An unsolicited STOP is terminal, but not an acknowledgement.
        """
        with self._operation("active", timeout):
            record = self._demux.read_next()
            if record is None or record.event in {"notification", "stop_response"}:
                reason = "eof" if record is None else record.event
                self._finish(
                    reason,
                    _deadline(self._cleanup_timeout),
                    terminal=record,
                )
            return record

    def close(self, *, timeout: float, wait_for_stop: bool = False) -> TtsCloseOutcome:
        """Stop once and close locally; optionally observe finite receive grace.

        If another operation owns I/O, signal cancellation and wait only until
        this call's deadline. A stuck/noncooperative owner yields owner_busy;
        do not close its transport concurrently. The owner cleans up when it
        unwinds, or a later close acquires ownership. No hard-cancel claim.
        Repeated finalized close calls return the same outcome without I/O.
        """
        deadline = _deadline(timeout)
        self._closing.set()
        if not self._owner.acquire(blocking=False):
            self.cancel()
            if not self._owner.acquire(timeout=max(0.0, deadline - time.monotonic())):
                return TtsCloseOutcome(
                    False,
                    "owner_busy",
                    deadline_exceeded=True,
                    start_write_completed=self._start_written,
                    start_response_accepted=self._accepted,
                    outbound_intact=self._outbound_intact,
                )
        try:
            if self._outcome is not None:
                return self._outcome
            return self._finish(
                "closed",
                deadline,
                send_stop=self._accepted and self._outbound_intact,
                wait_stop=wait_for_stop,
            )
        finally:
            self._owner.release()

    def _finish(
        self,
        reason: str,
        deadline: float,
        *,
        send_stop: bool = False,
        wait_stop: bool = False,
        terminal: TtsReceivedRecord | None = None,
        primary_failure: str | None = None,
    ) -> TtsCloseOutcome:
        if self._outcome is not None:
            return self._outcome
        self._state = "stopping"
        self._closing.set()
        self._deadline = deadline
        attempted = written = local_closed = False
        discarded = 0
        try:
            if send_stop:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Ordinary Talk cleanup deadline elapsed")
                attempted = True
                self._outbound_intact = False
                # Record normal return even if the adapter overran its deadline.
                # Cancellation stops ordinary I/O, not this one bounded
                # best-effort cleanup write on an intact outbound stream.
                # Exceptions become an outcome reason below, never raw text.
                self._io.sendall(self._stop, deadline, Event())
                written = True
                self._outbound_intact = True
                if time.monotonic() >= deadline:
                    raise TimeoutError("Ordinary Talk cleanup deadline elapsed")
                if self._cancelled.is_set():
                    reason = "cancelled"
                elif wait_stop:
                    reason = "eof"
                    for record in iter(self._demux.read_next, None):
                        if record.event in {"notification", "stop_response"}:
                            terminal = record
                            reason = record.event
                            break
                        discarded += 1
        except Exception as error:
            reason = self._failure_reason(error)
        finally:
            try:
                # Always attempt local release, even with an expired budget.
                self._io.close(deadline)
                local_closed = True
            except Exception:
                reason = "local_close_failed"
            finally:
                self._state = "closed"
                self._outcome = TtsCloseOutcome(
                    finalized=True,
                    reason=reason,
                    local_closed=local_closed,
                    stop_attempted=attempted,
                    stop_write_completed=written,
                    terminal_record=terminal,
                    discarded_records=discarded,
                    deadline_exceeded=time.monotonic() >= deadline,
                    start_write_completed=self._start_written,
                    start_response_accepted=self._accepted,
                    outbound_intact=self._outbound_intact,
                    primary_failure=primary_failure,
                )
        return self._outcome
