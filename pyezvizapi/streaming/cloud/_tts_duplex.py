"""Private finite-batch, post-start ordinary Talk duplex over verified TLS.

No workers, callbacks, dialing, START/STOP, codec negotiation or public route.
TLS authenticates the relay only; the caller explicitly selects plain controls.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import selectors
import ssl
from threading import Event
from typing import Literal

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import build_tts_full_duplex_audio
from pyezvizapi.streaming.cloud._tts_demux import _HEADER, _MAX_BODY, TtsReceivedRecord, _classify
from pyezvizapi.streaming.cloud._tts_session import TtsSessionCancelled
from pyezvizapi.streaming.cloud._tts_tls_io import _POLL_SECONDS, TtsTlsIO, _remaining


@dataclass(frozen=True)
class TtsDuplexLimits:
    """Finite lifetime AND retained batch bounds; byte limits include headers.

    No producer/consumer queue: the complete input and returned output are
    bounded by these limits. Additional framing scratch, including transient
    copies, is at most two records per direction (body <= 0x2c00), excluding
    Python object overhead and stdlib/OpenSSL/kernel buffers.
    """

    max_inbound_records: int
    max_inbound_bytes: int
    max_outbound_records: int
    max_outbound_bytes: int

    def __post_init__(self) -> None:
        for value in (
            self.max_inbound_records,
            self.max_inbound_bytes,
            self.max_outbound_records,
            self.max_outbound_bytes,
        ):
            if type(value) is not int or value < 1:
                raise ValueError("Positive finite Talk duplex limits required")
        if self.max_inbound_bytes < _HEADER.size:
            raise ValueError("Talk duplex inbound budget must cover a header")


@dataclass(frozen=True)
class TtsDuplexOutcome:
    """Only local observations; no peer receipt, playback, ACK or drain claim.

    received_bytes includes partial/malformed records; records includes only
    complete validated records. sent_bytes counts successful SSL.send returns.
    outbound_intact=False means a write was attempted without completing its
    whole record. All exits close; even intact output is never resumed here.
    """

    reason: str
    records: tuple[TtsReceivedRecord, ...] = field(repr=False)
    sent_records: int
    sent_bytes: int
    received_bytes: int
    outbound_intact: bool
    local_closed: bool


def _validate(
    outgoing: tuple[bytes, ...],
    mode: str,
    limits: TtsDuplexLimits,
    deadline: float,
    cancelled: Event,
) -> None:
    _remaining(deadline, cancelled)
    if mode != "tls_plain":
        raise ValueError("Explicit plain inner Talk profile required")
    if type(outgoing) is not tuple:
        raise ValueError("Immutable finite Talk audio tuple required")
    if len(outgoing) > limits.max_outbound_records:
        raise ValueError("Talk duplex outbound record budget exceeded")
    total = 0
    for body in outgoing:
        _remaining(deadline, cancelled)
        if type(body) is not bytes or not 1 <= len(body) <= _MAX_BODY:
            raise ValueError("Invalid Talk duplex audio body")
        total += _HEADER.size + len(body)
        if total > limits.max_outbound_bytes:
            raise ValueError("Talk duplex outbound byte budget exceeded")
    _remaining(deadline, cancelled)


class _Pump:
    def __init__(
        self,
        outgoing: tuple[bytes, ...],
        limits: TtsDuplexLimits,
        deadline: float,
        cancelled: Event,
    ) -> None:
        self.outgoing = outgoing
        self.limits = limits
        self.deadline = deadline
        self.cancelled = cancelled
        self.records: list[TtsReceivedRecord] = []
        self.sent_records = 0
        self.sent_bytes = 0
        self.received_bytes = 0
        self.outbound_intact = True
        self.pending: bytes | None = None
        self.buffer = bytearray()
        self.header: tuple[int, int, int, int] | None = None
        self.read_want = 0
        self.write_want = 0

    def _receive(self, connection: ssl.SSLSocket) -> str | None:
        wanted = _HEADER.size if self.header is None else self.header[3]
        try:
            chunk = connection.recv(wanted - len(self.buffer))
        except ssl.SSLWantReadError:
            self.read_want = selectors.EVENT_READ
            return None
        except ssl.SSLWantWriteError:
            self.read_want = selectors.EVENT_WRITE
            return None
        if not chunk:
            return "truncated" if self.buffer or self.header else "eof"
        if len(chunk) > wanted - len(self.buffer):
            raise PyEzvizError("Talk duplex reader exceeded size")
        self.received_bytes += len(chunk)
        self.buffer.extend(chunk)
        # A successful SSL operation may have buffered plaintext/protocol data.
        self.read_want = self.write_want = 0
        if len(self.buffer) != wanted:
            return None
        return self._record_ready()

    def _record_ready(self) -> str | None:
        if self.header is None:
            self.header = _HEADER.unpack(self.buffer)
            self.buffer.clear()
            kind, selector, _, size = self.header
            _classify("tls_plain", kind, selector, size)
            if self.received_bytes + size > self.limits.max_inbound_bytes:
                return "receive_limit"
            if size:
                return None
        kind, selector, status, size = self.header
        event = _classify("tls_plain", kind, selector, size)
        self.records.append(
            TtsReceivedRecord(
                len(self.records), "tls_plain", event, kind, selector, status, bytes(self.buffer)
            )
        )
        self.header = None
        self.buffer.clear()
        if event in {"notification", "stop_response"}:
            return event
        if (
            len(self.records) == self.limits.max_inbound_records
            or self.limits.max_inbound_bytes - self.received_bytes < _HEADER.size
        ):
            return "receive_limit"
        return None

    def _write_delay(self) -> float | None:
        """Seconds to next write; None means receive only (private scheduler hook)."""
        return 0.0 if self.sent_records < len(self.outgoing) else None

    def _next_frame(self) -> bytes:
        return build_tts_full_duplex_audio(self.outgoing[self.sent_records])

    def _frame_sent(self) -> None:
        """Observe a fully written frame; the plain batch needs no transition."""

    def _send(self, connection: ssl.SSLSocket) -> None:
        if self.pending is None:
            self.pending = self._next_frame()
        # Preserve this *exact* immutable buffer across SSL WANT retries.
        self.outbound_intact = False
        try:
            sent = connection.send(self.pending)
        except ssl.SSLWantReadError:
            self.write_want = selectors.EVENT_READ
            return
        except ssl.SSLWantWriteError:
            self.write_want = selectors.EVENT_WRITE
            return
        if not 0 < sent <= len(self.pending):
            raise PyEzvizError("Talk duplex writer made invalid progress")
        self.sent_bytes += sent
        self.pending = self.pending[sent:]
        if not self.pending:
            self.pending = None
            self.sent_records += 1
            self.outbound_intact = True
            self._frame_sent()
        self.read_want = self.write_want = 0

    def run(self, connection: ssl.SSLSocket) -> str:
        # One reader and writer, never simultaneous SSL calls. No blocking
        # recv/sendall shim is called here. Every turn attempts each eligible
        # direction once, bounding work even under continuous peer traffic.
        ready = selectors.EVENT_READ | selectors.EVENT_WRITE
        with selectors.DefaultSelector() as selector:
            selector.register(connection, selectors.EVENT_READ)
            while True:
                _remaining(self.deadline, self.cancelled)
                if not self.read_want or self.read_want & ready:
                    reason = self._receive(connection)
                    _remaining(self.deadline, self.cancelled)
                    if reason is not None:
                        return reason
                delay = self._write_delay()
                writing = delay is not None and delay <= 0
                if writing and (not self.write_want or self.write_want & ready):
                    self._send(connection)
                    _remaining(self.deadline, self.cancelled)
                delay = self._write_delay()
                writing = delay is not None and delay <= 0
                if not self.read_want or (writing and not self.write_want):
                    # Local progress: try SSL first, including buffered data.
                    ready = 0
                    continue
                mask = self.read_want | (self.write_want if writing else 0)
                selector.modify(connection, mask)
                timeout = min(_POLL_SECONDS, _remaining(self.deadline, self.cancelled))
                if delay is not None and delay > 0:
                    timeout = min(timeout, delay)
                events = selector.select(timeout)
                _remaining(self.deadline, self.cancelled)
                ready = 0
                for _, event in events:
                    ready |= event


def exchange_tts_tls(
    io: TtsTlsIO,
    outgoing_audio: tuple[bytes, ...],
    *,
    mode: Literal["tls_plain"],
    limits: TtsDuplexLimits,
    deadline: float,
    cancelled: Event,
) -> TtsDuplexOutcome:
    """Consume a verified, already-started TLS owner in one bounded exchange.

    Explicit plain profile selection is not qualification or authorization.
    The previous START reader must relinquish ownership; do not resume a
    TtsSession afterward. No STOP is sent, even on an intact outbound stream.
    Outbound exhaustion does not end reception: wait for terminal, clean EOF,
    receive limit, cancellation or the single absolute exchange deadline.
    Validation checks deadline/cancellation even for an empty batch. Argument,
    pre-admission timeout/cancellation and owner errors raise without consuming
    active I/O; the caller still owns cleanup on those paths.
    Once admitted, transport/parser errors become sanitized outcome reasons.
    """
    _validate(outgoing_audio, mode, limits, deadline, cancelled)
    pump = _Pump(outgoing_audio, limits, deadline, cancelled)
    reason = "failed"
    admitted = False
    try:
        with io.consume_nonblocking() as connection:
            admitted = True
            try:
                reason = pump.run(connection)
            except TtsSessionCancelled:
                reason = "cancelled"
            except TimeoutError:
                reason = "timeout"
            except Exception:
                reason = "failed"
    except Exception:
        if not admitted:
            raise
        # Keep the primary reason; local_closed reports cleanup uncertainty.
        if reason not in {"failed", "cancelled", "timeout"}:
            reason = "close_failed"
    return TtsDuplexOutcome(
        reason,
        tuple(pump.records),
        pump.sent_records,
        pump.sent_bytes,
        pump.received_bytes,
        pump.outbound_intact,
        io.local_closed,
    )
