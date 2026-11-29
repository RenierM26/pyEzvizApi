"""Private finite START -> paced G.711 duplex -> STOP, on one consuming TLS lease.

No dialing, tokens, public route, workers or protection qualification. Failed
exchanges close locally without STOP; a STOP-shaped reply is never an ACK.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import ssl
from threading import Event
import time
from typing import Literal

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import (
    _MAX_START_REPLY,
    TtsStartReply,
    build_tts_extended_start,
    build_tts_full_duplex_audio,
    build_tts_stop,
)
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode, parse_tts_audio_code
from pyezvizapi.streaming.cloud._tts_demux import _HEADER
from pyezvizapi.streaming.cloud._tts_duplex import (
    TtsDuplexLimits,
    TtsDuplexOutcome,
    _Pump,
    _validate,
)
from pyezvizapi.streaming.cloud._tts_media import tts_media_preset
from pyezvizapi.streaming.cloud._tts_session import TtsSessionCancelled
from pyezvizapi.streaming.cloud._tts_tls_io import TtsTlsIO, _remaining


@dataclass(frozen=True)
class TtsPacedOutcome(TtsDuplexOutcome):
    """Local counts only; sent_records/bytes include control frames.

    records excludes START; received_bytes includes it and malformed/partial
    input. sent_audio_bytes counts complete payloads only, not uncertain writes.
    Failure after accepted START still means local-close-only cleanup.
    """

    start_write_completed: bool
    start_response_accepted: bool
    codec_matched: bool
    sent_audio_records: int
    sent_audio_bytes: int
    stop_attempted: bool
    stop_write_completed: bool


class _PacingLate(PyEzvizError):
    """Finite timing tolerance exceeded; never rebase, drop or burst."""


class _PacedPump(_Pump):
    def __init__(
        self,
        outgoing: tuple[bytes, ...],
        limits: TtsDuplexLimits,
        deadline: float,
        cancelled: Event,
        start: bytes,
        stop: bytes,
        code: TtsAudioCode,
        max_lateness: float,
    ) -> None:
        super().__init__(outgoing, limits, deadline, cancelled)
        self.start_frame = start
        self.stop_frame = stop
        self.code = code
        preset = tts_media_preset(code)
        self.duration = preset.samples_per_unit / preset.sample_rate
        self.max_lateness = max_lateness
        self.start_write_completed = False
        self.start_response_accepted = False
        self.codec_matched = False
        self.sent_audio_records = 0
        self.sent_audio_bytes = 0
        self.stop_attempted = False
        self.stop_write_completed = False
        self.epoch = 0.0
        self.last_audio_completed: float | None = None

    def _record_ready(self) -> str | None:  # noqa: PLR0911 - fail-closed startup gates
        if self.codec_matched:
            reason = super()._record_ready()
            # The shared pump counts post-start records. This owner also charges
            # the one complete START against the lifetime admission budget.
            if reason is None and len(self.records) + 1 >= self.limits.max_inbound_records:
                return "receive_limit"
            return reason
        if self.header is None:
            self.header = _HEADER.unpack(self.buffer)
            self.buffer.clear()
            kind, selector, status, size = self.header
            if not self.start_write_completed or (kind, selector, status) != (2, 1, 0):
                raise PyEzvizError("Expected accepted plain ordinary Talk START")
            if not 1 <= size <= _MAX_START_REPLY:
                raise PyEzvizError("Invalid ordinary Talk START body size")
            if self.received_bytes + size > self.limits.max_inbound_bytes:
                return "receive_limit"
            return None
        kind, selector, status, _ = self.header
        self.start_response_accepted = True
        reply = TtsStartReply(kind, selector, status, bytes(self.buffer))
        code = parse_tts_audio_code(reply)
        _remaining(self.deadline, self.cancelled)
        if code.value != self.code.value:
            return "codec_mismatch"
        self.codec_matched = True
        self.header = None
        self.buffer.clear()
        self.epoch = time.monotonic()
        if (
            self.limits.max_inbound_records == 1
            or self.limits.max_inbound_bytes - self.received_bytes < _HEADER.size
        ):
            return "receive_limit"
        return None

    def _nominal(self) -> float:
        return self.epoch + self.sent_audio_records * self.duration

    def _check_lateness(self, nominal: float) -> None:
        if time.monotonic() > nominal + self.max_lateness:
            raise _PacingLate("Ordinary Talk pacing tolerance exceeded")

    def _write_delay(self) -> float | None:
        if not self.start_write_completed:
            return 0.0
        if not self.codec_matched or self.stop_write_completed:
            return None
        nominal = self._nominal()
        self._check_lateness(nominal)
        # A pending short/WANT write is the same frame, not a new audio unit.
        if self.pending is not None:
            return 0.0
        earliest = nominal
        if self.last_audio_completed is not None:
            earliest = max(earliest, self.last_audio_completed + self.duration)
        return max(0.0, earliest - time.monotonic())

    def _next_frame(self) -> bytes:
        if not self.start_write_completed:
            return self.start_frame
        if self.sent_audio_records < len(self.outgoing):
            return build_tts_full_duplex_audio(self.outgoing[self.sent_audio_records])
        self.stop_attempted = True
        return self.stop_frame

    def _frame_sent(self) -> None:
        if not self.start_write_completed:
            self.start_write_completed = True
        elif self.sent_audio_records < len(self.outgoing):
            self.sent_audio_bytes += len(self.outgoing[self.sent_audio_records])
            self.sent_audio_records += 1
            self.last_audio_completed = time.monotonic()
        else:
            self.stop_write_completed = True

    def _send(self, connection: ssl.SSLSocket) -> None:
        nominal = self._nominal() if self.codec_matched else None
        super()._send(connection)
        _remaining(self.deadline, self.cancelled)
        # Preserve successful byte/frame counts even if a nonblocking SSL call
        # returned after its timing window. No subsequent frame is then written.
        if nominal is not None:
            self._check_lateness(nominal)


def exchange_tts_paced(  # noqa: PLR0912, PLR0913 - explicit private lifecycle contract
    io: TtsTlsIO,
    url: str,
    outgoing_audio: tuple[bytes, ...],
    *,
    timestamp: int,
    uuid: str,
    audio_code: TtsAudioCode,
    mode: Literal["tls_plain"],
    limits: TtsDuplexLimits,
    deadline: float,
    cancelled: Event,
    max_lateness: float = 0.01,
) -> TtsPacedOutcome:
    """Consume an unstarted verified TLS adapter for one finite G.711 exchange.

    Required explicit mode is not authorization or protection qualification.
    Input is an immutable tuple of exactly 160-byte/20-ms mono 8-kHz G.711 units,
    matching the caller's explicit ordinary enum (1 or 2) and the accepted reply.
    Limits include both outbound controls and inbound START. No callbacks or
    generators are executed. One absolute deadline/cancellation covers validation,
    START, pacing, I/O and post-STOP reception; no separate cleanup I/O budget.

    All errors/terminal records stop writes and close locally, even an accepted
    START with invalid metadata. STOP is attempted only after all units and the
    last duration, with intact output and no observed failure. After STOP,
    receive until terminal/EOF/budget/deadline, never claiming correlated ACK.
    Pre-admission validation/time/cancel/owner errors raise leaving caller ownership.
    """
    _validate(outgoing_audio, mode, limits, deadline, cancelled)
    if type(audio_code) is not TtsAudioCode:
        raise ValueError("Explicit ordinary G.711 audio code required")
    try:
        preset = tts_media_preset(audio_code)
    except PyEzvizError:
        raise ValueError("Explicit ordinary G.711 audio code required") from None
    if preset.codec not in {"pcm_mulaw", "pcm_alaw"}:
        raise ValueError("Explicit ordinary G.711 audio code required")
    if (
        isinstance(max_lateness, bool)
        or not math.isfinite(max_lateness)
        or not 0 < max_lateness <= 1
    ):
        raise ValueError("Finite ordinary Talk max_lateness in (0, 1] required")
    start = build_tts_extended_start(url, timestamp=timestamp, uuid=uuid)
    stop = build_tts_stop(url)
    total = len(start) + len(stop)
    if len(outgoing_audio) + 2 > limits.max_outbound_records:
        raise ValueError("Talk lifecycle outbound record budget exceeded")
    for body in outgoing_audio:
        _remaining(deadline, cancelled)
        if len(body) != preset.samples_per_unit:
            raise ValueError("Exactly one 20-ms ordinary G.711 unit per body required")
        total += _HEADER.size + len(body)
    if total > limits.max_outbound_bytes:
        raise ValueError("Talk lifecycle outbound byte budget exceeded")
    _remaining(deadline, cancelled)
    pump = _PacedPump(
        outgoing_audio, limits, deadline, cancelled, start, stop, audio_code, max_lateness
    )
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
            except _PacingLate:
                reason = "pacing_late"
            except Exception:
                reason = "failed"
    except Exception:
        if not admitted:
            raise
        if reason not in {"failed", "cancelled", "timeout", "pacing_late", "codec_mismatch"}:
            reason = "close_failed"
    return TtsPacedOutcome(
        reason=reason,
        records=tuple(pump.records),
        sent_records=pump.sent_records,
        sent_bytes=pump.sent_bytes,
        received_bytes=pump.received_bytes,
        outbound_intact=pump.outbound_intact,
        local_closed=io.local_closed,
        start_write_completed=pump.start_write_completed,
        start_response_accepted=pump.start_response_accepted,
        codec_matched=pump.codec_matched,
        sent_audio_records=pump.sent_audio_records,
        sent_audio_bytes=pump.sent_audio_bytes,
        stop_attempted=pump.stop_attempted,
        stop_write_completed=pump.stop_write_completed,
    )
