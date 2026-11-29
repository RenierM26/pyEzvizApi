"""Private offline ordinary Talk encoded-unit assembly, not media transport.

These are source-backed app presets, not camera qualification. No microphone,
encoder, decoder, resampling, pacing or protection is enabled here.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode

_MAX_RECORD = 0x2C00
_ADTS_HEADER = 7
_ADTS_CRC_HEADER = 9


@dataclass(frozen=True, slots=True)
class TtsMediaPreset:
    """Retained app's mono PCM16 encoder configuration; not a live offer."""

    codec: str
    sample_rate: int
    bitrate: int
    samples_per_unit: int

    @property
    def pcm_bytes_per_unit(self) -> int:
        """Input byte count for one app encoder unit (mono signed PCM16)."""
        return self.samples_per_unit * 2


_PRESETS = {
    1: TtsMediaPreset("pcm_mulaw", 8000, 64000, 160),
    2: TtsMediaPreset("pcm_alaw", 8000, 64000, 160),
    7: TtsMediaPreset("aac", 16000, 32000, 1024),
    19: TtsMediaPreset("opus", 8000, 16000, 160),
    20: TtsMediaPreset("opus", 16000, 16000, 320),
    21: TtsMediaPreset("opus", 48000, 16000, 960),
}


def tts_media_preset(code: TtsAudioCode) -> TtsMediaPreset:
    """Resolve an explicit ordinary enum; the source label is not authentication."""
    if (
        not isinstance(code, TtsAudioCode)
        or not isinstance(code.source, str)
        or code.source not in {"audio_code_value", "audio_code_type"}
    ):
        raise PyEzvizError("Ordinary Talk media requires an explicit ordinary audio code")
    if type(code.value) is not int or code.value not in _PRESETS:
        raise PyEzvizError("Ordinary Talk audio code has no verified app media preset")
    return _PRESETS[code.value]


@dataclass(frozen=True, slots=True)
class TtsEncodedUnit:
    """A framed unit. Syntax/boundary checks do not prove it is decodable."""

    payload: bytes = field(repr=False)


def _aac_size(data: bytearray) -> int:
    a, b, c, d, e, f, g = data[:_ADTS_HEADER]
    # MPEG-4, layer zero; protection_absent may be zero (a nine-byte header).
    if a != 0xFF or b & 0xFE != 0xF0:
        raise PyEzvizError("Ordinary Talk requires MPEG-4 ADTS framing")
    channels = ((c & 1) << 2) | (d >> 6)
    if c >> 6 != 1 or (c >> 2) & 15 != 8 or channels != 1 or g & 3:
        raise PyEzvizError("Ordinary Talk requires one AAC-LC 16 kHz mono block")
    size = ((d & 3) << 11) | (e << 3) | (f >> 5)
    header_size = _ADTS_HEADER if b & 1 else _ADTS_CRC_HEADER
    if size <= header_size:
        raise PyEzvizError("Invalid ordinary Talk ADTS frame length")
    return size


class TtsMediaAssembler:
    """Bounded single-owner encoded callback/record assembler for offline use.

    G.711 is split into 160-byte units and AAC at complete ADTS boundaries.
    Opus MUST be fed as original individual encoded records; it is never
    concatenated or split into 320-byte callback chunks. Its packet syntax and
    duration remain the decoder's responsibility. Feed only accepted/decrypted
    media bodies, not wire headers, ECDH envelopes or mixed callback types.

    Each input is at most the native 11,264-byte record bound. Between calls,
    pending storage is at most one partial AAC frame (8,190 bytes) or G.711
    unit (159 bytes); processing temporarily adds at most one bounded input.
    An invalid input poisons this instance. End-of-input with a partial unit
    is an error, never silent padding, truncation or a successful flush.
    """

    def __init__(self, code: TtsAudioCode) -> None:
        self.preset = tts_media_preset(code)
        self._pending = bytearray()
        self._closed = False
        self._failed = False

    @property
    def pending_bytes(self) -> int:
        """Number of un-emitted bytes, not a decoded audio duration."""
        return len(self._pending)

    def _require_open(self) -> None:
        if self._failed or self._closed:
            raise PyEzvizError("Ordinary Talk media assembler is not open")

    def feed(self, body: bytes) -> tuple[TtsEncodedUnit, ...]:
        """Return complete units without changing their bytes or record order."""
        self._require_open()
        try:
            if not isinstance(body, bytes) or not 1 <= len(body) <= _MAX_RECORD:
                raise PyEzvizError("Invalid ordinary Talk media input size")
            if self.preset.codec == "opus":
                return (TtsEncodedUnit(body),)
            self._pending.extend(body)
            result: list[TtsEncodedUnit] = []
            while self._pending:
                if self.preset.codec == "aac":
                    if len(self._pending) < _ADTS_HEADER:
                        break
                    size = _aac_size(self._pending)
                else:
                    size = self.preset.samples_per_unit
                if len(self._pending) < size:
                    break
                result.append(TtsEncodedUnit(bytes(self._pending[:size])))
                del self._pending[:size]
            return tuple(result)
        except Exception:
            self._failed = True
            self._pending.clear()
            raise

    def finish(self) -> None:
        """End an encoded stream; incomplete trailing units fail explicitly."""
        self._require_open()
        self._closed = True
        if self._pending:
            self._failed = True
            self._pending.clear()
            raise PyEzvizError("Truncated final ordinary Talk encoded unit")

    def discard(self) -> None:
        """Cancel locally without claiming successful decoding or remote drain."""
        self._pending.clear()
        self._closed = True
