"""Private, bounded offline PCM16LE encoding; deliberately not wired to Talk.

Only delay-free G.711 app presets are implemented. PyAV is loaded lazily.
No container, resampler, gain, padding, transport or device negotiation is used.
"""

from __future__ import annotations

from fractions import Fraction
from importlib import import_module
import re
import sys
from types import ModuleType
from typing import Any

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode
from pyezvizapi.streaming.cloud._tts_media import TtsEncodedUnit, TtsMediaPreset, tts_media_preset

_MAX_INPUT_BYTES = 0x2C00
_MAX_UNITS = 3000  # At 20 ms/unit: at most 60 seconds per instance.
_MIN_AV_MAJOR = 19


def _load_av() -> ModuleType:
    """Require the maintained optional backend without importing it at module load."""
    try:
        av = import_module("av")
    except Exception:
        raise PyEzvizError("Offline Talk encoding requires optional PyAV >=19") from None
    version = getattr(av, "__version__", None)
    match = (
        re.fullmatch(r"([0-9]+)\.[0-9]+\.[0-9]+[a-zA-Z0-9.+-]*", version or "")
        if isinstance(version, str)
        else None
    )
    if match is None or int(match[1]) < _MIN_AV_MAJOR:
        raise PyEzvizError("Offline Talk encoding requires optional PyAV >=19")
    return av


class TtsPcmEncoder:
    """Single-owner, finite PCM stream -> one native-format G.711 unit per packet.

    Input is explicitly declared signed PCM16LE mono at the selected app rate.
    Arbitrary byte fragmentation is allowed, including a split PCM sample.
    Each feed is 1..11,264 bytes; retained PCM is at most 319 bytes. The whole
    instance accepts at most max_units * 320 bytes (hard maximum 60 seconds).
    A failed feed/finish poisons the instance and drops pending PCM/backend
    references. Results returned by earlier calls cannot be recalled; this is
    not a transactional stream, playback acknowledgement, or network API.

    AAC and Opus are refused: their priming/trailing samples cannot be carried
    with exact finite duration by these raw Talk units without verified trim
    semantics. Recognizing a codec enum never implies encoder support.
    """

    def __init__(
        self,
        code: TtsAudioCode,
        *,
        sample_rate: int,
        channels: int = 1,
        pcm_format: str = "s16le",
        max_units: int = _MAX_UNITS,
    ) -> None:
        if (
            not isinstance(code, TtsAudioCode)
            or not isinstance(code.source, str)
            or code.source not in {"audio_code_value", "audio_code_type"}
        ):
            raise PyEzvizError("Offline Talk encoding requires an explicit ordinary audio code")
        self._preset = tts_media_preset(code)
        if self._preset.codec not in {"pcm_mulaw", "pcm_alaw"}:
            raise PyEzvizError("Offline Talk encoder does not support AAC/Opus finite-stream delay")
        if (
            type(sample_rate) is not int
            or sample_rate != self._preset.sample_rate
            or type(channels) is not int
            or channels != 1
            or pcm_format != "s16le"
        ):
            raise PyEzvizError(
                "Offline Talk PCM must be signed PCM16LE mono at the app preset rate"
            )
        if sys.byteorder != "little":
            raise PyEzvizError("Offline Talk PCM16LE encoding requires a little-endian host")
        if type(max_units) is not int or not 1 <= max_units <= _MAX_UNITS:
            raise PyEzvizError("Offline Talk max_units must be an integer in 1..3000")
        self._max_bytes = max_units * self._preset.pcm_bytes_per_unit
        self._pending = bytearray()
        self._accepted_bytes = 0
        self._emitted_units = 0
        self._closed = False
        self._time_base = Fraction(1, sample_rate)
        self._context: Any = None
        self._av = _load_av()
        try:
            context = self._av.CodecContext.create(self._preset.codec, "w")
            self._context = context
            context.sample_rate = sample_rate
            context.layout = "mono"
            context.format = "s16"
            context.bit_rate = self._preset.bitrate
            context.time_base = self._time_base
            context.open()
            if (
                context.name != self._preset.codec
                or context.sample_rate != sample_rate
                # PyAV setters accept names; getters return objects after open.
                or self._context.layout.name != "mono"
                or self._context.format.name != "s16"
                or context.bit_rate != self._preset.bitrate
                or context.time_base != self._time_base
                or context.delay != 0
                or context.frame_size not in (0, self._preset.samples_per_unit)
            ):
                raise PyEzvizError(
                    "Offline Talk encoder changed the requested PCM/codec configuration"
                )
        except Exception:
            self.discard()
            raise PyEzvizError("Unable to open the exact offline Talk G.711 encoder") from None

    @property
    def preset(self) -> TtsMediaPreset:
        """Immutable app preset, not a claim of device negotiation."""
        return self._preset

    @property
    def pending_bytes(self) -> int:
        """Retained input bytes; at most one incomplete PCM unit."""
        return len(self._pending)

    @property
    def emitted_units(self) -> int:
        """Successfully encoded units; not delivered or audible units."""
        return self._emitted_units

    def _require_open(self) -> None:
        if self._closed:
            raise PyEzvizError("Offline Talk PCM encoder is not open")

    def _encode_unit(self, pcm: bytes) -> TtsEncodedUnit:
        try:
            samples = self._preset.samples_per_unit
            pts = self._emitted_units * samples
            frame = self._av.AudioFrame(format="s16", layout="mono", samples=samples)
            frame.sample_rate = self._preset.sample_rate
            frame.time_base = self._time_base
            frame.pts = pts
            # No AudioResampler, float conversion, volume filter or silent tail.
            frame.planes[0].update(pcm)
            packets = self._context.encode(frame)
            if len(packets) != 1:
                raise PyEzvizError("Offline Talk encoder buffered or split a PCM unit")
            packet = packets[0]
            if (
                packet.size != samples
                or packet.pts != pts
                or packet.dts != pts
                or packet.duration != samples
                or packet.time_base != self._time_base
            ):
                raise PyEzvizError("Offline Talk encoder changed packet size, timing or duration")
            payload = bytes(packet)
            if len(payload) != samples:
                raise PyEzvizError("Offline Talk encoder returned an inconsistent packet length")
            self._emitted_units += 1
            return TtsEncodedUnit(payload)
        except Exception:
            # Backends can include input/packet data in exceptions. Do not expose it.
            raise PyEzvizError("Offline Talk PCM encoding failed") from None

    def feed(self, pcm: bytes) -> tuple[TtsEncodedUnit, ...]:
        """Encode complete 20-ms units, without combining independent packets."""
        self._require_open()
        try:
            if not isinstance(pcm, bytes) or not 1 <= len(pcm) <= _MAX_INPUT_BYTES:
                raise PyEzvizError("Invalid offline Talk PCM input size")
            if self._accepted_bytes + len(pcm) > self._max_bytes:
                raise PyEzvizError("Offline Talk PCM stream duration limit exceeded")
            self._accepted_bytes += len(pcm)
            self._pending.extend(pcm)
            size = self._preset.pcm_bytes_per_unit
            result = []
            while len(self._pending) >= size:
                result.append(self._encode_unit(bytes(self._pending[:size])))
                del self._pending[:size]
            return tuple(result)
        except Exception as error:
            self.discard()
            if isinstance(error, PyEzvizError):
                raise
            raise PyEzvizError("Offline Talk PCM encoding failed") from None

    def finish(self) -> None:
        """Require an exact PCM-unit boundary and zero delayed backend packets."""
        self._require_open()
        try:
            if self._pending:
                raise PyEzvizError("Truncated final offline Talk PCM unit")
            try:
                delayed = self._context.encode(None)
            except Exception:
                raise PyEzvizError("Offline Talk PCM encoder flush failed") from None
            if delayed:
                raise PyEzvizError("Offline Talk encoder produced unexpected delayed packets")
        except Exception as error:
            if isinstance(error, PyEzvizError):
                raise
            raise PyEzvizError("Offline Talk PCM encoder flush failed") from None
        finally:
            self.discard()

    def discard(self) -> None:
        """Idempotently cancel without flushing/padding or claiming completion."""
        self._pending.clear()
        self._context = None  # PyAV releases its native context with the last reference.
        self._closed = True
