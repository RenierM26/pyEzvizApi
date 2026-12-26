"""Opt-in offline recorder for confirmed inline IMKH H.264 or HEVC sets with optional AAC on Linux."""

from __future__ import annotations

from dataclasses import dataclass, field
from itertools import pairwise
from pathlib import Path
import sys
from typing import Literal

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import _native_av as av
from pyezvizapi.streaming._native_parts import (
    DEFAULT_MAX_PART_BYTES,
    DEFAULT_MAX_SET_BYTES,
    VideoCodec,
    publish,
    read_parts,
    validate_max_part_bytes,
    validate_max_set_bytes,
)


@dataclass(frozen=True, slots=True)
class NativeRecordingInfo:
    """Counts, relative timing and verified video format. No key, media, file name or device ID."""

    parts: int
    video_points: int
    audio_blocks: int
    video_span_seconds: float
    audio_offset_seconds: float | None
    audio_gaps_seconds: tuple[float, ...]
    verified_size: tuple[int, int] | None = None
    mp4_bytes: int = 0
    verified_video_codec: VideoCodec | None = None
    verified_audio_sample_rate: int | None = None
    verified_audio_channels: int | None = None


def _info(
    parts: int, t: av.Timeline, size: tuple[int, int] | None = None, length: int = 0
) -> NativeRecordingInfo:
    audio = t.audio_format
    return NativeRecordingInfo(
        parts,
        len(t.video),
        len(t.audio),
        (t.video[-1] - t.video[0]) / av.CLOCK,
        (t.audio[0] - t.video[0]) / av.CLOCK if t.audio else None,
        tuple(
            float((b - a - audio.step) / av.CLOCK)
            for a, b in pairwise(t.audio)
            if (b - a) * audio.rate > (av.BLOCK + 1) * av.CLOCK
        )
        if audio is not None
        else (),
        size,
        length,
        t.video_codec if size is not None else None,
        audio.rate if size is not None and audio else None,
        audio.channels if size is not None and audio else None,
    )


@dataclass(slots=True)
class _MediaProgress:
    """One worker's last operation. Read only after the worker has returned."""

    stage: Literal["manifest", "timeline", "decrypt", "remux", "decode"] = "manifest"
    timeline: av.TimelineProgress = field(default_factory=av.TimelineProgress)
    conversion: av.ConversionProgress = field(default_factory=av.ConversionProgress)


def _load(
    source: Path,
    progress: _MediaProgress,
    max_set_bytes: int,
    max_part_bytes: int = DEFAULT_MAX_PART_BYTES,
) -> tuple[list[bytes], av.Timeline]:
    validate_max_part_bytes(max_part_bytes)
    validate_max_set_bytes(max_set_bytes)
    if not sys.platform.startswith("linux"):
        raise PyEzvizError("Native recording currently requires Linux")
    try:
        if max_part_bytes == DEFAULT_MAX_PART_BYTES:
            parts, header = read_parts(source, max_set_bytes)
        else:
            parts, header = read_parts(source, max_set_bytes, max_part_bytes)
        progress.stage = "timeline"
        time = av.timeline(
            parts,
            progress.timeline,
            "h264" if header.video_codec == "h264" else "hevc",
            audio_required=header.audio_codec == "aac",
        )
        if time.audio_format and (
            header.audio_sample_rate not in (None, time.audio_format.rate)
            or header.audio_channels not in (None, time.audio_format.channels)
        ):
            progress.timeline.track = "audio"
            progress.timeline.reject("audio_profile", "Unsupported or changed media format")
        return parts, time
    except (OSError, ValueError, TypeError, RecursionError):
        raise PyEzvizError("Cannot read the confirmed native recording") from None


def inspect_native_recording(
    source: Path,
    *,
    max_set_bytes: int = DEFAULT_MAX_SET_BYTES,
    max_part_bytes: int = DEFAULT_MAX_PART_BYTES,
) -> NativeRecordingInfo:
    """Validate an owner-private, sealed manifest and packet layout without a key.

    No decoding or output occurs. Counts are timestamps, not verified pictures.
    The local receiver must already have confirmed the reports; hashes in a
    manifest do not authenticate an arbitrary producer.
    max_part_bytes limits each part (default 4 MiB, maximum 16 MiB).
    max_set_bytes limits all native parts together (64 MiB by default).
    """
    parts, time = _load(source, _MediaProgress(), max_set_bytes, max_part_bytes)
    return _info(len(parts), time)


def _verified_mp4(
    source: Path,
    media_key: str | bytes,
    max_set_bytes: int,
    progress: _MediaProgress | None = None,
    max_part_bytes: int = DEFAULT_MAX_PART_BYTES,
) -> tuple[NativeRecordingInfo, bytes]:
    """Shared in-memory conversion. Only the caller owns publication and retention."""
    progress = progress or _MediaProgress()
    progress.stage = "manifest"
    progress.conversion = av.ConversionProgress()
    parts, time = _load(source, progress, max_set_bytes, max_part_bytes)
    count = len(parts)
    raw = b"".join(parts)
    del parts
    try:
        from av.error import FFmpegError  # noqa: PLC0415 - optional streaming dependency
    except ImportError:
        raise PyEzvizError("Install the streaming extra for native recording") from None
    try:
        progress.stage = "decrypt"
        clear = av.clear_stream(raw, time, media_key)
        del raw
        with av.conversion_checks(progress.conversion):
            progress.stage = "remux"
            av.checking("source_layout")
            prepared = av.prepare(clear, time)
            av.checking("mp4_write")
            mp4 = av.remux(prepared)
            progress.stage = "decode"
            av.checking("mp4_decode")
            size = av.verify(prepared, mp4, time)
        progress.conversion = av.ConversionProgress()
    except (FFmpegError, ImportError, OSError, ValueError, RuntimeError, EOFError, OverflowError):
        # Unsupported PyAV features need not inherit OSError or ValueError.
        # Reject this clip without stopping the automatic receiver.
        raise PyEzvizError("Cannot convert or verify the native recording") from None
    return _info(count, time, size, len(mp4)), mp4


def record_native_clip(
    source: Path,
    *,
    media_key: str | bytes,
    destination: Path | None = None,
    max_set_bytes: int = DEFAULT_MAX_SET_BYTES,
    max_part_bytes: int = DEFAULT_MAX_PART_BYTES,
) -> NativeRecordingInfo:
    """Verify an ordered native H.264 or HEVC clip with optional AAC, optionally saving a clear MP4.

    This synchronous operation belongs in a bounded offline worker after the
    receiver closes the set. The default is a memory-only check. Supply a new
    .mp4 name in a separate owner-only directory to publish without overwrite.
    Use the receiver's max_set_bytes and max_part_bytes (default 64 and 4 MiB).
    Timing gaps are preserved; this does not certify the entire event was captured.
    """
    if destination is not None:
        try:
            if source.samefile(destination.parent):
                raise PyEzvizError("Keep the recording output separate from the receiver set")
        except OSError:
            raise PyEzvizError("Cannot verify the output directory") from None
    info, mp4 = _verified_mp4(source, media_key, max_set_bytes, max_part_bytes=max_part_bytes)
    if destination is not None:
        try:
            publish(destination, mp4)
        except OSError:
            raise PyEzvizError("Cannot publish native recording to a new private file") from None
    return info
