"""Opt-in offline recorder for confirmed inline IMKH HEVC/AAC sets on Linux."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
import subprocess
import sys
from typing import Literal

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import _native_av as av
from pyezvizapi.streaming._native_parts import publish, read_parts


@dataclass(frozen=True, slots=True)
class NativeRecordingInfo:
    """Counts and relative timing only. No key, media, file name or device ID."""

    parts: int
    video_points: int
    audio_blocks: int
    video_span_seconds: float
    audio_offset_seconds: float
    audio_gaps_seconds: tuple[float, ...]
    verified_size: tuple[int, int] | None = None
    mp4_bytes: int = 0


def _info(
    parts: int, t: av.Timeline, size: tuple[int, int] | None = None, length: int = 0
) -> NativeRecordingInfo:
    return NativeRecordingInfo(
        parts,
        len(t.video),
        len(t.audio),
        (t.video[-1] - t.video[0]) / av.CLOCK,
        (t.audio[0] - t.video[0]) / av.CLOCK,
        tuple(
            (b - a - av.STEP) / av.CLOCK
            for a, b in pairwise(t.audio)
            if b - a > av.STEP + av.CLOCK / av.RATE
        ),
        size,
        length,
    )


@dataclass(slots=True)
class _MediaProgress:
    """One worker's last operation. Read only after the worker has returned."""

    stage: Literal["manifest", "timeline", "decrypt", "remux", "decode"] = "manifest"


def _load(source: Path, progress: _MediaProgress) -> tuple[list[bytes], av.Timeline]:
    if not sys.platform.startswith("linux"):
        raise PyEzvizError("Native recording currently requires Linux")
    try:
        parts = read_parts(source)
        progress.stage = "timeline"
        return parts, av.timeline(parts)
    except (OSError, ValueError, TypeError, RecursionError):
        raise PyEzvizError("Cannot read the confirmed native recording") from None


def inspect_native_recording(source: Path) -> NativeRecordingInfo:
    """Validate an owner-private, sealed manifest and packet layout without a key.

    No decoding or output occurs. Counts are timestamps, not verified pictures.
    The local receiver must already have confirmed the reports; hashes in a
    manifest do not authenticate an arbitrary producer.
    """
    parts, time = _load(source, _MediaProgress())
    return _info(len(parts), time)


def _verified_mp4(
    source: Path, media_key: str | bytes, progress: _MediaProgress | None = None
) -> tuple[NativeRecordingInfo, bytes]:
    """Shared in-memory conversion. Only the caller owns publication and retention."""
    progress = progress or _MediaProgress()
    parts, time = _load(source, progress)
    try:
        progress.stage = "decrypt"
        clear = av.clear_stream(b"".join(parts), time, media_key)
        progress.stage = "remux"
        mp4 = av.remux(clear)
        progress.stage = "decode"
        size = av.verify(clear, mp4, time)
    except ImportError:
        raise PyEzvizError("Install the streaming extra for native recording") from None
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, EOFError, OverflowError):
        raise PyEzvizError("Cannot convert or verify the native recording") from None
    return _info(len(parts), time, size, len(mp4)), mp4


def record_native_clip(
    source: Path, *, media_key: str | bytes, destination: Path | None = None
) -> NativeRecordingInfo:
    """Verify an ordered native HEVC/AAC sample, optionally saving a clear MP4.

    This synchronous operation belongs in a bounded offline worker after the
    receiver closes the set. The default is a memory-only check. Supply a new
    .mp4 name in a separate owner-only directory to publish without overwrite.
    Timing gaps are preserved; this does not certify the entire event was captured.
    """
    if destination is not None:
        try:
            if source.samefile(destination.parent):
                raise PyEzvizError("Keep the recording output separate from the receiver set")
        except OSError:
            raise PyEzvizError("Cannot verify the output directory") from None
    info, mp4 = _verified_mp4(source, media_key)
    if destination is not None:
        try:
            publish(destination, mp4)
        except OSError:
            raise PyEzvizError("Cannot publish native recording to a new private file") from None
    return info
