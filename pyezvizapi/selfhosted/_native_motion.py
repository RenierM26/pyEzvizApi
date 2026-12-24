"""Opt-in native capture policy. Nothing here issues a device command."""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable
from contextlib import ExitStack, nullcontext
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib.util import find_spec
import logging
import os
from pathlib import Path
import stat
from typing import Literal

from pyezvizapi.devices.camera_events import CameraEvent, CameraEventType, validate_event_types
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming._native_av import ConversionCode, TimelineCode
from pyezvizapi.streaming._native_parts import publish_at
from pyezvizapi.streaming.media._clip_directory import ClipDirectory
from pyezvizapi.streaming.native_recording import NativeRecordingInfo, _MediaProgress, _verified_mp4

from ._native_upload import (
    TTL,
    DiscontinuousSet,
    NativeSetFailure,
    Refuse,
    UploadWindow,
    exclusive,
    private_dir,
)

_LOGGER = logging.getLogger(__name__)
# Bounded policy only: close admission at 55 s. Allow pending work up to four more seconds,
# leaving a second to seal before the independent, non-extendable expiry.
_LIMIT = TTL - 5
_DRAIN = 4
_DIAGNOSTIC = "diagnostic-media"
EndReason = Literal["idle", "limit", "segment", "gap_prefix"]
Source = Literal["upload_request", "picture_request", "alarm_report", "native_request"]


@dataclass(frozen=True, slots=True)
class NativeTimelineFailure:
    """First failed timeline check. Positions are one-based and relative to this set.

    Packet numbering restarts in each part and includes non-media packets.
    Fields without a specific location or track are None.
    """

    code: TimelineCode
    part: int | None
    packet: int | None
    track: Literal["audio", "video"] | None


@dataclass(frozen=True, slots=True)
class NativeConversionFailure:
    """First failed conversion check. No exception messages or media.

    Counts are frames already accepted on the indicated track before the
    failure, not input packet numbers. Only a pixel-work refusal includes
    validated dimensions.
    """

    stage: Literal["remux", "decode"]
    code: ConversionCode
    track: Literal["audio", "video"] | None
    accepted_frames: int | None
    video_size: tuple[int, int] | None


@dataclass(frozen=True, slots=True)
class NativeMotionClip:
    """Verified MP4; event_type labels the matched hint, not its physical content.

    requested_at is local receipt time in UTC, not camera exposure time.
    Segments share this timestamp. segment_index starts at one for each
    recording; a rejected segment can leave a gap in the numbering.
    """

    path: Path = field(repr=False)
    requested_at: datetime
    source: Source
    info: NativeRecordingInfo
    end_reason: EndReason = "idle"
    segment_index: int = field(default=1, kw_only=True)
    event_type: CameraEventType | None = field(default=None, kw_only=True)


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeMotionConfig:
    """Opt in to repeated, bounded capture and publication of decrypted MP4s.

    Motion mode requires a selected channel-1 indication near the first grant.
    event_types defaults to motion; person matching is a separate explicit opt-in.
    The alternate native_request mode accepts recordings without event evidence.
    finish_policy="on_idle" uses confirmed parts and quiet time rather than
    a fixed set lifetime. The bounded policy preserves the one-minute window.
    segment_parts opts the native_request idle policy into rolling, independently
    verified files. The target counts parts, not seconds or frames.
    save_before_gap can publish a verified prefix at idle before reporting
    a forward gap. These options do not change camera settings.
    observe_boundaries examines packet timing at a rejected label boundary
    without decrypting, decoding or retaining the rejected recording.
    retain_media separately opts into one private raw diagnostic set, even
    on a continuity or conversion failure. The owner must remove it manually.
    """

    directory: Path = field(repr=False)
    media_key: str | bytes = field(repr=False)
    keep: int = 20
    retain_media: bool = False
    observe_boundaries: bool = False
    trigger: Literal["motion", "native_request"] = "motion"
    event_types: frozenset[CameraEventType] = frozenset({"motion"})
    match_seconds: float = 30
    idle_seconds: float = 10
    finish_policy: Literal["bounded", "on_idle"] = "bounded"
    segment_parts: int | None = None
    save_before_gap: bool = False
    on_clip: Callable[[NativeMotionClip], None] | None = field(default=None, repr=False)
    on_error: Callable[[str], None] | None = field(default=None, repr=False)
    on_coverage_warning: Callable[[str], None] | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        validate_event_types(self.event_types)
        if not isinstance(self.directory, Path) or not self.directory.is_absolute():
            raise ValueError("Expected an absolute private recording directory")
        if not isinstance(self.media_key, (str, bytes)) or not self.media_key:
            raise ValueError("A recording-time media key is required")
        if type(self.retain_media) is not bool:
            raise ValueError("Expected an explicit boolean for retain_media")
        if type(self.observe_boundaries) is not bool:
            raise ValueError("Expected an explicit boolean for observe_boundaries")
        if type(self.keep) is not int or not 1 <= self.keep <= 10000:
            raise ValueError("Expected a positive retention count up to 10000")
        if self.trigger not in ("motion", "native_request"):
            raise ValueError("Unknown native recording trigger")
        if self.finish_policy not in ("bounded", "on_idle"):
            raise ValueError("Unknown native recording finish policy")
        if self.segment_parts is not None and (
            type(self.segment_parts) is not int
            or not 2 <= self.segment_parts <= 10
            or self.trigger != "native_request"
            or self.finish_policy != "on_idle"
            or self.retain_media
        ):
            raise ValueError(
                "Expected segment_parts 2..10 with native_request, on_idle and no raw retention"
            )
        if type(self.save_before_gap) is not bool or (
            self.save_before_gap and self.segment_parts is None
        ):
            raise ValueError(
                "Expected a boolean save_before_gap; enabling it requires segment_parts"
            )
        for delay in (self.match_seconds, self.idle_seconds):
            if type(delay) not in (int, float) or not 0 < delay < _LIMIT:
                raise ValueError("Expected a finite delay below the capture limit")
        if any(cb is not None and not callable(cb) for cb in (self.on_clip, self.on_error)):
            raise ValueError("Expected synchronous recording callbacks")

    def check_environment(self) -> None:
        """Check directory and dependencies without writing or opening listeners."""
        path = private_dir(self.directory)
        if stat.S_IMODE(path.stat().st_mode) != 0o700:
            raise ValueError("Expected an owner-only 0700 recording directory")
        if self.retain_media and os.path.lexists(path / _DIAGNOSTIC):
            raise FileExistsError("Diagnostic media destination already occupied")
        if find_spec("av") is None:
            raise RuntimeError("Install the streaming extra for native recording")


class _NativeStore(ClipDirectory):
    """Separate marker and sequence from video-only motion clips."""

    marker = "ezviz-native"
    date_pattern = r"[0-9]{8}T[0-9]{6}Z-"

    diagnostic_saved = False

    def save_diagnostic(self, files: dict[str, bytes]) -> None:
        """Reserve a single new directory. The index is written last."""
        self.check_directory()
        os.mkdir(_DIAGNOSTIC, mode=0o700, dir_fd=self._fd)
        folder = os.open(_DIAGNOSTIC, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self._fd)
        created: list[str] = []
        try:
            info = os.fstat(folder)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise PermissionError("Expected a private diagnostic directory")
            for name, data in files.items():
                exclusive(name, data, dir_fd=folder)
                created.append(name)
            os.fsync(folder)
            os.fsync(self._fd)
            self.check_directory()
        except BaseException:
            for name in reversed(created):
                os.unlink(name, dir_fd=folder)
            if os.path.samestat(
                os.fstat(folder), os.stat(_DIAGNOSTIC, dir_fd=self._fd, follow_symlinks=False)
            ):
                os.rmdir(_DIAGNOSTIC, dir_fd=self._fd)
            raise
        finally:
            os.close(folder)
        self.diagnostic_saved = True

    def check_directory(self) -> None:
        self._check()
        if stat.S_IMODE(os.fstat(self._fd).st_mode) != 0o700:
            raise PermissionError("Expected an owner-only 0700 recording directory")

    def convert(
        self,
        source: Path,
        key: str | bytes,
        stamp: datetime,
        progress: _MediaProgress,
        max_set_bytes: int,
        max_part_bytes: int,
    ) -> tuple[Path, NativeRecordingInfo]:
        info, mp4 = _verified_mp4(source, key, max_set_bytes, progress, max_part_bytes)
        self.check_directory()
        name, older = self._next(stamp.strftime("%Y%m%dT%H%M%SZ-"))
        publish_at(self._fd, name, mp4)
        self.check_directory()
        self._prune(older)
        return self.directory / name, info


def _notify[T](callback: Callable[[T], None] | None, value: T) -> None:
    if callback is not None:
        try:
            callback(value)
        except Exception:
            # Callers may include filenames, credentials or other private data.
            _LOGGER.warning("Native recording callback failed")


class Capture:
    """One grant group. A quiet interval is a heuristic, not a camera end marker."""

    def __init__(
        self, config: NativeMotionConfig, window: UploadWindow, finish: Callable[[], None]
    ) -> None:
        self.config = config
        self.window = window
        self.requested_at = datetime.now(UTC)
        self.segment_index = 1
        self.last = asyncio.get_running_loop().time()
        # Anchor to the original grant window, not the end of setup.
        # Translate elapsed time since the two clocks can use different epochs.
        self.first = self.last - (window.clock() - window.started)
        self.source: Source | None = (
            "native_request" if config.trigger == "native_request" else None
        )
        self.event_type: CameraEventType | None = None
        self.finish = finish
        self.end_reason: EndReason | None = None
        self.failure: NativeSetFailure | None = None
        self.progress = _MediaProgress()
        self.timer: asyncio.TimerHandle | None = None

    def match(self, when: float, source: Source, *, event_type: CameraEventType = "motion") -> None:
        if self.source is None and abs(when - self.first) <= self.config.match_seconds:
            self.source = source
            self.event_type = event_type

    def split(self) -> Capture | None:
        target = self.config.segment_parts
        if target is None:
            return None
        prefix = self.window.split(target)
        if prefix is None:
            return None
        piece = Capture(self.config, prefix, self.finish)
        piece.requested_at = self.requested_at
        piece.end_reason = "segment"
        piece.segment_index = self.segment_index
        self.segment_index += 1
        return piece

    def activity(self) -> None:
        self.last = asyncio.get_running_loop().time()
        self.schedule()

    @property
    def _limit(self) -> float:
        return self.first + _LIMIT

    def accepts(self, *, pending: bool = False) -> bool:
        """Enforce admission even when a timer is queued behind network I/O."""
        if self.config.finish_policy == "on_idle":
            deadline = self._idle_deadline()
            return deadline is None or asyncio.get_running_loop().time() < deadline
        return asyncio.get_running_loop().time() < self._limit + (_DRAIN if pending else 0)

    def _pending(self) -> bool:
        return bool(self.window.incoming or self.window.reserved) or any(
            s.meta is not None and not s.matched for s in self.window.slots.values()
        )

    def ready(self) -> bool:
        return (
            self.source is not None
            and not self._pending()
            and sum(s.meta is not None for s in self.window.slots.values()) >= 2
        )

    def _idle_deadline(self) -> float | None:
        """No set-age cutoff. Only admitted bodies suspend the quiet timer."""
        if self.source is None:
            return self.first + self.config.match_seconds
        if self.window.incoming or self.window.reserved:
            # Admission, body and storage already have per-request deadlines.
            return None
        if self.ready():
            return self.last + self.config.idle_seconds
        # No complete set yet. A missing receipt cannot be matched after its
        # ticket expires. Otherwise retire abandoned grants/singletons on silence.
        pending = [
            s.expires_at for s in self.window.slots.values() if s.meta is not None and not s.matched
        ]
        if pending:
            return self.first + (min(pending) - self.window.started)
        return self.last + TTL

    def schedule(self) -> None:
        self.cancel()
        if self.config.finish_policy == "on_idle":
            deadline = self._idle_deadline()
            if deadline is None:
                return
        elif self.source is None:
            deadline = self.first + self.config.match_seconds
        elif self.ready():
            deadline = min(self._limit, self.last + self.config.idle_seconds)
        else:
            deadline = self._limit
        self.timer = asyncio.get_running_loop().call_at(deadline, self._due, deadline)

    def _due(self, deadline: float) -> None:
        # call_at can fire one clock resolution early.
        loop = asyncio.get_running_loop()
        if loop.time() < deadline:
            self.timer = loop.call_at(deadline, self._due, deadline)
            return
        if self.config.finish_policy == "on_idle":
            current = self._idle_deadline()
            if current is None or loop.time() < current:
                self.schedule()
                return
            if self.ready():
                self.end_reason = "idle"
            elif self.source is not None:
                self.failure = self.window.set_failure(
                    "confirmation_expired" if self._pending() else "insufficient_parts"
                )
            self.finish()
            return
        # Only work admitted before the limit can finish. A successful write
        # or receipt calls activity(), which schedules an immediate recheck
        # against the original limit. Neither activity nor hints buy more time.
        end = self._limit + _DRAIN
        if loop.time() < end:
            if deadline >= self._limit and self.source is not None and self._pending():
                self.timer = loop.call_at(end, self._due, end)
                return
            if self.ready():
                idle_at = self.last + self.config.idle_seconds
                self.end_reason = "idle" if idle_at <= deadline else "limit"
            elif self.source is not None:
                self.failure = self.window.set_failure("insufficient_parts")
        elif self.source is not None:
            # Do not infer pending work later from the state of a closed socket.
            self.failure = self.window.set_failure("drain_expired")
        # Decide before detaching writers; teardown cannot rescue a partial set.
        self.finish()

    def cancel(self) -> None:
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None

    async def close(
        self, store: _NativeStore, slots: asyncio.Semaphore | None = None
    ) -> NativeMotionClip | None:
        reason = self.end_reason
        retain = reason is not None and self.ready()
        save = (
            store.save_diagnostic
            if self.config.retain_media and not store.diagnostic_saved
            else None
        )
        async with self.window.sealed(
            retain=retain,
            save_diagnostic=save,
            save_before_gap=self.config.save_before_gap and reason == "idle",
        ) as source:
            if not retain or self.source is None or reason is None:
                return None
            # The server shields this whole operation and drains it on stop.
            # Wait only after sealing. Another camera's conversion must not
            # consume the time left on this camera's expiring upload grant.
            async with slots if slots is not None else nullcontext():
                path, info = await asyncio.to_thread(
                    store.convert,
                    source,
                    self.config.media_key,
                    self.requested_at,
                    self.progress,
                    self.window.max_set_bytes,
                    self.window.max_part_bytes,
                )
            return NativeMotionClip(
                path,
                self.requested_at,
                self.source,
                info,
                "gap_prefix" if self.window.gap_failure is not None else reason,
                event_type=self.event_type,
                segment_index=self.segment_index,
            )


class MotionCoordinator:
    """Own the recorder's lock and carry at most one hint on the current link."""

    def __init__(
        self, config: NativeMotionConfig, finish: Callable[[], None], record: Callable[[str], None]
    ) -> None:
        self.record = record
        self.config = config
        self.finish = finish
        self.resources = ExitStack()
        self.conversion_slots: asyncio.Semaphore | None = None
        self.store = _NativeStore(config.directory, config.keep)
        self.hint: tuple[float, Source] | None = None
        self._hint_type: CameraEventType = "motion"
        self.capture: Capture | None = None
        self.set_failure: NativeSetFailure | None = None
        self.timeline_failure: NativeTimelineFailure | None = None
        self.conversion_failure: NativeConversionFailure | None = None
        self.failed = False
        # Do not turn a retransmitted grant request into another recording.
        self.recent: deque[bytes] = deque(maxlen=32)

    def start(self) -> None:
        self.config.check_environment()
        self.resources.enter_context(self.store)
        self.failed = False

    def stop(self) -> None:
        self.reset(new_link=True)
        self.resources.close()

    def reset(self, *, new_link: bool = False) -> None:
        if new_link:
            self.recent.clear()
        self.hint = None
        self._hint_type = "motion"
        if self.capture is not None:
            self.capture.cancel()
            self.capture = None

    def observe(self, event: CameraEvent) -> None:
        if (
            event.channel != 1
            or event.event_type not in self.config.event_types
            or event.source == "channel99"
        ):
            return
        when = asyncio.get_running_loop().time()
        if self.capture is None:
            self.hint = (when, event.source)
            self._hint_type = event.event_type
        else:
            self.capture.match(when, event.source, event_type=event.event_type)
            self.capture.schedule()

    def activity(self, window: UploadWindow) -> None:
        if self.capture is None:
            self.capture = Capture(self.config, window, self.finish)
            if self.hint is not None:
                self.capture.match(*self.hint, event_type=self._hint_type)
                self.hint = None
                self._hint_type = "motion"
        self.capture.activity()

    def coverage_warning(self, reason: str) -> None:
        """A refused request, not evidence that a particular clip lost a part."""
        _notify(self.config.on_coverage_warning, reason)

    def error(
        self,
        reason: str,
        *,
        stage: str | None = None,
        set_failure: NativeSetFailure | None = None,
        timeline: NativeTimelineFailure | None = None,
        conversion: NativeConversionFailure | None = None,
    ) -> None:
        self.set_failure = set_failure
        self.timeline_failure = timeline
        self.conversion_failure = conversion
        self.record(stage or reason)
        _LOGGER.warning("Native recording: %s", reason)
        _notify(self.config.on_error, reason)

    async def process(
        self, final: Capture | None, previous: asyncio.Task[Path | None] | None
    ) -> bool:
        """Process one live segment or a sealed batch. Return whether to check for more."""
        try:
            if previous is not None:
                await previous
            if final is None:
                if self.capture is None or (piece := self.capture.split()) is None:
                    return False
                await self.complete(piece)
            else:
                if final.end_reason == "idle":
                    # An idle decision may have overtaken a slow conversion.
                    while (piece := final.split()) is not None:
                        await self.complete(piece)
                await self.complete(final)
        except Exception:
            if not self.failed:
                self.failed = True
                self.error("stopped")
            if final is not None and not final.window.closed:
                await final.window.close()
            raise
        return True

    async def complete(self, capture: Capture) -> Path | None:
        try:
            clip = await capture.close(self.store, self.conversion_slots)
        except DiscontinuousSet as error:
            self.error("rejected", stage="continuity", set_failure=error.failure)
        except Refuse:
            self.error("rejected", stage="seal")
        except PyEzvizError:
            progress = capture.progress
            cursor = progress.timeline
            failure = None
            if progress.stage == "timeline" and cursor.code is not None:
                failure = NativeTimelineFailure(
                    cursor.code, cursor.part, cursor.packet, cursor.track
                )
            check = progress.conversion
            conversion = None
            if progress.stage in ("remux", "decode") and check.code is not None:
                conversion = NativeConversionFailure(
                    progress.stage, check.code, check.track, check.accepted_frames, check.video_size
                )
            if capture.window.gap_failure is not None:
                self.record("continuity")
            self.error(
                "rejected",
                stage=progress.stage,
                set_failure=capture.window.gap_failure,
                timeline=failure,
                conversion=conversion,
            )
        except Exception:
            # Storage or cleanup failure: do not accumulate further pending data.
            self.failed = True
            self.error("stopped")
            raise
        else:
            if clip is not None:
                self.set_failure = None
                self.timeline_failure = None
                self.conversion_failure = None
                _notify(self.config.on_clip, clip)
                if capture.window.gap_failure is not None:
                    self.error(
                        "rejected", stage="continuity", set_failure=capture.window.gap_failure
                    )
            elif capture.source is not None:
                self.error("incomplete", set_failure=capture.failure)

        return None
