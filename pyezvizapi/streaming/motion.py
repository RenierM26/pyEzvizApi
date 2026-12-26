"""Record local video on provisional motion events, without owning either transport."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from threading import Event, Lock
from time import monotonic_ns
from typing import TYPE_CHECKING

from .media._motion_mp4 import ClipStore, Sample

if TYPE_CHECKING:
    from pathlib import Path

    import av
    from av.container import InputContainer

    from pyezvizapi.devices.camera_events import CameraEvent

_SECOND = 1_000_000_000
_MAX_HINTS = 32
_MAX_PACKETS = 4096
_MAX_BYTES = 32 << 20


@dataclass(frozen=True, slots=True)
class MotionClip:
    """Completed video-only MP4. Times are local packet arrival intervals in seconds."""

    path: Path = field(repr=False)
    pre_roll: float
    post_roll: float
    triggers: int
    capped: bool


@dataclass(frozen=True, slots=True)
class _Timing:
    before: int
    after: int
    limit: int
    slack: int


class _Window:
    """One worker's bounded keyframe-aligned buffer for one authenticated link."""

    def __init__(self, timing: _Timing, retired: Event) -> None:
        self.retired = retired
        self.timing = timing
        self.ring: deque[tuple[int, Sample]] = deque()
        self.size = 0
        self.first: int | None = None
        self.last = self.deadline = self.hits = 0
        self.missed = 0

    def _pop(self) -> None:
        self.size -= len(self.ring.popleft()[1].data)

    def _arm(self, stamp: int) -> None:
        if self.first is None:
            target = stamp - self.timing.before
            anchor = next(
                (row for row in reversed(self.ring) if row[0] <= target and row[1].key), None
            )
            if anchor is None or target - anchor[0] > self.timing.slack:
                self.missed += 1
                return
            while self.ring[0] is not anchor:
                self._pop()
            self.first = stamp
        self.last = stamp
        self.deadline = min(stamp + self.timing.after, self.first + self.timing.limit)
        self.hits += 1

    def _finish(self, now: int, boundary: Sample, store: ClipStore) -> MotionClip | None:
        assert self.first is not None
        start, head = self.ring[0]
        media_ns = (boundary.dts - head.dts) * head.time_base * _SECOND
        if abs(media_ns - (now - start)) > _SECOND:
            raise ValueError("Video clock drifted from packet arrival")
        path = store.publish([unit for _, unit in self.ring], self.retired)
        if path is None:
            return None
        clip = MotionClip(
            path,
            (self.first - start) / _SECOND,
            (now - self.last) / _SECOND,
            self.hits,
            self.last + self.timing.after > self.first + self.timing.limit,
        )
        self.first = None
        self.hits = 0
        return clip

    def feed(self, now: int, unit: Sample, hints: list[int], store: ClipStore) -> MotionClip | None:
        """Exclude the packet crossing the end; keep rolling history for the next clip."""
        if self.ring:
            previous, last = self.ring[-1]
            if (
                not 0 <= now - previous <= _SECOND
                or unit.time_base != last.time_base
                or not 0 < (unit.dts - last.dts) * unit.time_base <= 1
            ):
                raise ValueError("Discontinuous video; restart with a fresh buffer")
        done = None
        # Hints expire before one second, shorter than even the smallest post-roll.
        for stamp in hints:
            if not 0 <= now - stamp < _SECOND:
                self.missed += 1
                continue
            if self.first is not None and stamp > self.deadline:
                done = self._finish(now, unit, store)
            self._arm(stamp)
        if self.first is not None and now >= self.deadline:
            done = self._finish(now, unit, store)
        if self.first is None:
            oldest = now - self.timing.before - self.timing.slack
            while self.ring and self.ring[0][0] < oldest:
                self._pop()
        if len(self.ring) >= _MAX_PACKETS or self.size + len(unit.data) > _MAX_BYTES:
            raise BufferError("Motion packet budget exceeded")
        self.size += len(unit.data)
        self.ring.append((now, unit))
        return done


class MotionRecorder:
    """One camera, one video worker, one session with a private POSIX directory.

    Pass on_connection and on_event to SelfHostedServer. Call record once off
    the event loop, with an independently owned local stream and finite I/O
    timeouts. The caller owns the input and must join the worker on shutdown.
    All durations are integer seconds. See docs/motion-clips.md for retention.
    """

    def __init__(
        self,
        serial: str,
        directory: Path,
        *,
        keep: int,
        channel: int = 1,
        pre_roll: int = 5,
        post_roll: int = 10,
        max_after: int = 30,
        keyframe_slack: int = 5,
        startup_quiet: int = 2,
        clock: Callable[[], int] = monotonic_ns,
    ) -> None:
        if not isinstance(serial, str) or not serial.strip():
            raise ValueError("Expected camera required")
        bounds = (keep, channel, pre_roll, post_roll, max_after, keyframe_slack, startup_quiet)
        if not all(type(v) is int for v in bounds) or not (
            1 <= keep <= 10000
            and 1 <= channel <= 255
            and 1 <= pre_roll <= 15
            and 1 <= post_roll <= max_after <= 60
            and 1 <= keyframe_slack <= 8
            and 0 <= startup_quiet <= 60
        ):
            raise ValueError("Invalid motion clip bounds")
        self._timing = _Timing(
            pre_roll * _SECOND, post_roll * _SECOND, max_after * _SECOND, keyframe_slack * _SECOND
        )
        self._serial = serial
        self._channel = channel
        self._directory = directory
        self._keep = keep
        self._quiet = startup_quiet * _SECOND
        self._clock = clock
        self._lock = Lock()
        self._link: Event | None = None
        self._ready_at = 0
        self._started = self._stopped = False
        self._hints: list[int] = []
        self.suppressed = self.missed = 0

    def on_connection(self, serial: str, connected: bool) -> None:
        """Reset on every accepted connection, including direct replacements."""
        if serial == self._serial:
            with self._lock:
                if self._link is not None:
                    self._link.set()
                self._link = Event() if connected and not self._stopped else None
                self._ready_at = self._clock() + self._quiet
                self._hints.clear()

    def on_event(self, event: CameraEvent) -> None:
        """Queue only matching provisional motion. Never touch video or files here."""
        if (
            event.source not in ("upload_request", "picture_request")
            or event.event_type != "motion"
            or event.serial != self._serial
            or event.channel != self._channel
        ):
            return
        with self._lock:
            if self._link is None:
                return
            now = self._clock()
            if now < self._ready_at:
                self._ready_at = now + self._quiet
                self.suppressed += 1
            elif len(self._hints) >= _MAX_HINTS:
                self.missed += 1
            else:
                self._hints.append(now)

    def stop(self) -> None:
        """Request shutdown at the next packet. Does not interrupt blocking I/O."""
        with self._lock:
            self._stopped = True
            if self._link is not None:
                self._link.set()
                self._link = None
            self._hints.clear()

    def record(
        self,
        source: InputContainer,
        video: av.VideoStream,
        on_clip: Callable[[MotionClip], None],
    ) -> None:
        """Copy one selected track. Call on_clip on this worker after publication.

        Propagate media, storage and consumer errors. Discard an incomplete
        window on EOF, disconnect, stop or failure. Use a new recorder to retry.
        """
        with self._lock:
            if self._started or self._stopped:
                raise RuntimeError("Motion recorder cannot be reused")
            self._started = True
        try:
            if not any(track is video for track in source.streams.video):
                raise ValueError("Expected the selected local video track")
            with ClipStore(self._directory, self._keep, video) as store:
                self._consume(source, video, store, on_clip)
        finally:
            self.stop()

    def _consume(
        self,
        source: InputContainer,
        video: av.VideoStream,
        store: ClipStore,
        on_clip: Callable[[MotionClip], None],
    ) -> None:
        window: _Window | None = None
        start = 0
        for packet in source.demux(video):
            with self._lock:
                if self._stopped:
                    return
                link = self._link
                if link is None:
                    window = None
                    continue
                if not packet.size:
                    continue
                now = self._clock()
                hints, self._hints = self._hints, []
            if window is None or window.retired is not link:
                start = now
                window = _Window(self._timing, link)
            unit = store.sample(packet, starting=not window.ring)
            if unit is None:
                if now - start >= 8 * _SECOND:
                    raise TimeoutError("No timed keyframe during startup")
                with self._lock:
                    self.missed += len(hints)
                continue
            done = window.feed(now, unit, hints, store)
            if window.missed:
                with self._lock:
                    self.missed += window.missed
                window.missed = 0
            if done:
                on_clip(done)
