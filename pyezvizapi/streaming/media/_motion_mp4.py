"""Private, single-writer MP4 stream copy. No camera credentials or filenames from events."""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
import os
from typing import TYPE_CHECKING

from ._clip_directory import ClipDirectory

if TYPE_CHECKING:
    from pathlib import Path
    from threading import Event
    from typing import BinaryIO

    import av


@dataclass(frozen=True, slots=True)
class Sample:
    data: bytes = field(repr=False)
    pts: int
    dts: int
    duration: int
    time_base: Fraction
    key: bool


class ClipStore(ClipDirectory):
    """Private video-only MP4 stream copy."""

    def __init__(self, directory: Path, keep: int, video: av.VideoStream):
        super().__init__(directory, keep)
        self.video = video
        ctx = video.codec_context
        if ctx.name not in ("h264", "hevc") or not ctx.extradata or not ctx.width or not ctx.height:
            raise ValueError("Expected configured AVC or HEVC video")
        self._config = (ctx.name, ctx.width, ctx.height, bytes(ctx.extradata))

    def sample(self, packet: av.Packet, *, starting: bool) -> Sample | None:
        ctx = self.video.codec_context
        if (
            packet.stream is not self.video
            or (ctx.name, ctx.width, ctx.height, ctx.extradata) != self._config
        ):
            raise ValueError("Video track or format changed")
        if packet.is_corrupt or not 0 < packet.size <= 2 << 20 or (packet.duration or 0) < 0:
            raise ValueError("Invalid video packet")
        if (
            packet.dts is None
            or packet.pts is None
            or not packet.time_base
            or packet.time_base <= 0
        ):
            if starting:
                return None
            raise ValueError("Untimed video packet")
        if starting and not packet.is_keyframe:
            return None
        return Sample(
            bytes(packet),
            packet.pts,
            packet.dts,
            packet.duration or 0,
            Fraction(packet.time_base.numerator, packet.time_base.denominator),
            packet.is_keyframe,
        )

    def publish(self, units: list[Sample], retired: Event) -> Path | None:
        name, older = self._next()
        stage = "." + name + ".part"
        fd = os.open(stage, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self._fd)
        try:
            with os.fdopen(fd, "w+b") as tmp:
                _write(tmp, self.video, units)
                tmp.flush()
                os.fsync(tmp.fileno())
                if not 0 < os.fstat(tmp.fileno()).st_size <= 66 << 20:
                    raise ValueError("MP4 outside size budget")
                tmp.seek(0)
                _verify(tmp, units)
                self._check()
                # A stop or new link can race the mux. Commit only after this
                # last check; never hold a callback lock across filesystem I/O.
                if retired.is_set():
                    return None
                os.link(stage, name, src_dir_fd=self._fd, dst_dir_fd=self._fd)
        finally:
            os.unlink(stage, dir_fd=self._fd)
        self._prune(older)
        return self.directory / name


def _write(tmp: BinaryIO, video: av.VideoStream, units: list[Sample]) -> None:
    import av  # noqa: PLC0415 - streaming extra

    first = units[0]
    with av.open(tmp, mode="w", format="mp4") as writable:
        track = writable.add_stream_from_template(video)
        track.metadata.clear()
        for u in units:
            pkt = av.Packet(u.data)
            pkt.stream = track
            pkt.time_base = u.time_base
            pkt.pts = u.pts - first.dts
            pkt.dts = u.dts - first.dts
            pkt.duration = u.duration
            pkt.is_keyframe = u.key
            writable.mux(pkt)


def _verify(tmp: BinaryIO, units: list[Sample]) -> None:
    import av  # noqa: PLC0415 - streaming extra

    first = units[0]
    with av.open(tmp, mode="r", format="mp4") as check:
        if len(check.streams) != 1 or len(check.streams.video) != 1:
            raise ValueError("Expected one video track")
        packets = (p for p in check.demux(check.streams.video[0]) if p.size)
        for idx, (actual, expected) in enumerate(zip(packets, units, strict=True)):
            if (
                actual.dts is None
                or actual.pts is None
                or actual.is_corrupt
                or (not idx and not actual.is_keyframe)
                or abs(
                    actual.dts * actual.time_base - (expected.dts - first.dts) * expected.time_base
                )
                > actual.time_base
                or abs(
                    actual.pts * actual.time_base - (expected.pts - first.dts) * expected.time_base
                )
                > actual.time_base
            ):
                raise ValueError("Invalid clip timeline")
