"""Private, single-writer MP4 stream copy. No camera credentials or filenames from events."""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
import os
import re
import secrets
import stat
from typing import TYPE_CHECKING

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


def _private(info: os.stat_result) -> bool:
    return info.st_uid == os.geteuid() and not info.st_mode & 0o077


class ClipStore:
    """Pin the private directory, not a user-derived path, for all mutations."""

    def __init__(self, directory: Path, keep: int, video: av.VideoStream):
        self.directory = directory
        self.keep = keep
        self.video = video
        ctx = video.codec_context
        if ctx.name not in ("h264", "hevc") or not ctx.extradata or not ctx.width or not ctx.height:
            raise ValueError("Expected configured AVC or HEVC video")
        self._config = (ctx.name, ctx.width, ctx.height, bytes(ctx.extradata))

    def __enter__(self) -> ClipStore:
        if os.name != "posix" or not self.directory.is_absolute():
            raise ValueError("Expected an absolute path to a private POSIX directory")
        import fcntl  # noqa: PLC0415 - optional POSIX worker, not required for SDK imports

        self._fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            self._check()
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._prefix = self._namespace()
        except BaseException:
            os.close(self._fd)
            raise
        return self

    def __exit__(self, *exc: object) -> None:
        os.close(self._fd)

    def _check(self) -> None:
        info = os.fstat(self._fd)
        if not _private(info) or not os.path.samestat(info, self.directory.lstat()):
            raise PermissionError("Expected the same owner-only directory")

    def _namespace(self) -> str:
        # An empty marker with a random name persists the retention scope across restarts.
        markers = [n for n in os.listdir(self._fd) if re.fullmatch(r"\.ezviz-[0-9a-f]{32}", n)]
        if not markers:
            name = ".ezviz-" + secrets.token_hex(16)
            os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self._fd))
        else:
            if len(markers) != 1:
                raise ValueError("Ambiguous motion clip directory")
            name = markers[0]
            info = os.stat(name, dir_fd=self._fd, follow_symlinks=False)
            if not self._managed(info) or info.st_size:
                raise PermissionError("Invalid motion clip marker")
        return name[1:] + "-"

    @staticmethod
    def _managed(info: os.stat_result) -> bool:
        return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and _private(info)

    def _clips(self) -> list[tuple[int, str, os.stat_result]]:
        # A sequence survives restarts, coarse file timestamps and clock changes.
        pattern = re.compile(self._prefix + r"([0-9a-f]{16})-[0-9a-f]{32}\.mp4")
        clips = []
        for name in os.listdir(self._fd):
            if match := pattern.fullmatch(name):
                info = os.stat(name, dir_fd=self._fd, follow_symlinks=False)
                if self._managed(info):
                    clips.append((int(match[1], 16), name, info))
        return sorted(clips, reverse=True)

    def _prune(self, older: list[tuple[int, str, os.stat_result]]) -> None:
        for _, name, info in older[self.keep - 1 :]:
            current = os.stat(name, dir_fd=self._fd, follow_symlinks=False)
            if self._managed(current) and os.path.samestat(info, current):
                os.unlink(name, dir_fd=self._fd)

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
        self._check()
        older = self._clips()
        sequence = older[0][0] + 1 if older else 1
        if sequence >= 1 << 64:
            raise OverflowError("Motion clip sequence exhausted")
        name = f"{self._prefix}{sequence:016x}-{secrets.token_hex(16)}.mp4"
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
