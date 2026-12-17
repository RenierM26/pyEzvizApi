"""Strict in-memory handling of confirmed inline HEVC and AAC parts."""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
import hashlib
from importlib import import_module
from io import BytesIO
import os
import subprocess
from typing import Any

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming._native_parts import MAX_SET, require
from pyezvizapi.streaming.media.containers import decrypt_hikvision_ps_video
from pyezvizapi.streaming.media.crypto import decrypt_aac_access_unit, media_aes_key
from pyezvizapi.streaming.media.mpegps import (
    _mpeg_ps_packet_end,
    _mpeg_ps_packet_pts,
    _pes_payload_start,
)

_FTYP = b"ftyp"
CLOCK = 90_000
RATE = 16_000
BLOCK = 1024
STEP = CLOCK * BLOCK // RATE
MAX_FRAMES = 3200
MAX_PACKETS = 40000
MAX_TICKS = CLOCK * 101
MAX_MP4 = MAX_SET + 2 * 1024**2


@dataclass
class Timeline:
    """PES clocks in 90 kHz ticks. Packet positions reference the joined program stream."""

    video: list[int] = field(default_factory=list)
    audio: list[int] = field(default_factory=list)
    payloads: list[tuple[int, int]] = field(default_factory=list)


def _aac(data: bytes, start: int, end: int) -> None:
    # One MPEG AAC-LC, mono, 16 kHz, no CRC, one raw block per PES.
    require(end - start > 7, "Short AAC frame")
    h = data[start : start + 7]
    size = ((h[3] & 3) << 11) | (h[4] << 3) | (h[5] >> 5)
    require(
        h[0] == 255
        and h[1] & 0xF7 == 0xF1
        and h[2] & 0xFD == 0x60
        and h[3] >> 6 == 1
        and h[6] & 3 == 0
        and size == end - start,
        "Unsupported ADTS frame",
    )


def _add(points: list[int], pts: int | None) -> None:
    if pts is None or (points and pts <= points[-1]) or len(points) >= MAX_FRAMES:
        raise PyEzvizError("Missing, backward or excessive media timestamps")
    points.append(pts)


def _part(data: bytes, base: int, time: Timeline, budget: int) -> int:
    require(data.startswith(b"\x00\x00\x01\xba"), "Missing MPEG-PS pack")
    start = 0
    before = len(time.video), len(time.audio)
    while start < len(data):
        end = _mpeg_ps_packet_end(data, start)
        if end is None or budget <= 0:
            raise PyEzvizError("Incomplete or excessive program-stream packets")
        budget -= 1
        sid = data[start + 3]
        if sid in (0xC0, 0xE0):
            i = _pes_payload_start(data, start)
            if i is None or i >= end:
                raise PyEzvizError("Invalid PES payload")
            t = _mpeg_ps_packet_pts(data, start, end)
            if sid == 0xC0:
                _aac(data, i, end)
                _add(time.audio, t)
                time.payloads.append((base + i + 7, base + end))
            elif t is not None:
                _add(time.video, t)
            else:
                require(
                    len(time.video) > before[0] and not data[start + 7] & 0xC0,
                    "Invalid video continuation",
                )
        else:
            require(not 0xC0 <= sid <= 0xEF, "Unexpected additional track")
        start = end
    require(
        len(time.video) > before[0] and len(time.audio) > before[1],
        "Part lacks an audio or video timestamp",
    )
    return budget


def timeline(parts: list[bytes]) -> Timeline:
    time = Timeline()
    base = 0
    budget = MAX_PACKETS
    for data in parts:
        budget = _part(data, base, time, budget)
        base += len(data)
    require(
        max(time.audio[-1], time.video[-1]) - min(time.audio[0], time.video[0]) <= MAX_TICKS,
        "Media span exceeds recording limit",
    )
    return time


def clear_stream(raw: bytes, time: Timeline, media_key: str | bytes) -> bytes:
    if not isinstance(media_key, (str, bytes)) or not media_key:
        raise PyEzvizError("A configured media key is required")
    key = media_aes_key(media_key)
    result = bytearray(decrypt_hikvision_ps_video(raw, key, nalu_header_size=2))
    require(len(result) == len(raw), "Video transform changed packet lengths")
    for start, end in time.payloads:
        require(result[start - 7 : end] == raw[start - 7 : end], "Unexpected audio modification")
        result[start:end] = decrypt_aac_access_unit(raw[start:end], key)
    return bytes(result)


def remux(clear: bytes) -> bytes:
    """A seekable anonymous Linux file allows faststart without clear disk staging."""
    fd = os.memfd_create("native-mp4")
    try:
        args = [
            "ffmpeg",
            "-nostdin",
            "-y",
            "-v",
            "error",
            "-xerror",
            "-err_detect",
            "explode",
            "-copyts",
            "-start_at_zero",
            "-protocol_whitelist",
            "pipe",
            "-threads",
            "1",
            "-f",
            "mpeg",
            "-i",
            "pipe:0",
            "-map",
            "0:v:0",
            "-map",
            "0:a:0",
            "-map_metadata",
            "-1",
            "-map_chapters",
            "-1",
            "-c",
            "copy",
            "-video_track_timescale",
            "90000",
            "-movie_timescale",
            "90000",
            "-use_editlist",
            "1",
            "-avoid_negative_ts",
            "disabled",
            "-tag:v",
            "hvc1",
            "-bsf:a",
            "aac_adtstoasc",
            "-movflags",
            "+faststart",
            "-fs",
            str(MAX_MP4),
            "-f",
            "mp4",
            f"/proc/self/fd/{fd}",
        ]
        proc = subprocess.run(
            args,
            input=clear,
            pass_fds=(fd,),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=45,
            check=False,
            env={"PATH": os.defpath, "LC_ALL": "C"},
        )
        size = os.fstat(fd).st_size
        require(proc.returncode == 0 and 0 < size < MAX_MP4, "Native MP4 remux failed")
        buf = os.pread(fd, size, 0)
        require(
            len(buf) == size and buf[4:8] == _FTYP and 0 < buf.find(b"moov") < buf.find(b"mdat"),
            "Missing front MP4 index",
        )
        return buf
    finally:
        os.close(fd)


@dataclass
class _Decoded:
    video: list[Fraction] = field(default_factory=list)
    audio: list[Fraction] = field(default_factory=list)
    keyframes: list[int] = field(default_factory=list)
    pixels: Any = field(default_factory=hashlib.sha256)
    samples: Any = field(default_factory=hashlib.sha256)
    size: tuple[int, int] = (0, 0)

    def accept(self, frame: Any) -> None:
        pts = frame.pts
        if pts is None or frame.is_corrupt:
            raise PyEzvizError("Missing time or corrupt frame")
        stamp = Fraction(pts) * frame.time_base
        if hasattr(frame, "samples"):
            require(
                len(self.audio) < MAX_FRAMES
                and frame.sample_rate == RATE
                and frame.samples == BLOCK
                and len(frame.layout.channels) == 1
                and frame.format.name == "fltp",
                "Unexpected decoded AAC format",
            )
            self.audio.append(stamp)
            self.samples.update(memoryview(frame.planes[0])[: BLOCK * 4])
            return
        size = frame.width, frame.height
        require(
            len(self.video) < MAX_FRAMES
            and (not self.video or size == self.size)
            and frame.format.name in {"yuv420p", "yuvj420p"},
            "Unexpected video format",
        )
        self.size = size
        if frame.key_frame:
            self.keyframes.append(len(self.video))
        self.video.append(stamp)
        # Decoder padding outside each active row is not part of the picture.
        for plane in frame.planes:
            view = memoryview(plane)
            if plane.width == plane.line_size:
                self.pixels.update(view[: plane.width * plane.height])
            else:
                for row in range(plane.height):
                    pos = row * plane.line_size
                    self.pixels.update(view[pos : pos + plane.width])


def _decode(data: bytes, fmt: str) -> _Decoded:
    av: Any = import_module("av")

    result = _Decoded()
    with av.open(BytesIO(data), format=fmt, options={"protocol_whitelist": "pipe"}) as reader:
        require(
            len(reader.streams) == 2
            and len(reader.streams.audio) == len(reader.streams.video) == 1,
            "Expected one audio and one video track",
        )
        video = reader.streams.video[0].codec_context
        require(
            video.name == "hevc"
            and reader.streams.audio[0].codec_context.name == "aac"
            and 0 < video.width <= 1920
            and 0 < video.height <= 1080,
            "Unsupported codec or geometry",
        )
        for stream in reader.streams:
            stream.codec_context.thread_count = 1
            stream.codec_context.options = {"err_detect": "explode"}
        for frame in reader.decode():
            result.accept(frame)
    return result


def verify(clear: bytes, mp4: bytes, time: Timeline) -> tuple[int, int]:
    src = _decode(clear, "mpeg")
    require(
        [t * CLOCK for t in src.video] == time.video
        and [t * CLOCK for t in src.audio] == time.audio
        and bool(src.keyframes)
        and src.keyframes[0] == 0,
        "Source frames do not match packet clocks",
    )
    out = _decode(mp4, "mp4")
    require(
        len(src.audio) == len(out.audio)
        and len(src.video) == len(out.video)
        and src.keyframes == out.keyframes
        and src.size == out.size
        and src.pixels.digest() == out.pixels.digest()
        and src.samples.digest() == out.samples.digest(),
        "MP4 decoded media differs from source",
    )
    offset = out.video[0] - src.video[0]
    require(
        all(b - a == offset for a, b in zip(src.video, out.video, strict=True))
        and all(
            abs((b - a) - offset) * RATE <= 1 for a, b in zip(src.audio, out.audio, strict=True)
        ),
        "MP4 altered the source timeline",
    )
    return src.size
