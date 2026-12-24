"""Strict in-memory handling of confirmed inline H.264 or HEVC video with optional AAC."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from fractions import Fraction
import hashlib
from heapq import merge
from importlib import import_module
from io import BytesIO
from operator import itemgetter
import os
from typing import Any, Literal, Never

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming._native_parts import MAX_SET, VideoCodec, require
from pyezvizapi.streaming.cloud.protocol import _decrypt_hikvision_ps_video_packets
from pyezvizapi.streaming.media.crypto import decrypt_aac_access_unit, media_aes_key
from pyezvizapi.streaming.media.mpegps import (
    _mpeg_ps_packet_end,
    _mpeg_ps_packet_pts,
    _MpegPsPacketRange,
    _pes_payload_start,
)
from pyezvizapi.streaming.media.rtp import (
    IDMX_AAC_SAMPLE_RATES,
    IDMX_AAC_SAMPLES_PER_FRAME,
)

_FTYP = b"ftyp"
CLOCK = 90_000
BLOCK = IDMX_AAC_SAMPLES_PER_FRAME
STEP = CLOCK * BLOCK // 16_000  # Legacy 16 kHz fixture clock; never a clip default.
MAX_FRAMES = 3200
# Protect each allocation independently of orientation or camera model.
# FFmpeg also counts padding and codec alignment against max_pixels.
MAX_FRAME_PIXELS = 16 * 1024**2
_MAX_EDGE = 8192
_DECODE_OPTIONS = {"max_pixels": str(20 * 1024**2)}
_INPUT_OPTIONS = {"protocol_whitelist": "pipe", **_DECODE_OPTIONS}
# Keep the general work ceiling. For corroborated large pictures, allow up
# to one minute at 15 fps, never more work than the previous UHD allowance.
MAX_PIXEL_WORK = MAX_FRAMES * 1920 * 1080
_TARGET_FRAMES = 900
_LARGE_FRAME_PIXELS = MAX_PIXEL_WORK // _TARGET_FRAMES
_MAX_VERIFIED_WORK = MAX_PIXEL_WORK * 9 // 8
MAX_PACKETS = 40000
MAX_TICKS = CLOCK * 101
_MP4_OVERHEAD = 2 * 1024**2
MAX_MP4 = MAX_SET + _MP4_OVERHEAD


@dataclass(frozen=True, slots=True)
class AudioFormat:
    """One AAC-LC profile confirmed by every ADTS frame in a recording."""

    rate: int
    channels: int

    @property
    def step(self) -> Fraction:
        return Fraction(CLOCK * BLOCK, self.rate)

    @property
    def config(self) -> bytes:
        # AudioSpecificConfig: LC object type 2, rate index, channel layout,
        # then three zero flags (1024-sample frames).
        index = IDMX_AAC_SAMPLE_RATES.index(self.rate)
        return ((2 << 11) | (index << 7) | (self.channels << 3)).to_bytes(2, "big")


@dataclass
class Timeline:
    """PES clocks in 90 kHz ticks. Packet positions reference the joined program stream."""

    video: list[int] = field(default_factory=list)
    audio: list[int] = field(default_factory=list)
    payloads: list[tuple[int, int]] = field(default_factory=list)
    video_payloads: list[list[tuple[int, int]]] = field(default_factory=list)
    video_starts: list[int] = field(default_factory=list)
    video_codec: VideoCodec | None = None
    audio_required: bool = True
    audio_format: AudioFormat | None = None

    @property
    def origin(self) -> int:
        return min(self.video[0], self.audio[0]) if self.audio else self.video[0]


TimelineCode = Literal[
    "part_boundary",
    "packet_framing",
    "packet_limit",
    "pes_payload",
    "extra_track",
    "aac_short",
    "adts_header",
    "audio_profile",
    "adts_length",
    "invalid_pts",
    "duplicate_pts",
    "backward_pts",
    "timestamp_limit",
    "video_continuation",
    "video_codec",
    "missing_track",
    "span_limit",
]


@dataclass(slots=True)
class TimelineProgress:
    """Worker-local cursor. Never include packet contents or clock values."""

    code: TimelineCode | None = None
    part: int | None = None
    packet: int | None = None
    track: Literal["audio", "video"] | None = None

    def reject(self, code: TimelineCode, message: str) -> Never:
        self.code = code
        raise PyEzvizError(message)


def _aac(data: bytes, start: int, end: int, progress: TimelineProgress) -> AudioFormat:
    # One AAC-LC frame, no CRC or program config element, one raw block per PES.
    if end - start <= 7:
        progress.reject("aac_short", "Short AAC frame")
    h = data[start : start + 7]
    size = ((h[3] & 3) << 11) | (h[4] << 3) | (h[5] >> 5)
    index = (h[2] >> 2) & 15
    channels = ((h[2] & 1) << 2) | (h[3] >> 6)
    if not (
        h[0] == 255
        and h[1] & 0xF7 == 0xF1
        and h[2] >> 6 == 1
        and index < len(IDMX_AAC_SAMPLE_RATES)
        and channels in (1, 2)
        and h[6] & 3 == 0
    ):
        progress.reject("adts_header", "Unsupported ADTS frame")
    if size != end - start:
        progress.reject("adts_length", "Unsupported ADTS frame")
    return AudioFormat(IDMX_AAC_SAMPLE_RATES[index], channels)


def _add(points: list[int], pts: int | None, progress: TimelineProgress) -> None:
    message = "Missing, backward or excessive media timestamps"
    if pts is None:
        progress.reject("invalid_pts", message)
    if points and pts <= points[-1]:
        progress.reject("duplicate_pts" if pts == points[-1] else "backward_pts", message)
    if len(points) >= MAX_FRAMES:
        progress.reject("timestamp_limit", message)
    points.append(pts)


def _check_stream_map(packet: bytes, time: Timeline, progress: TimelineProgress) -> None:
    """Walk explicit MPEG-PS map entries, never search inside media or descriptors."""
    # Six-byte header, two flag bytes, program descriptors, stream map, CRC.
    end = len(packet) - 4
    i = 10 + int.from_bytes(packet[8:10], "big")
    if i + 2 > end or i + 2 + int.from_bytes(packet[i : i + 2], "big") != end:
        progress.reject("packet_framing", "Invalid program stream map")
    i += 2
    while i < end:
        if i + 4 > end:
            progress.reject("packet_framing", "Invalid program stream map entry")
        kind, sid = packet[i], packet[i + 1]
        if 0xC0 <= sid <= 0xDF and (not time.audio_required or sid != 0xC0 or kind != 0x0F):
            progress.track = "audio"
            progress.reject("audio_profile", "Conflicting program stream audio")
        if sid == 0xE0 and kind != (0x1B if time.video_codec == "h264" else 0x24):
            progress.track = "video"
            progress.reject("video_codec", "Unsupported or changed media format")
        i += 4 + int.from_bytes(packet[i + 2 : i + 4], "big")
        if i > end:
            progress.reject("packet_framing", "Invalid program stream map entry")


def _packet(
    data: bytes,
    start: int,
    end: int,
    base: int,
    time: Timeline,
    first_video: int,
    progress: TimelineProgress,
) -> None:
    sid = data[start + 3]
    if sid == 0xBC and time.video_codec is not None:
        _check_stream_map(data[start:end], time, progress)
        return
    if sid not in (0xC0, 0xE0):
        if 0xC0 <= sid <= 0xEF:
            progress.reject("extra_track", "Unexpected additional track")
        return
    progress.track = "audio" if sid == 0xC0 else "video"
    i = _pes_payload_start(data, start)
    if i is None or i >= end:
        progress.reject("pes_payload", "Invalid PES payload")
    t = _mpeg_ps_packet_pts(data, start, end)
    if sid == 0xC0:
        if not time.audio_required:
            progress.reject("audio_profile", "Unexpected audio in video-only recording")
        profile = _aac(data, i, end, progress)
        if time.audio_format is not None and profile != time.audio_format:
            progress.reject("audio_profile", "Changed audio profile")
        time.audio_format = profile
        _add(time.audio, t, progress)
        time.payloads.append((base + i + 7, base + end))
    elif t is not None:
        _add(time.video, t, progress)
        time.video_starts.append(base + start)
        time.video_payloads.append([(base + i, base + end)])
    else:
        if data[start + 7] & 0xC0:
            progress.reject("invalid_pts", "Invalid video continuation")
        if len(time.video) == first_video:
            progress.reject("video_continuation", "Invalid video continuation")
        time.video_payloads[-1].append((base + i, base + end))


def _part(data: bytes, base: int, time: Timeline, budget: int, progress: TimelineProgress) -> int:
    starts = (
        (b"\x00\x00\x01\xba",)
        if base == 0
        else (b"\x00\x00\x01\xba", b"\x00\x00\x01\xc0", b"\x00\x00\x01\xe0")
    )
    if not data.startswith(starts):
        progress.reject("part_boundary", "Missing MPEG-PS pack or supported PES boundary")
    start = 0
    video, audio = len(time.video), len(time.audio)
    while start < len(data):
        progress.packet = (progress.packet or 0) + 1
        progress.track = None
        end = _mpeg_ps_packet_end(data, start)
        if end is None:
            progress.reject("packet_framing", "Incomplete or excessive program-stream packets")
        if budget <= 0:
            progress.reject("packet_limit", "Incomplete or excessive program-stream packets")
        budget -= 1
        _packet(data, start, end, base, time, video, progress)
        start = end
    progress.packet = None
    progress.track = None
    if len(time.video) == video or (time.audio_required and len(time.audio) == audio):
        if len(time.video) > video:
            progress.track = "audio"
        elif len(time.audio) > audio:
            progress.track = "video"
        progress.reject("missing_track", "Part lacks an audio or video timestamp")
    return budget


type BoundaryStep = Literal["nonpositive", "under_250_ms", "250_ms_to_under_1_s", "at_least_1_s"]


def _step(ticks: int) -> BoundaryStep:
    if ticks <= 0:
        return "nonpositive"
    if ticks < CLOCK // 4:
        return "under_250_ms"
    if ticks < CLOCK:
        return "250_ms_to_under_1_s"
    return "at_least_1_s"


@dataclass(frozen=True, slots=True)
class PartEdge:
    """Small, untrusted split hints, never a substitute for decoding."""

    video: tuple[int, int]
    audio: tuple[int, int] | None
    profile: AudioFormat | None
    candidate: bool

    def follows(self, previous: PartEdge) -> bool:
        """Use both PES clocks. Do not bridge resets or steps of a second or more."""
        if self.profile != previous.profile or not 0 < self.video[0] - previous.video[1] < CLOCK:
            return False
        if self.audio is None or previous.audio is None:
            return self.audio is previous.audio
        return 0 < self.audio[0] - previous.audio[1] < CLOCK

    def forward_gap(self, previous: PartEdge) -> bool:
        """Require a positive step of at least one second on every present track."""
        if self.profile != previous.profile or self.video[0] - previous.video[1] < CLOCK:
            return False
        if self.audio is None or previous.audio is None:
            return self.audio is previous.audio
        return self.audio[0] - previous.audio[1] >= CLOCK


def _first_slice(unit: bytes, codec: VideoCodec) -> tuple[int | None, bool]:
    """Return the first slice NAL type and whether parameter types precede it.

    Visible Annex B headers are hints, not evidence of valid parameters.
    """
    needed = {7, 8} if codec == "h264" else {32, 33, 34}
    start = 0
    while (pos := unit.find(b"\x00\x00\x01", start)) >= 0 and pos + 3 < len(unit):
        start = pos + 3
        kind = unit[start] & 31 if codec == "h264" else (unit[start] >> 1) & 63
        needed.discard(kind)
        if (codec == "h264" and 1 <= kind <= 5) or (codec == "hevc" and kind < 32):
            return kind, not needed
    return None, not needed


def part_edge(data: bytes, codec: VideoCodec, *, audio_required: bool) -> PartEdge:
    """Inspect only PS timing and visible NAL headers, off the receiver loop."""
    time = Timeline(video_codec=codec, audio_required=audio_required)
    # A non-initial fragment can begin with a PES but cannot start a new file.
    _part(data, 1, time, MAX_PACKETS, TimelineProgress())
    packed = data.startswith(b"\x00\x00\x01\xba")
    first = b"".join(data[a - 1 : b - 1] for a, b in time.video_payloads[0])
    kind, parameters = _first_slice(first, codec)
    candidate = kind == 5 if codec == "h264" else kind is not None and 16 <= kind <= 21
    return PartEdge(
        (time.video[0], time.video[-1]),
        (time.audio[0], time.audio[-1]) if time.audio else None,
        time.audio_format,
        packed and candidate and parameters,
    )


def boundary_steps(
    left: bytes, right: bytes, *, video_codec: VideoCodec, audio_required: bool
) -> tuple[BoundaryStep, BoundaryStep | None]:
    """Classify one rejected seam only. No decryption, decoder or absolute clock output."""
    # Each part must parse on its own. A shared Timeline would reject a reset at
    # the join before we could distinguish it from damage inside either part.
    before = Timeline(video_codec=video_codec, audio_required=audio_required)
    after = Timeline(video_codec=video_codec, audio_required=audio_required)
    # Either fragment can be mid-stream (PES rather than a leading pack).
    budget = _part(left, 1, before, MAX_PACKETS, TimelineProgress())
    _part(right, 1 + len(left), after, budget, TimelineProgress())
    if before.audio_format != after.audio_format:
        raise PyEzvizError("Changed audio profile")
    video = _step(after.video[0] - before.video[-1])
    audio = _step(after.audio[0] - before.audio[-1]) if audio_required else None
    return video, audio


def timeline(
    parts: list[bytes],
    progress: TimelineProgress | None = None,
    video_codec: VideoCodec | None = None,
    *,
    audio_required: bool = True,
) -> Timeline:
    progress = progress or TimelineProgress()
    progress.code = None
    time = Timeline(video_codec=video_codec, audio_required=audio_required)
    base = 0
    budget = MAX_PACKETS
    for index, data in enumerate(parts, 1):
        progress.part = index
        progress.packet = None
        progress.track = None
        budget = _part(data, base, time, budget, progress)
        if index == 1 and video_codec == "h264":
            # This profile keeps the one-byte Annex B NAL header visible.
            # Check for an in-band SPS without reading protected parameters.
            first = b"".join(data[a:b] for a, b in time.video_payloads[0])
            if not any(b"\0\0\1" + bytes([h]) in first for h in (0x27, 0x47, 0x67)):
                progress.track = "video"
                progress.reject("video_codec", "Unsupported or changed media format")
        base += len(data)
    progress.part = None
    end = max(time.video[-1], time.audio[-1]) if time.audio else time.video[-1]
    if end - time.origin > MAX_TICKS:
        progress.reject("span_limit", "Media span exceeds recording limit")
    return time


def clear_stream(raw: bytes, time: Timeline, media_key: str | bytes) -> bytes:
    if not isinstance(media_key, (str, bytes)) or not media_key:
        raise PyEzvizError("A configured media key is required")
    key = media_aes_key(media_key)
    # A start code or NAL header can straddle untimed PES continuations.
    # Give the existing transform one range per picture, never interleaved
    # audio or bytes from the next timestamp. Only the payloads go back.
    header_size = 1 if time.video_codec == "h264" else 2
    result = bytearray(raw)
    for start, spans in zip(time.video_starts, time.video_payloads, strict=True):
        first, end = spans[0]
        picture = raw[start:end]
        if len(spans) > 1:
            picture += b"".join(raw[a:b] for a, b in spans[1:])
        clear = bytearray(picture)
        # Retain the first PES header for its PTS. The validated spans, not
        # that packet's 16-bit length, bound the complete picture.
        _decrypt_hikvision_ps_video_packets(
            picture,
            clear,
            aes_key=key,
            nalu_header_size=header_size,
            states={},
            packet_ranges=[_MpegPsPacketRange(0, len(picture), 0xE0)],
        )
        require(len(clear) == len(picture), "Video transform changed packet lengths")
        pos = first - start
        for a, b in spans:
            result[a:b] = clear[pos : pos + b - a]
            pos += b - a
    for start, end in time.payloads:
        require(result[start - 7 : end] == raw[start - 7 : end], "Unexpected audio modification")
        result[start:end] = decrypt_aac_access_unit(raw[start:end], key)
    return bytes(result)


# Clock, video frame index (None for AAC), complete access unit.
_Units = Iterator[tuple[int, int | None, bytes]]


def _units(clear: bytes, time: Timeline) -> tuple[_Units, _Units]:
    """Assemble complete PES units on demand, not another copy of the entire set."""
    video = (
        (stamp, index, b"".join(clear[a:b] for a, b in spans))
        for index, (stamp, spans) in enumerate(zip(time.video, time.video_payloads, strict=True))
    )
    audio = (
        (stamp, None, clear[a - 7 : b])
        for stamp, (a, b) in zip(time.audio, time.payloads, strict=True)
    )
    return video, audio


ConversionCode = Literal[
    "source_layout",
    "source_open",
    "source_probe",
    "source_tracks",
    "source_codec",
    "source_geometry",
    "source_size_unavailable",
    "source_picture_parse",
    "source_picture_packets",
    "source_picture_parameters",
    "source_picture_slice",
    "source_picture_unresolved",
    "source_size_limit",
    "source_close",
    "source_decode",
    "source_decode_setup",
    "source_decode_unit",
    "source_decode_packet",
    "source_decode_flush",
    "source_clock",
    "frame_timing",
    "audio_format",
    "video_format",
    "pixel_work_limit",
    "mp4_write",
    "mp4_size",
    "mp4_index",
    "mp4_decode",
    "mp4_media",
    "mp4_clock",
]
_Track = Literal["audio", "video"]


@dataclass(slots=True)
class ConversionProgress:
    """Last check in one synchronous conversion, with no references to media."""

    code: ConversionCode | None = None
    track: _Track | None = None
    accepted_frames: int | None = None
    video_size: tuple[int, int] | None = None


# The source and MP4 decoders share helpers. Bind a cursor only for this
# synchronous call, never to a camera, a thread-pool thread or a codec object.
_cursor: ContextVar[ConversionProgress | None] = ContextVar("native_conversion", default=None)


@contextmanager
def conversion_checks(progress: ConversionProgress) -> Iterator[ConversionProgress]:
    token = _cursor.set(progress)
    try:
        yield progress
    finally:
        _cursor.reset(token)


def checking(
    code: ConversionCode,
    track: _Track | None = None,
    accepted_frames: int | None = None,
    video_size: tuple[int, int] | None = None,
) -> None:
    progress = _cursor.get()
    if progress is not None:
        progress.code = code
        progress.track = track
        progress.accepted_frames = accepted_frames
        progress.video_size = video_size


_Size = tuple[int, int]


def _within_limits(width: int, height: int) -> bool:
    return max(width, height) <= _MAX_EDGE and width * height <= MAX_FRAME_PIXELS


def _valid_size(width: int, height: int) -> bool:
    # Supported 4:2:0 pictures use two-pixel crop units.
    return width > 0 and height > 0 and not (width % 2 or height % 2)


def _trailing_delimiter(unit: bytes, packet: Any, codec: VideoCodec) -> bool:
    """One Annex B access unit delimiter, including the RBSP stop bit."""
    if not 5 <= packet.size <= 7:
        return False
    data = bytes(packet)
    if not unit.endswith(data):
        return False
    if data.startswith(b"\x00\x00\x00\x01"):
        nal = data[4:]
    elif data.startswith(b"\x00\x00\x01"):
        nal = data[3:]
    else:
        return False
    if codec == "h264":
        # nal_ref_idc = 0, primary_pic_type = 0..7.
        return len(nal) == 2 and nal[0] == 9 and nal[1] & 0x1F == 0x10
    # HEVC base layer, temporal_id_plus1 = 1, pic_type = 0..2.
    return len(nal) == 3 and nal.startswith(b"\x46\x01") and nal[2] in (0x10, 0x30, 0x50)


def _unresolved_picture(unit: bytes, codec: VideoCodec) -> ConversionCode:
    kind, parameters = _first_slice(unit, codec)
    if kind is None:
        return "source_picture_slice" if parameters else "source_size_unavailable"
    return "source_picture_unresolved" if parameters else "source_picture_parameters"


def _first_picture_size(clear: bytes, time: Timeline, codec: VideoCodec) -> _Size:
    """Parse only the first complete video unit; don't allocate image planes."""
    _, _, unit = next(_units(clear, time)[0])
    checking("source_picture_parse", "video")
    parser = import_module("av").CodecContext.create(codec, "r")
    packets = parser.parse(unit)
    tail = parser.parse(None)
    # With audio first, a short PS probe may have no dimensions. FFmpeg
    # can return the picture on input and just its trailing AUD on flush.
    # Account for that exact split only; never trim the decoder/muxer input.
    if len(packets) + len(tail) != 1:
        checking("source_picture_packets", "video")
        require(
            len(packets) == len(tail) == 1
            and packets[0].size + tail[0].size == len(unit)
            and _trailing_delimiter(unit, tail[0], codec),
            "Missing video picture parameters",
        )
    if parser.width <= 0 or parser.height <= 0:
        checking(_unresolved_picture(unit, codec), "video")
    return parser.width, parser.height


def _geometry(codec: Any, source: bool, recover: Callable[[], _Size] | None) -> _Size:
    message = "Unsupported codec or geometry"
    width, height = codec.width, codec.height
    if source:
        checking("source_geometry", "video")
    if (not width or not height) and recover is not None:
        if source:
            checking("source_size_unavailable", "video")
        w, h = recover()
        require(w > 0 and h > 0, message)
        if source:
            checking("source_geometry", "video")
        require((not width or width == w) and (not height or height == h), message)
        width, height = w, h
    require(_valid_size(width, height), message)
    if not _within_limits(width, height):
        if source:
            checking("source_size_limit", "video")
        raise PyEzvizError(message)
    return width, height


def _streams(
    reader: Any,
    recover: Callable[[], _Size] | None = None,
    expected: VideoCodec | None = None,
    audio_tracks: int = 1,
) -> tuple[Any, Any, _Size]:
    # Only refine the initial source probe. The muxer and the MP4 decoder
    # repeat these checks and must retain their own failure locations.
    progress = _cursor.get()
    source = progress is not None and progress.code == "source_probe"
    if source:
        checking("source_tracks")
    require(
        len(reader.streams) == 1 + audio_tracks
        and len(reader.streams.video) == 1
        and len(reader.streams.audio) == audio_tracks,
        "Expected one audio and one video track" if audio_tracks else "Expected only a video track",
    )
    video = reader.streams.video[0]
    audio = reader.streams.audio[0] if audio_tracks else None
    message = "Unsupported codec or geometry"
    if source:
        checking("source_codec", "video")
    codec = video.codec_context.name
    require(codec in ("hevc", "h264") and (expected is None or codec == expected), message)
    if audio is not None:
        if source:
            checking("source_codec", "audio")
        require(audio.codec_context.name == "aac", message)
    return video, audio, _geometry(video.codec_context, source, recover)


def _source(clear: bytes, time: Timeline) -> _Decoded:
    av: Any = import_module("av")
    checking("source_open")
    # Probe bounded codec parameters before allocating decoded image planes.
    with av.open(BytesIO(clear), format="mpeg", options=_INPUT_OPTIONS) as reader:
        checking("source_probe")
        result = _Decoded.from_probe(
            reader,
            (lambda: _first_picture_size(clear, time, reader.streams.video[0].codec_context.name))
            if clear
            else None,
            time.video_codec if clear else None,
            audio_required=time.audio_required if clear else True,
        )
        checking("source_close")
    checking("source_decode")
    result.audio_format = time.audio_format
    for codec, units in zip((result.video_codec, "aac"), _units(clear, time), strict=True):
        if codec == "aac" and not time.audio_required:
            continue
        track: _Track = "audio" if codec == "aac" else "video"
        # Delayed decoders can consume packets without emitting a frame. Report
        # only output already accepted on this track, never a packet ordinal.
        accepted = result.audio if track == "audio" else result.video
        checking("source_decode_setup", track, len(accepted))
        context = av.CodecContext.create(codec, "r")
        context.thread_count = 1
        context.options = {"err_detect": "explode", **_DECODE_OPTIONS}
        checking("source_decode_unit", track, len(accepted))
        for stamp, _, payload in units:
            packet = av.Packet(payload)
            packet.pts = packet.dts = stamp
            packet.time_base = Fraction(1, CLOCK)
            checking("source_decode_packet", track, len(accepted))
            for frame in context.decode(packet):
                result.accept(frame)
            # Advancing the lazy iterator also assembles the next complete unit.
            checking("source_decode_unit", track, len(accepted))
        checking("source_decode_flush", track, len(accepted))
        for frame in context.decode(None):
            result.accept(frame)
    checking("source_clock")
    require(
        [t * CLOCK for t in result.video] == time.video
        and [t * CLOCK for t in result.audio] == time.audio
        and bool(result.keyframes)
        and result.keyframes[0] == 0,
        "Source frames do not match packet clocks",
    )
    return result


@dataclass(frozen=True, slots=True, repr=False)
class _Source:
    data: bytes
    time: Timeline
    frames: _Decoded


def prepare(data: bytes | _Source, declared: Timeline | None = None) -> _Source:
    """Share one validated source decode across packet copy and output verification."""
    if isinstance(data, _Source):
        return data
    time = timeline(
        [data],
        video_codec=declared.video_codec if declared is not None else None,
        audio_required=declared.audio_required if declared is not None else True,
    )
    return _Source(data, time, _source(data, time))


def _hevc_entry(clear: bytes, time: Timeline) -> str:
    """hvc1 discards in-band parameters. Keep replacements when they occur."""
    initial: dict[int, bytes] = {}
    marker = b"\x00\x00\x01"
    for _, index, unit in _units(clear, time)[0]:
        pos = unit.find(marker)
        while pos != -1:
            start = pos + len(marker)
            pos = unit.find(marker, start)
            end = len(unit) if pos == -1 else pos
            if start + 2 > end:
                continue
            kind = (unit[start] >> 1) & 63
            if kind in (32, 33, 34):
                parameter = unit[start:end].rstrip(b"\x00")
                if index == 0 and kind not in initial:
                    initial[kind] = parameter
                elif initial.get(kind) != parameter:
                    return "hev1"
    return "hvc1"


def _mux(clear: bytes, time: Timeline, source: _Decoded, fd: int, limit: int) -> None:
    av: Any = import_module("av")
    # The generic PS reader supplies codec parameters only. Its packet demuxer
    # can omit otherwise complete vendor PES units; it never owns source frames.
    with av.open(BytesIO(clear), format="mpeg", options=_INPUT_OPTIONS) as reader:
        profile = time.audio_format
        input_video, input_audio, size = _streams(
            reader, lambda: source.size, source.video_codec, int(profile is not None)
        )
        # A flat MP4 with a positive edit shorter than one AAC block can make
        # MOV readers discard the offset from the *last* frame. Delay the
        # fragmented header until both tracks have timestamps in that case.
        short_edit = profile is not None and 0 < time.audio[0] - time.video[0] < profile.step
        options = {
            "movflags": (
                "+empty_moov+delay_moov+frag_keyframe+default_base_moof"
                if short_edit
                else "+faststart"
            ),
            "video_track_timescale": str(CLOCK),
            "movie_timescale": str(CLOCK),
            "use_editlist": "1",
            "avoid_negative_ts": "disabled",
        }
        with av.open(f"/proc/self/fd/{fd}", mode="w", format="mp4", options=options) as writer:
            video = writer.add_stream_from_template(input_video)
            if not video.codec_context.width or not video.codec_context.height:
                video.codec_context.width, video.codec_context.height = size
            video.time_base = Fraction(1, CLOCK)
            video.codec_context.codec_tag = (
                "avc1" if source.video_codec == "h264" else _hevc_entry(clear, time)
            )
            video.metadata.clear()
            audio = None
            if profile is not None:
                audio = writer.add_stream_from_template(input_audio)
                # With a split video start code the PS probe can leave the AAC
                # rate unset. Every ADTS header and decoded frame agreed on it.
                if not audio.codec_context.sample_rate:
                    audio.codec_context.sample_rate = profile.rate
                audio.time_base = Fraction(1, profile.rate)
                if short_edit:
                    # Fragmented output needs the config before its first fragment.
                    audio.codec_context.extradata = profile.config
                audio.metadata.clear()
            origin = time.origin
            keyframes = set(source.keyframes)
            # Both clocks are strictly increasing. A stable merge preserves the
            # video-first tie break without buffering every payload and Packet.
            for stamp, index, payload in merge(*_units(clear, time), key=itemgetter(0)):
                packet = av.Packet(payload[7:] if short_edit and index is None else payload)
                packet.pts = packet.dts = stamp - origin
                packet.time_base = Fraction(1, CLOCK)
                if index is None:
                    if profile is None or audio is None:
                        raise PyEzvizError("Unexpected audio packet")
                    packet.stream = audio
                    packet.duration = round(profile.step)
                else:
                    packet.stream = video
                    packet.duration = (
                        time.video[index + 1] - stamp
                        if index + 1 < len(time.video)
                        else stamp - time.video[index - 1]
                    )
                    packet.is_keyframe = index in keyframes
                writer.mux(packet)
                if os.fstat(fd).st_size >= limit:
                    checking("mp4_size")
                    raise PyEzvizError("Native MP4 size limit")


def remux(clear: bytes | _Source) -> bytes:
    """Copy complete PES access units, without re-encoding or dropping a timestamp."""
    # The length-preserving stream is smaller than the validated input set
    # (no IMKH headers). Never spend unused input quota on container overhead.
    source = prepare(clear)
    limit = min(MAX_MP4, len(source.data) + _MP4_OVERHEAD)
    fd = os.memfd_create("native-mp4")
    try:
        _mux(source.data, source.time, source.frames, fd, limit)
        size = os.fstat(fd).st_size
        if not 0 < size < limit:
            checking("mp4_size")
            raise PyEzvizError("Native MP4 remux failed")
        buf = os.pread(fd, size, 0)
        checking("mp4_index")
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
    pixel_work: int = 0
    probed_size: tuple[int, int] | None = None
    video_codec: VideoCodec | None = None
    audio_format: AudioFormat | None = None

    @classmethod
    def from_probe(
        cls,
        reader: Any,
        recover: Callable[[], _Size] | None = None,
        expected: VideoCodec | None = None,
        *,
        audio_required: bool = True,
    ) -> _Decoded:
        video, _, size = _streams(reader, recover, expected, int(audio_required))
        return cls(probed_size=size, video_codec=video.codec_context.name)

    def accept(self, frame: Any) -> None:
        pts = frame.pts
        if pts is None or frame.is_corrupt:
            checking("frame_timing", "audio" if hasattr(frame, "samples") else "video")
            raise PyEzvizError("Missing time or corrupt frame")
        stamp = Fraction(pts) * frame.time_base
        if hasattr(frame, "samples"):
            if not (
                self.audio_format is not None
                and len(self.audio) < MAX_FRAMES
                and frame.sample_rate == self.audio_format.rate
                and frame.samples == BLOCK
                and len(frame.layout.channels) == len(frame.planes) == self.audio_format.channels
                and frame.format.name == "fltp"
            ):
                checking("audio_format", "audio", len(self.audio))
                raise PyEzvizError("Unexpected decoded AAC format")
            self.audio.append(stamp)
            for channel in frame.planes:
                self.samples.update(memoryview(channel)[: BLOCK * 4])
            return
        size = frame.width, frame.height
        fmt = getattr(frame, "format", None)
        if not (
            len(self.video) < MAX_FRAMES
            and _valid_size(*size)
            and _within_limits(*size)
            and (not self.video or size == self.size)
            and fmt is not None
            and fmt.name in {"yuv420p", "yuvj420p"}
        ):
            checking("video_format", "video", len(self.video))
            raise PyEzvizError("Unexpected video format")
        pixels = size[0] * size[1]
        limit = MAX_PIXEL_WORK
        if self.probed_size == size and pixels > _LARGE_FRAME_PIXELS:
            limit = min(_TARGET_FRAMES * pixels, _MAX_VERIFIED_WORK)
        if self.pixel_work + pixels > limit:
            checking("pixel_work_limit", "video", len(self.video), size)
            raise PyEzvizError("Decoded video pixel-work limit exceeded")
        self.pixel_work += pixels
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

    with av.open(BytesIO(data), format=fmt, options=_INPUT_OPTIONS) as reader:
        video_only = len(reader.streams) == len(reader.streams.video) == 1
        result = _Decoded.from_probe(reader, audio_required=not video_only)
        if reader.streams.audio:
            audio = reader.streams.audio[0].codec_context
            require(
                audio.sample_rate in IDMX_AAC_SAMPLE_RATES and audio.channels in (1, 2),
                "Unsupported MP4 audio",
            )
            result.audio_format = AudioFormat(audio.sample_rate, audio.channels)
        for stream in reader.streams:
            stream.codec_context.thread_count = 1
            stream.codec_context.options = {"err_detect": "explode", **_DECODE_OPTIONS}
        for frame in reader.decode():
            result.accept(frame)
    return result


def verify(clear: bytes | _Source, mp4: bytes, time: Timeline) -> tuple[int, int]:
    source = prepare(clear)
    checking("source_clock")
    # The decoded units already match the clear PES clocks. Check those clocks
    # against the original per-part timeline before comparing the decoded MP4.
    require(
        source.time.video == time.video
        and source.time.audio == time.audio
        and source.time.audio_format == time.audio_format,
        "Source frames do not match packet clocks",
    )
    src = source.frames
    checking("mp4_decode")
    out = _decode(mp4, "mp4")
    checking("mp4_media")
    require(
        src.audio_format == out.audio_format
        and len(src.audio) == len(out.audio)
        and len(src.video) == len(out.video)
        and src.keyframes == out.keyframes
        and src.video_codec == out.video_codec
        and src.size == out.size
        and src.pixels.digest() == out.pixels.digest()
        and src.samples.digest() == out.samples.digest(),
        "MP4 decoded media differs from source",
    )
    checking("mp4_clock")
    offset = out.video[0] - src.video[0]
    require(
        all(b - a == offset for a, b in zip(src.video, out.video, strict=True))
        and (
            src.audio_format is None
            or all(
                abs((b - a) - offset) * src.audio_format.rate <= 1
                for a, b in zip(src.audio, out.audio, strict=True)
            )
        ),
        "MP4 altered the source timeline",
    )
    return src.size
