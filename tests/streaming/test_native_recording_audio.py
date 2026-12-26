"""Generated audio profiles; missing declared audio must never silently become video-only."""

# ruff: noqa: SLF001 -- generated PES and playback fixtures
from __future__ import annotations

from fractions import Fraction
import struct
import sys

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import _native_av as native, native_recording as recorder
from pyezvizapi.streaming._native_parts import VideoCodec
from pyezvizapi.streaming.media.rtp import IDMX_AAC_SAMPLE_RATES
from pyezvizapi.streaming.media.rtp_timing import _pack_header, _pes, _program_stream_map
from tests.streaming import test_native_recording as f
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
    packets as packets,  # noqa: PLC0414
)
from tests.streaming.test_native_recording_boundaries import split
from tests.streaming.test_native_recording_codecs import avc as avc  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


def header(part, codec=0, channels=0, rate=0):
    return part[:12] + struct.pack("<HBBII", codec, channels, 0, rate, 0) + part[24:]


def profile(video, rate=0, channels=0, delay=0, gap=0):
    """Keep the generated video units, building independent audio and container clocks."""
    codec: VideoCodec = "hevc" if video[0][10] == 5 else "h264"
    # Untimed E0 packets extend the preceding picture, not its PTS.
    pictures: list[bytes] = []
    for part in video:
        for packet in split(part[40:]):
            if packet[3] == 0xE0:
                if packet[7] & 0x80:
                    pictures.append(packet)
                else:
                    pictures[-1] += packet
    packets = [(i * 9000, p) for i, p in enumerate(pictures)]
    assert len(packets) == 40
    payloads = []
    if rate:
        tone = "sin(440*2*PI*t)" if channels == 1 else "sin(440*2*PI*t)|sin(660*2*PI*t)"
        data = f._generate(
            f"aevalsrc={tone}:s={rate}:d=4", "-c:a", "aac", "-b:a", "32k", "-f", "adts"
        )
        for i in range(rate * 36 // 10240):
            n = ((data[3] & 3) << 11) | (data[4] << 3) | (data[5] >> 5)
            unit, data = data[:n], data[n:]
            assert len(unit) == n > 7
            payloads.append(unit[7:])
            stamp = delay + round(Fraction(i * 1024 * 90000, rate)) + (gap if i >= 10 else 0)
            packets.append(
                (stamp, _pes(90000 + stamp, 0xC0, unit[:7] + f._fixture_blocks(unit[7:])))
            )
    parts = []
    for start, end in ((-90000, 180000), (180000, 450000)):
        part = bytearray(header(video[0][:40], 0x2001 if rate else 0, channels, rate))
        for ts, p in sorted(packets):
            if start <= ts < end:
                first = len(part) == 40
                part.extend(_pack_header(ts + 81000))
                if first:
                    part.extend(_program_stream_map(codec, audio=bool(rate)))
                part.extend(p)
        parts.append(bytes(part))
    return parts, payloads


@pytest.mark.parametrize("rate", IDMX_AAC_SAMPLE_RATES)
@pytest.mark.parametrize("channels", [1, 2])
def test_aac_rate_and_channels(movie, tmp_path, rate, channels):
    backend = pytest.importorskip("av")
    tmp_path.chmod(0o700)
    folder, dest = tmp_path / "source", tmp_path / "result.mp4"
    parts, expected = profile(movie, rate, channels, delay=450, gap=9000)
    f._save(folder, parts)
    inspected = recorder.inspect_native_recording(folder)
    assert inspected.audio_blocks == len(expected)
    expected_delay = 450 / 90000
    assert inspected.audio_offset_seconds == expected_delay
    assert inspected.audio_gaps_seconds == pytest.approx((0.1,), abs=1 / 90000)
    assert inspected.verified_audio_sample_rate is inspected.verified_audio_channels is None
    info = recorder.record_native_clip(folder, media_key=f._KEY, destination=dest)
    assert (info.verified_audio_sample_rate, info.verified_audio_channels) == (rate, channels)
    with backend.open(str(dest)) as r:
        assert len(r.streams) == 2 and r.streams.audio[0].codec_context.name == "aac"
        assert [bytes(p) for p in r.demux(audio=0) if p.size] == expected
    with backend.open(str(dest)) as r:
        frames = list(r.decode(audio=0))
        assert len(frames) == len(expected)
        for frame in frames:
            assert (frame.sample_rate, len(frame.layout.channels), frame.samples) == (
                rate,
                channels,
                1024,
            )


@pytest.mark.parametrize("use_avc", [False, True])
def test_explicit_video_only(movie, tmp_path, request, use_avc):
    backend = pytest.importorskip("av")
    tmp_path.chmod(0o700)
    folder, dest = tmp_path / "source", tmp_path / "result.mp4"
    parts, _ = profile(request.getfixturevalue("avc") if use_avc else movie)
    f._save(folder, parts)
    for info in [
        recorder.inspect_native_recording(folder),
        recorder.record_native_clip(folder, media_key=f._KEY, destination=dest),
    ]:
        assert (info.video_points, info.audio_blocks) == (40, 0)
        assert info.audio_offset_seconds is None and info.audio_gaps_seconds == ()
        assert info.verified_audio_sample_rate is info.verified_audio_channels is None
    with backend.open(str(dest)) as r:
        assert len(r.streams) == 1 and not r.streams.audio
        assert r.streams.video[0].codec_context.name == ("h264" if use_avc else "hevc")
        assert sum(1 for _ in r.decode()) == 40


@pytest.mark.parametrize("delay", [-2790, 0, 900, 7500])
def test_avc_with_aac_uses_adts_when_hints_missing(avc, tmp_path, delay):
    parts, payloads = profile(avc, 44100, 2, delay)
    folder = tmp_path / "source"
    f._save(folder, [header(p, 0x2001) for p in parts])
    info = recorder.record_native_clip(folder, media_key=f._KEY)
    assert info.verified_video_codec == "h264"
    assert (info.verified_audio_sample_rate, info.verified_audio_channels) == (44100, 2)
    assert info.audio_blocks == len(payloads) and info.audio_gaps_seconds == ()
    assert info.audio_offset_seconds == delay / 90000


@pytest.mark.parametrize(
    "fault",
    [
        "lost",
        "hidden",
        "map",
        "unsupported",
        "rate",
        "channels",
        "switched",
        "unknown",
        "stray",
        "map_kind",
        "mixed",
    ],
)
def test_conflicting_audio_never_publishes(movie, tmp_path, fault):
    tmp_path.chmod(0o700)
    folder, dest = tmp_path / "source", tmp_path / "bad.mp4"
    silent, _ = profile(movie)
    has_audio = _program_stream_map("hevc", audio=True)
    none = _program_stream_map("hevc", audio=False)
    if fault == "lost":
        parts = [header(p, 0x2001, 1, 16000) for p in silent]
    elif fault == "hidden":
        parts = [header(p).replace(has_audio, none) for p in movie]
    elif fault == "map":
        parts = [p.replace(none, has_audio) for p in silent]
    elif fault == "unsupported":
        parts = [header(p, 0x7110, 1, 8000) for p in movie]
    elif fault == "rate":
        parts = [header(p, 0x2001, 1, 8000) for p in movie]
    elif fault == "channels":
        parts = [header(p, 0x2001, 2, 16000) for p in movie]
    elif fault == "switched":
        parts = [movie[0], silent[1]]
    elif fault == "unknown":
        parts = [header(p, 0xFFFF) for p in silent]
    elif fault == "stray":
        parts = [header(p, 0, 1, 16000) for p in silent]
    elif fault == "map_kind":
        parts = [p.replace(has_audio, has_audio.replace(b"\x0f\xc0", b"\x03\xc0")) for p in movie]
    else:
        different, _ = profile(movie, 48000, 2)
        parts = [header(movie[0], 0x2001), header(different[1], 0x2001)]
    f._save(folder, parts)
    with pytest.raises(PyEzvizError):
        recorder.inspect_native_recording(folder)
    with pytest.raises(PyEzvizError):
        recorder.record_native_clip(folder, media_key=f._KEY, destination=dest)
    assert not dest.exists()


@pytest.mark.parametrize("byte,mask", [(2, 0x40), (2, 0x1C), (3, 0x40), (3, 0x80), (6, 1)])
def test_unsupported_adts_is_not_optional(packets, tmp_path, byte, mask):
    first = bytearray(packets[0])
    at = first.index(b"\0\0\1\xc0") + 14
    first[at + byte] ^= mask
    source = tmp_path / "source"
    f._save(source, [bytes(first), packets[1]])
    with pytest.raises(PyEzvizError, match="Unsupported ADTS"):
        recorder.inspect_native_recording(source)


def test_second_stereo_plane_is_verified(movie, tmp_path, monkeypatch):
    source, dest = tmp_path / "source", tmp_path / "bad.mp4"
    tmp_path.chmod(0o700)
    parts, _ = profile(movie, 48000, 2)
    f._save(source, parts)
    original = native._Decoded.accept
    count = 0

    def alter_output(self, frame):
        nonlocal count
        if hasattr(frame, "samples"):
            count += 1
            if count == len(expected) + 1:
                channel = memoryview(frame.planes[1])
                channel[0] ^= 1
        original(self, frame)

    expected = native.timeline([p[40:] for p in parts]).audio
    monkeypatch.setattr(native._Decoded, "accept", alter_output)
    with pytest.raises(PyEzvizError, match="MP4 decoded media differs"):
        recorder.record_native_clip(source, media_key=f._KEY, destination=dest)
    assert count == 2 * len(expected) and not dest.exists()


@pytest.mark.parametrize("kind", ["silent", "stereo"])
def test_video_only_and_stereo_enforce_output_tracks(movie, tmp_path, monkeypatch, kind):
    tmp_path.chmod(0o700)
    source, dest = tmp_path / "source", tmp_path / "bad.mp4"
    parts, _ = profile(movie) if kind == "silent" else profile(movie, 48000, 2)
    f._save(source, parts)
    decode = native._decode

    def changed_layout(data, fmt):
        result = decode(data, fmt)
        result.audio_format = native.AudioFormat(48000, 1)
        return result

    monkeypatch.setattr(native, "_decode", changed_layout)
    with pytest.raises(PyEzvizError, match="MP4 decoded media differs"):
        recorder.record_native_clip(source, media_key=f._KEY, destination=dest)
    assert not dest.exists()
