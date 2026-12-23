"""Synthetic AVC and HEVC recording sets. No camera or saved video required."""

# ruff: noqa: SLF001 -- synthetic recording and timing helpers
from __future__ import annotations

from contextlib import nullcontext
import re
import struct
import subprocess
import sys

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import _native_av as native, native_recording as recorder
from pyezvizapi.streaming.media.rtp_timing import _program_stream_map
from tests.streaming import test_native_recording as fixture
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)
from tests.streaming.test_native_recording_aac_timing import retime
from tests.streaming.test_native_recording_boundaries import split
from tests.streaming.test_native_recording_headers import replace_video
from tests.streaming.test_native_recording_uhd import _stream

_ENCODER = b"libx264 "
pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


def tagged(parts, code):
    return [part[:10] + struct.pack("<H", code) + part[12:] for part in parts]


def avc_parts(movie, size=(320, 240), *, aud=False):
    if (
        _ENCODER
        not in subprocess.run(
            ["ffmpeg", "-encoders"], capture_output=True, check=True, timeout=10
        ).stdout
    ):
        pytest.skip("Generating AVC fixtures requires libx264")
    width, height = size
    raw = fixture._generate(
        f"testsrc2=size={width}x{height}:rate=10:duration=4",
        "-c:v",
        "libx264",
        "-preset",
        "ultrafast",
        "-tune",
        "zerolatency",
        "-bf",
        "0",
        "-g",
        "15",
        "-x264-params",
        "aud=1:repeat-headers=1:scenecut=0",
        "-f",
        "h264",
    )
    clear: list[bytes] = []
    encoded: list[bytes] = []
    for unit in re.split(rb"\x00\x00\x00?\x01", raw)[1:]:
        kind = unit[0] & 31
        if kind == 9:
            clear.append(b"")
            encoded.append(b"")
        if kind in {1, 5, 7, 8} or aud:
            clear[-1] += fixture._START + unit
            encoded[-1] += fixture._START + unit[:1] + fixture._fixture_blocks(unit[1:])
    assert len(encoded) == 40
    units = iter(encoded)
    parts = []
    for part in tagged(movie, 1):
        body = b"".join(
            _program_stream_map("h264", audio=True) if p[3] == 0xBC else replace_video(p, units)
            for p in split(part[40:])
        )
        parts.append(part[:40] + body)
    assert next(units, None) is None
    return parts, clear


@pytest.fixture(scope="module")
def avc(movie):
    return avc_parts(movie)[0]


@pytest.mark.parametrize("code", [1, 0x100])
@pytest.mark.parametrize("delay", [-31, 0, 31, 64, 83])
def test_avc_and_aac_preserve_source_clocks(avc, tmp_path, code, delay):
    backend = pytest.importorskip("av")
    tmp_path.chmod(0o700)
    folder, dest = tmp_path / "source", tmp_path / "ready.mp4"
    fixture._save(folder, tagged(retime(avc, delay * 90, 28800), code))
    counts = recorder.inspect_native_recording(folder)
    assert counts.verified_video_codec is None and counts.verified_size is None
    assert counts.video_points == 40 and counts.audio_blocks == 55
    report = recorder.record_native_clip(folder, media_key=fixture._KEY, destination=dest)
    assert report.verified_video_codec == "h264" and report.verified_size == (320, 240)
    assert report.audio_gaps_seconds == (0.32,)
    assert report.audio_offset_seconds == pytest.approx(delay / 1000)
    with backend.open(str(dest)) as mp4:
        codec = mp4.streams.video[0].codec_context
        assert (codec.name, codec.codec_tag) == ("h264", "avc1")
        assert mp4.streams.audio[0].codec_context.name == "aac"
        frames = list(mp4.decode())
    assert len(frames) == 95
    assert sum(hasattr(f, "samples") for f in frames) == 55


def test_avc_short_probe_uses_avc_parameters(tmp_path, avc, monkeypatch):
    backend = pytest.importorskip("av")
    original = backend.open

    def short(*args, **kwargs):
        if kwargs.get("format") == "mpeg":
            kwargs["options"] = {**kwargs["options"], "probesize": "32"}
        return original(*args, **kwargs)

    monkeypatch.setattr(backend, "open", short)
    source = tmp_path / "source"
    fixture._save(source, avc)
    info = recorder.record_native_clip(source, media_key=fixture._KEY)
    assert info.verified_size == (320, 240) and info.verified_video_codec == "h264"


@pytest.mark.parametrize("aud", [False, True])
def test_avc_repeated_parameters_and_large_pictures(movie, tmp_path, aud):
    parts, pictures = avc_parts(movie, (640, 360), aud=aud)
    folder = tmp_path / "source"
    fixture._save(folder, parts)
    raw, time = recorder._load(folder, recorder._MediaProgress(), recorder.DEFAULT_MAX_SET_BYTES)
    clear = native.clear_stream(b"".join(raw), time, fixture._KEY)
    assert len(pictures[0]) > 3000 and len(time.video_payloads[0]) > 1
    assert [unit for _, _, unit in native._units(clear, time)[0]] == pictures
    info = recorder.record_native_clip(folder, media_key=fixture._KEY)
    assert info.verified_size == (640, 360) and info.video_points == 40


@pytest.mark.parametrize(
    "fault", ["avc_label", "hevc_label", "mixed", "unknown", "alias_change", "map", "wrong_key"]
)
def test_inconsistent_recording_never_publishes(tmp_path, movie, avc, fault):
    parts = avc
    key = fixture._KEY
    if fault == "avc_label":
        parts = tagged(movie, 1)
    elif fault == "hevc_label":
        parts = tagged(avc, 5)
    elif fault == "mixed":
        parts = [avc[0], movie[1]]
    elif fault == "unknown":
        parts = tagged(avc, 3)
    elif fault == "alias_change":
        parts = [avc[0], tagged(avc, 0x100)[1]]
    elif fault == "map":
        parts = [
            avc[0],
            avc[1].replace(
                _program_stream_map("h264", audio=True), _program_stream_map("hevc", audio=True), 1
            ),
        ]
        assert parts != avc
    else:
        key = bytes(reversed(key))
    tmp_path.chmod(0o700)
    folder, dest = tmp_path / "source", tmp_path / "wrong.mp4"
    fixture._save(folder, parts)
    with pytest.raises(PyEzvizError):
        recorder.record_native_clip(folder, media_key=key, destination=dest)
    assert not dest.exists()


def test_output_codec_must_match_input(movie, tmp_path, monkeypatch):
    source = tmp_path / "source"
    fixture._save(source, movie)
    decode = native._decode

    def mismatched(data, fmt):
        out = decode(data, fmt)
        out.video_codec = "h264"
        return out

    monkeypatch.setattr(native, "_decode", mismatched)
    with pytest.raises(PyEzvizError, match="MP4 decoded media differs"):
        recorder.record_native_clip(source, media_key=fixture._KEY)


def test_map_conflict_has_a_location_without_a_key(avc, tmp_path):
    parts = [
        avc[0],
        avc[1].replace(
            _program_stream_map("h264", audio=True), _program_stream_map("hevc", audio=True), 1
        ),
    ]
    source = tmp_path / "event"
    fixture._save(source, parts)
    progress = recorder._MediaProgress()
    with pytest.raises(PyEzvizError, match="changed media format"):
        recorder._load(source, progress, recorder.DEFAULT_MAX_SET_BYTES)
    assert progress.stage == "timeline"
    assert progress.timeline == native.TimelineProgress("video_codec", 2, 2, "video")


@pytest.mark.parametrize("index", [8, 10, 14, 18])
def test_bad_descriptor_extents_are_not_parsed_as_video(avc, tmp_path, index):
    original = _program_stream_map("h264", audio=True)
    damaged = original[:index] + b"\xff\xff" + original[index + 2 :]
    source = tmp_path / "event"
    fixture._save(source, [avc[0].replace(original, damaged, 1), avc[1]])
    with pytest.raises(PyEzvizError, match="program stream map"):
        recorder.inspect_native_recording(source)


def test_one_initial_map_is_enough(avc, tmp_path):
    original = _program_stream_map("h264", audio=True)
    source = tmp_path / "event"
    fixture._save(source, [avc[0], avc[1].replace(original, b"")])
    info = recorder.record_native_clip(source, media_key=fixture._KEY)
    assert info.verified_video_codec == "h264"
    assert (info.video_points, info.audio_blocks) == (40, 55)


def test_codec_probe_cannot_override_the_declared_format(avc, tmp_path, monkeypatch):
    backend = pytest.importorskip("av")
    real = backend.open

    def disagree(file, *args, **kwargs):
        if kwargs.get("format") == "mpeg":
            return nullcontext(_stream(320, 240))
        return real(file, *args, **kwargs)

    source = tmp_path / "event"
    fixture._save(source, avc)
    progress = recorder._MediaProgress()
    monkeypatch.setattr(backend, "open", disagree)
    with pytest.raises(PyEzvizError, match="Unsupported codec"):
        recorder._verified_mp4(source, fixture._KEY, recorder.DEFAULT_MAX_SET_BYTES, progress)
    assert progress.conversion == native.ConversionProgress("source_codec", "video")


def test_avc_respects_decode_work_budget(avc, tmp_path, monkeypatch):
    source = tmp_path / "event"
    fixture._save(source, avc)
    progress = recorder._MediaProgress()
    monkeypatch.setattr(native, "MAX_PIXEL_WORK", 39 * 320 * 240)
    with pytest.raises(PyEzvizError, match="pixel-work"):
        recorder._verified_mp4(source, fixture._KEY, recorder.DEFAULT_MAX_SET_BYTES, progress)
    assert progress.conversion == native.ConversionProgress(
        "pixel_work_limit", "video", 39, (320, 240)
    )
