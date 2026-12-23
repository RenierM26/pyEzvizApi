"""Native HEVC dimensions follow the media, not a camera or orientation."""

# ruff: noqa: SLF001 -- synthetic stream metadata and recorder limits.
from __future__ import annotations

from contextlib import contextmanager
import sys

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import _native_av as native, native_recording as recording
from tests.streaming import test_native_recording as fixture
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)
from tests.streaming.test_native_recording_boundaries import frame
from tests.streaming.test_native_recording_uhd import _stream

_LINUX = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


@pytest.mark.parametrize(
    ("width", "height", "frames"),
    [
        (2160, 3840, 900),
        (5120, 1620, 900),
        (2880, 2880, 900),
        (3200, 2400, 900),
        (1440, 2560, 1800),
        (4096, 2160, 843),
        (4000, 3000, 622),
    ],
)
def test_work_tracks_pixels_not_a_profile(width, height, frames):
    decoded = native._Decoded.from_probe(_stream(width, height))
    for index in range(frames):
        decoded.accept(frame(width, height, index))
    with pytest.raises(PyEzvizError, match="pixel-work"):
        decoded.accept(frame(width, height, frames))
    assert decoded.pixel_work == frames * width * height


@pytest.mark.parametrize(("width", "height"), [(6000, 4000), (4000, 6000), (65536, 64)])
def test_excessive_frame_refused_before_decode_and_on_output(width, height):
    with native.conversion_checks(native.ConversionProgress()) as check:
        native.checking("source_probe")
        with pytest.raises(PyEzvizError):
            native._Decoded.from_probe(_stream(width, height))
        assert check.code == "source_size_limit" and check.video_size is None
    data = native._Decoded.from_probe(_stream(160, 128))
    with pytest.raises(PyEzvizError, match="video format"):
        data.accept(frame(width, height))
    assert not data.video and not data.pixel_work


def test_rotation_within_one_track_is_not_a_matching_frame():
    data = native._Decoded.from_probe(_stream(1080, 2880))
    data.accept(frame(1080, 2880))
    with pytest.raises(PyEzvizError, match="video format"):
        data.accept(frame(2880, 1080, 1))
    assert data.size == (1080, 2880) and len(data.video) == 1


def _hide_dimensions(monkeypatch, size, *, output=False):
    backend = pytest.importorskip("av")
    original = backend.open
    reads: list[str] = []

    @contextmanager
    def open_media(*args, **kwargs):
        with original(*args, **kwargs) as reader:
            fmt = kwargs.get("format")
            if kwargs.get("mode") != "w" and fmt == ("mp4" if output else "mpeg"):
                video = reader.streams.video[0].codec_context
                video.width, video.height = size
                reads.append(fmt)
            yield reader

    monkeypatch.setattr(backend, "open", open_media)
    return reads


@_LINUX
@pytest.mark.parametrize("missing", [(0, 0), (160, 0), (0, 128)])
def test_first_picture_supplies_missing_dimensions(monkeypatch, movie, tmp_path, missing):
    source = tmp_path / "input"
    fixture._save(source, movie)
    expected = recording._verified_mp4(source, fixture._KEY, recording.DEFAULT_MAX_SET_BYTES)
    reads = _hide_dimensions(monkeypatch, missing)
    actual = recording._verified_mp4(source, fixture._KEY, recording.DEFAULT_MAX_SET_BYTES)
    assert reads == ["mpeg", "mpeg"]
    assert actual == expected and actual[0].verified_size == (160, 128)


@_LINUX
@pytest.mark.parametrize("output", [True, False])
def test_no_guessing_or_unverified_publication(monkeypatch, movie, tmp_path, output):
    source = tmp_path / "input"
    fixture._save(source, movie)
    target = tmp_path / "invalid.mp4"
    # A conflicting known axis must not be replaced. The finished MP4 must
    # stand on its own, even if the source had all necessary parameters.
    _hide_dimensions(monkeypatch, (0, 0) if output else (0, 240), output=output)
    with pytest.raises(PyEzvizError):
        recording.record_native_clip(source, media_key=fixture._KEY, destination=target)
    assert not target.exists()


@_LINUX
@pytest.mark.parametrize("size", [(480, 2178), (4096, 256), (2416, 2416)])
def test_generated_nonstandard_aspects(monkeypatch, media_support, tmp_path, size):
    generate = fixture._generate
    width, height = size

    def resized(spec, *args):
        if spec.startswith("testsrc2="):
            spec = f"color=c=gray:size={width}x{height}:rate=10:duration=4"
        return generate(spec, *args)

    monkeypatch.setattr(fixture, "_generate", resized)
    source = tmp_path / "input"
    fixture._save(source, fixture._movie())
    result = recording.record_native_clip(source, media_key=fixture._KEY)
    assert result.verified_size == size
    assert (result.video_points, result.audio_blocks) == (40, 55)


@pytest.mark.parametrize(
    ("parsed", "code"),
    [
        ((0, 0), "source_size_unavailable"),
        ((160, 240), "source_geometry"),
        ((16384, 128), "source_size_limit"),
    ],
)
def test_recovery_still_checks_the_first_picture(parsed, code):
    with native.conversion_checks(native.ConversionProgress()) as check:
        native.checking("source_probe")
        with pytest.raises(PyEzvizError):
            native._Decoded.from_probe(_stream(0, 128), lambda: parsed)
        assert check == native.ConversionProgress(code, "video")


@_LINUX
def test_missing_probe_and_no_picture_parameters(monkeypatch, movie):
    _hide_dimensions(monkeypatch, (0, 0))
    parts = [part[40:] for part in movie]
    time = native.timeline(parts)
    clear = bytearray(native.clear_stream(b"".join(parts), time, fixture._KEY))
    # Leave later keyframes intact. Never skip a damaged first picture to
    # discover parameters from a different point in the recording.
    for start, end in time.video_payloads[0]:
        clear[start:end] = bytes(end - start)
    with native.conversion_checks(native.ConversionProgress()) as check:
        with pytest.raises(PyEzvizError):
            native.prepare(bytes(clear))
        assert check == native.ConversionProgress("source_size_unavailable", "video")


@_LINUX
def test_short_program_stream_probe_still_verifies_with_real_codec(monkeypatch, movie, tmp_path):
    backend = pytest.importorskip("av")
    original = backend.open

    def short_probe(*args, **kwargs):
        # Force a short demuxer probe, not a simulated width or height.
        if kwargs.get("format") == "mpeg":
            kwargs["options"] = {**kwargs["options"], "probesize": "32"}
        return original(*args, **kwargs)

    monkeypatch.setattr(backend, "open", short_probe)
    source = tmp_path / "input"
    fixture._save(source, movie)
    result = recording.record_native_clip(source, media_key=fixture._KEY)
    assert result.verified_size == (160, 128) and result.video_points == 40
