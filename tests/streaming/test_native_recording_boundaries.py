"""Generated protocol boundaries and bounded 4K decoding; no device fixtures."""

# ruff: noqa: SLF001 -- exercise internal decoder budgets and synthetic media helpers

from fractions import Fraction
from types import SimpleNamespace

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import _native_av as native
from pyezvizapi.streaming.media.mpegps import _mpeg_ps_packet_end
from pyezvizapi.streaming.native_recording import record_native_clip
from tests.streaming import test_native_recording as fixture
from tests.streaming.test_native_recording import packets as packets  # noqa: PLC0414 -- fixture export


def split(data):
    items = []
    at = 0
    while at < len(data):
        end = _mpeg_ps_packet_end(data, at)
        assert end is not None and end > at
        items.append(data[at:end])
        at = end
    return items


@pytest.mark.parametrize("sid", [0xC0, 0xE0])
def test_later_part_can_begin_on_a_complete_supported_pes(packets, sid):
    original = [p[40:] for p in packets]
    sections = split(original[1])
    first = next(p for p in sections if p[3] == sid)
    later = first + b"".join(p for p in sections if p is not first)
    expected = native.timeline(original)
    actual = native.timeline([original[0], later])
    assert actual.video == expected.video and actual.audio == expected.audio
    assert len(actual.payloads) == len(expected.payloads)


@pytest.mark.parametrize("sid", [0xC0, 0xE0])
def test_first_part_still_requires_a_program_stream_pack(packets, sid):
    sections = split(packets[0][40:])
    first = next(p for p in sections if p[3] == sid)
    with pytest.raises(PyEzvizError, match="Missing MPEG"):
        native.timeline([first + b"".join(p for p in sections if p is not first)])


@pytest.mark.parametrize("bad", [b"garbage", b"\0\0\1\xc1", b"\0\0\1\xc0\0\xffbroken"])
def test_bad_or_incomplete_later_boundary_is_not_resynchronized(packets, bad):
    with pytest.raises(PyEzvizError):
        native.timeline([packets[0][40:], bad])


def test_audio_only_later_part_remains_invalid(packets):
    audio = next(p for p in split(packets[1][40:]) if p[3] == 0xC0)
    with pytest.raises(PyEzvizError, match="Part lacks"):
        native.timeline([packets[0][40:], audio])


def frame(width, height, pts=0):
    return SimpleNamespace(
        width=width,
        height=height,
        pts=pts,
        time_base=Fraction(1, 90000),
        is_corrupt=False,
        format=SimpleNamespace(name="yuv420p"),
        key_frame=True,
        planes=[],
    )


@pytest.mark.parametrize("width,height", [(1920, 1080), (3840, 2160), (2560, 1440)])
def test_evidenced_geometry_stays_bounded(width, height):
    result = native._Decoded()
    result.accept(frame(width, height))
    assert result.size == (width, height) and result.pixel_work == width * height


@pytest.mark.parametrize("width,height", [(3841, 2160), (3840, 2161), (0, 1080), (1920, 0)])
def test_oversized_or_empty_geometry_remains_invalid(width, height):
    with pytest.raises(PyEzvizError, match="Unexpected video"):
        native._Decoded().accept(frame(width, height))


def test_4k_uses_the_same_aggregate_pixel_work_budget():
    result = native._Decoded()
    result.pixel_work = native.MAX_PIXEL_WORK - 3840 * 2160
    result.accept(frame(3840, 2160))
    assert result.pixel_work == native.MAX_PIXEL_WORK
    with pytest.raises(PyEzvizError, match="pixel-work"):
        result.accept(frame(3840, 2160, 1))


def test_original_1080p_frame_limit_is_preserved():
    result = native._Decoded()
    for i in range(native.MAX_FRAMES):
        result.accept(frame(1920, 1080, i))
    assert result.pixel_work == native.MAX_PIXEL_WORK
    with pytest.raises(PyEzvizError):
        result.accept(frame(1920, 1080, native.MAX_FRAMES))


def test_generated_4k_audio_first_part_has_exact_verified_playback(monkeypatch, tmp_path):

    original = fixture._generate

    def generated(spec, *args):
        if spec.startswith("testsrc2="):
            spec = "color=c=gray:size=3840x2160:rate=10:duration=4"
        return original(spec, *args)

    monkeypatch.setattr(fixture, "_generate", generated)
    data = fixture._movie()
    sections = split(data[1][40:])
    audio = next(p for p in sections if p[3] == 0xC0)
    data[1] = data[1][:40] + audio + b"".join(p for p in sections if p is not audio)
    source = tmp_path / "generated"
    fixture._save(source, data)
    report = record_native_clip(source, media_key=fixture._KEY)
    assert report.verified_size == (3840, 2160)
    assert report.video_points == 40 and report.audio_blocks == 55
