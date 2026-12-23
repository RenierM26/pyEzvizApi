"""Native 4K work allowance: both decodes must have matching stream evidence."""

# ruff: noqa: SLF001 -- exercise work accounting without allocating 4K buffers.
from fractions import Fraction
from types import SimpleNamespace

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import _native_av as av


def _stream(width, height):
    video = SimpleNamespace(name="hevc", width=width, height=height)
    audio = SimpleNamespace(name="aac")

    class Streams(list):
        video: list[SimpleNamespace]
        audio: list[SimpleNamespace]

    streams = Streams()
    streams.video = [SimpleNamespace(codec_context=video)]
    streams.audio = [SimpleNamespace(codec_context=audio)]
    streams.extend(streams.video + streams.audio)
    return SimpleNamespace(streams=streams)


@pytest.mark.parametrize(
    ("declared", "actual", "count"),
    [
        ((3840, 2160), (3840, 2160), 900),
        ((1920, 1080), (3840, 2160), 800),
        ((3840, 2160), (2560, 1440), 1800),
        ((2560, 1440), (2560, 1440), 1800),
        ((1920, 1080), (1920, 1080), 3200),
    ],
)
def test_profile_specific_work_bound(declared, actual, count):
    data = av._Decoded.from_probe(_stream(*declared))
    frame = SimpleNamespace(
        pts=0,
        time_base=Fraction(1, 15),
        is_corrupt=False,
        width=actual[0],
        height=actual[1],
        format=SimpleNamespace(name="yuv420p"),
        key_frame=True,
        planes=(),
    )
    with av.conversion_checks(av.ConversionProgress()) as progress:
        for i in range(count):
            frame.pts = i
            data.accept(frame)
        assert data.pixel_work == count * actual[0] * actual[1]
        frame.pts = count
        with pytest.raises(PyEzvizError, match="video format" if count == 3200 else "pixel-work"):
            data.accept(frame)
        assert len(data.video) == progress.accepted_frames == count
        assert progress.code == ("video_format" if count == 3200 else "pixel_work_limit")
        assert progress.video_size == (None if count == 3200 else actual)
        assert data.pixel_work == count * actual[0] * actual[1]


def test_uhd_still_requires_a_fixed_decoded_size():
    data = av._Decoded.from_probe(_stream(3840, 2160))
    frame = SimpleNamespace(
        pts=0,
        time_base=Fraction(1, 15),
        is_corrupt=False,
        width=3840,
        height=2160,
        format=SimpleNamespace(name="yuv420p"),
        key_frame=True,
        planes=(),
    )
    data.accept(frame)
    frame.pts, frame.width = 1, 1920
    with pytest.raises(PyEzvizError, match="Unexpected video format"):
        data.accept(frame)
    assert len(data.video) == 1
