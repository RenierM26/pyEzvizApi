"""Preserve replacement parameter sets without changing ordinary native HEVC files."""

# ruff: noqa: SLF001

from __future__ import annotations

from io import BytesIO
import re
import sys

import pytest

from pyezvizapi.streaming import _native_av as nav
from pyezvizapi.streaming.media.rtp_timing import _pack_header, _pes, _program_stream_map

from . import test_native_recording as media
from .test_native_recording import media_support as media_support  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


def _pictures(qp: int) -> list[bytes]:
    # A different QP alone need not affect the PPS. Change deblocking explicitly.
    deblock = int(qp == 28)
    raw = media._generate(
        "testsrc2=size=160x128:rate=10:duration=2",
        "-c:v",
        "libx265",
        "-preset",
        "ultrafast",
        "-bf",
        "0",
        "-g",
        "50",
        "-x265-params",
        f"qp={qp}:deblock={deblock}:aud=1:repeat-headers=1:frame-threads=1:scenecut=0:pools=none:log-level=error",
        "-f",
        "hevc",
    )
    pictures: list[bytes] = []
    for nal in re.split(rb"\x00\x00\x00?\x01", raw)[1:]:
        kind = (nal[0] >> 1) & 63
        if kind == 35:
            pictures.append(b"")
        elif kind <= 34:
            pictures[-1] += media._START + nal
    assert len(pictures) == 20
    return pictures


@pytest.mark.parametrize(("qp", "tag"), [(28, "hvc1"), (39, "hev1")])
def test_hevc_parameters_on_second_keyframe(media_support, qp, tag):
    av = pytest.importorskip("av")
    stream = bytearray()
    first, second = _pictures(28), _pictures(qp)

    def pps(picture: bytes) -> bytes:
        return next(n for n in picture.split(media._START) if n and n[0] >> 1 == 34)

    assert (pps(first[0]) != pps(second[0])) == (tag == "hev1")
    for i, picture in enumerate(first + second):
        stream.extend(_pack_header(i * 9000 + 81000))
        if i in (0, 20):
            stream.extend(_program_stream_map("hevc", audio=False))
        stream.extend(_pes(i * 9000 + 90000, 0xE0, picture))
    data = bytes(stream)
    timing = nav.timeline([data], video_codec="hevc", audio_required=False)
    source = nav.prepare(data, timing)
    assert len(source.frames.video) == 40
    mp4 = nav.remux(source)
    assert nav.verify(source, mp4, timing) == (160, 128)
    with av.open(BytesIO(mp4)) as movie:
        assert movie.streams.video[0].codec_context.codec_tag == tag
        assert len(list(movie.decode(video=0))) == 40


@pytest.mark.parametrize("kind", [32, 33, 34])
def test_parameter_comparison_crosses_pes_boundaries(kind):
    # Equivalent start codes and padding don't change the entry. A new parameter does.
    short = b"\x00\x00\x01"
    parameter = bytes([kind << 1, 1, 2, 128])
    first = media._START + parameter + media._START + b"\x28\x01\x80"
    for value, tag in [(parameter, "hvc1"), (parameter[:-1] + b"\x90", "hev1")]:
        second = short + value + short + b"\x28\x01\x80"
        for cut in range(1, len(second)):
            # Interleaved bytes between payloads must not become part of the video.
            data = first + second[:cut] + b"other" + second[cut:]
            split = len(first) + cut
            time = nav.Timeline(
                video=[0, 9000],
                video_payloads=[[(0, len(first))], [(len(first), split), (split + 5, len(data))]],
                video_codec="hevc",
                audio_required=False,
            )
            assert nav._hevc_entry(data, time) == tag
