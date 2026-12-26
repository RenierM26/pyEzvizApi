"""Exercise the actual MP4 decoder with generated AAC offsets, no recorded media."""

# ruff: noqa: SLF001 -- program stream fixture construction
from __future__ import annotations

from fractions import Fraction
import sys

import pytest

from pyezvizapi.streaming import _native_av as native
from pyezvizapi.streaming.media.mpegps import _pes_payload_start
from pyezvizapi.streaming.media.rtp_timing import _pes
from pyezvizapi.streaming.native_recording import record_native_clip
from tests.streaming import test_native_recording as fixture
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)
from tests.streaming.test_native_recording_boundaries import split

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux reader")


def retime(parts: list[bytes], delay: int, gap: int) -> list[bytes]:
    source = native.timeline([part[40:] for part in parts])
    stamps = iter(
        source.video[0] + delay + i * native.STEP + (gap if i >= 25 else 0)
        for i in range(len(source.audio))
    )
    data = []
    for part in parts:
        packets = []
        for packet in split(part[40:]):
            if packet[3] == 0xC0:
                start = _pes_payload_start(packet, 0)
                assert start is not None
                packets.append(_pes(next(stamps), 0xC0, packet[start:]))
            else:
                packets.append(packet)
        data.append(part[:40] + b"".join(packets))
    return data


@pytest.mark.parametrize("delay_ms", [-31, 0, 1, 24, 31, 63, 64, 68])
@pytest.mark.parametrize("gap_ms", [0, 320])
def test_real_decoder_keeps_last_audio_block(movie, tmp_path, delay_ms, gap_ms):
    av = pytest.importorskip("av")
    folder = tmp_path / "set"
    tmp_path.chmod(0o700)
    fixture._save(folder, retime(movie, 90 * delay_ms, 90 * gap_ms))
    target = tmp_path / "ready.mp4"
    report = record_native_clip(folder, media_key=fixture._KEY, destination=target)
    assert report.audio_blocks == 55 and report.video_points == 40
    assert report.audio_offset_seconds == pytest.approx(delay_ms / 1000)
    with av.open(str(target)) as container:
        frames = list(container.decode())
    audio = [f for f in frames if hasattr(f, "samples")]
    video = [f for f in frames if not hasattr(f, "samples")]
    assert len(audio) == 55 and len(video) == 40
    assert all(f.samples == 1024 and f.sample_rate == 16000 for f in audio)
    origin = video[0].pts * video[0].time_base
    for index, frame in enumerate(audio):
        elapsed = (frame.pts * frame.time_base - origin) * 16000
        assert elapsed == delay_ms * 16 + index * 1024 + (gap_ms * 16 if index >= 25 else 0)
    assert video[-1].pts * video[-1].time_base - origin == Fraction(39, 10)
