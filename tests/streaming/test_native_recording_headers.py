"""Native timed video PES units can carry fresh HEVC parameters after large frames."""

# ruff: noqa: SLF001 -- reuse generated media helpers, not camera data.
from __future__ import annotations

import re

import pytest

from pyezvizapi.streaming import _native_av as native
from pyezvizapi.streaming.media.mpegps import _mpeg_ps_packet_pts
from pyezvizapi.streaming.media.rtp_timing import _pes
from pyezvizapi.streaming.native_recording import record_native_clip
from tests.streaming import test_native_recording as fixture
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)
from tests.streaming.test_native_recording_boundaries import split


def frames(open_gop):
    raw = fixture._generate(
        "testsrc2=size=640x360:rate=10:duration=4",
        "-c:v",
        "libx265",
        "-preset",
        "ultrafast",
        "-crf",
        "18",
        "-bf",
        "0",
        "-g",
        "15",
        "-x265-params",
        f"open-gop={open_gop}:aud=1:repeat-headers=1:frame-threads=1:scenecut=0:pools=none:log-level=error",
        "-f",
        "hevc",
    )
    clear, encoded = [], []
    for nal in re.split(rb"\x00\x00\x00?\x01", raw)[1:]:
        kind = (nal[0] >> 1) & 63
        if kind == 35:
            clear.append(b"")
            encoded.append(b"")
        elif kind in (32, 33, 34) or kind < 32:
            clear[-1] += fixture._START + nal
            encoded[-1] += fixture._START + nal[:2] + fixture._fixture_blocks(nal[2:])
    assert len(clear) == 40
    assert len(clear[14]) > 4096 and clear[15].startswith(fixture._START + b"\x40\x01")
    return clear, iter(encoded)


def replace_video(packet, units):
    if packet[3] != 0xE0:
        return packet
    stamp = _mpeg_ps_packet_pts(packet, 0, len(packet))
    assert stamp is not None
    data = next(units)
    # Only the first PES carries a timestamp. Never split a parameter header.
    result = _pes(stamp, 0xE0, data[:3000])
    for pos in range(3000, len(data), 3000):
        chunk = data[pos : pos + 3000]
        result += b"\0\0\1\xe0" + (len(chunk) + 3).to_bytes(2, "big") + b"\x80\0\0" + chunk
    return result


@pytest.mark.parametrize("open_gop", [0, 1], ids=["idr", "cra"])
def test_large_frames_preserve_repeated_native_headers(tmp_path, movie, open_gop):
    expected, units = frames(open_gop)
    parts = [b"".join(replace_video(p, units) for p in split(raw[40:])) for raw in movie]
    timeline = native.timeline(parts)
    clear = native.clear_stream(b"".join(parts), timeline, fixture._KEY)
    video, _ = native._units(clear, timeline)
    for (_, _, frame), original in zip(video, expected, strict=True):
        assert frame == original
    source = tmp_path / "source"
    fixture._save(source, [fixture._HEADER + part for part in parts])
    info = record_native_clip(source, media_key=fixture._KEY)
    assert info.verified_size == (640, 360) and info.video_points == 40 and info.audio_blocks == 55
