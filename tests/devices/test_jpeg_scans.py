"""JPEG scan data must never change the top-level picture boundaries."""

import pytest

from pyezvizapi.devices.images import extract_jpeg_segments

SOI = b"\xff\xd8"
EOI = b"\xff\xd9"
SOS = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00"
STUFFED = b"\xff\x00"
SECOND = SOI + SOS + b"second" + EOI


@pytest.mark.parametrize(
    "tail",
    [
        b"\xff\xd0" + STUFFED * 4 + b"\xff\xd7" + EOI,  # restart markers
        b"\xff\xff\x00" + b"\xff\x01" + b"\xff\xff\xd9",  # fill and TEM
        b"\xff\xe1" + (len(SECOND) + 2).to_bytes(2) + SECOND + SOS + EOI,
        SOS + STUFFED * 100 + EOI,  # another scan
        b"no end marker",  # next SOI closes this frame
    ],
)
def test_separate_frames_after_dense_stuffing(tail: bytes) -> None:
    first = SOI + SOS + STUFFED * 12 + tail
    assert extract_jpeg_segments(first + SECOND) == [first, SECOND]


@pytest.mark.parametrize("padding", [16383, 16384, 16385])
@pytest.mark.parametrize("suffix", [EOI, STUFFED + EOI, b"", b"\xff\xff\xd9"])
def test_marker_at_scan_window_edge(padding: int, suffix: bytes) -> None:
    first = SOI + SOS + STUFFED * 2 + b"a" * padding + suffix
    assert extract_jpeg_segments(first + SECOND) == [first, SECOND]


@pytest.mark.parametrize("tail", [b"", b"\xff", b"\xff\xe2\x00", b"\xff\xe2\xff\xff" + EOI])
def test_truncated_frame_after_stuffing(tail: bytes) -> None:
    frame = SOI + SOS + STUFFED * 20 + tail
    assert extract_jpeg_segments(frame) == [frame]
