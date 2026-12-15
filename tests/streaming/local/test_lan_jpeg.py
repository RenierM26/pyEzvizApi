"""Local JPEG stills: synthetic framing only, no camera media or imaging libraries."""

import pytest

from pyezvizapi import HcNetSdkLanEndpoint, HcNetSdkPurePythonClient
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk.jpeg import jpeg_payload

# One component, one scan. Not image fixtures: tests check framing, not pixel decoding.
SOI = b"\xff\xd8"
SOF = bytes.fromhex("ffc0 000b 08 0001 0001 01 01 11 00")
SOS = bytes.fromhex("ffda 0008 01 01 00 00 3f 00")
EOI = b"\xff\xd9"
JPEG = SOI + SOF + SOS + b"\x0f" + EOI


@pytest.mark.parametrize("count", range(4))
def test_exact_jpeg_boundary(count: int) -> None:
    jpeg = JPEG[:-2] + b"q" * count + EOI
    # Word alignment may contain nonzero bytes, not necessarily NULs.
    assert jpeg_payload(jpeg) == jpeg
    assert jpeg_payload(jpeg + b"\x89" * (-len(jpeg) % 4)) == jpeg


COLOR_FRAME = bytes.fromhex("ffc0 0011 08 01b0 0300 03 01 22 00 02 11 01 03 11 01")
COLOR_SCAN = bytes.fromhex("ffda 000c 03 01 00 02 11 03 11 00 3f 00")


def test_color_scan_with_marker_fill() -> None:
    data = SOI + b"\xff" + COLOR_FRAME + COLOR_SCAN + b"a\xff\x00b\xff" + EOI
    assert jpeg_payload(data) == data


@pytest.mark.parametrize(
    ("frame", "scan"),
    [
        (SOF + SOF, SOS),
        (SOF + SOF.replace(b"\xff\xc0", b"\xff\xc2"), SOS),
        (SOF[:4] + b"\x0c" + SOF[5:], SOS),  # not baseline precision
        (SOF[:5] + b"\x00\x00" + SOF[7:], SOS),  # no height
        (SOF[:7] + b"\x00\x00" + SOF[9:], SOS),  # no width
        (SOF, COLOR_SCAN),
        (COLOR_FRAME, SOS),
        (SOF, SOS[:5] + b"\x03" + SOS[6:]),  # unknown component
        (COLOR_FRAME, COLOR_SCAN[:7] + b"\x01" + COLOR_SCAN[8:]),  # duplicate
        (SOF, SOS[:-3] + b"\x01\x3f\x00"),  # partial spectrum
    ],
)
def test_inconsistent_baseline_headers(frame: bytes, scan: bytes) -> None:
    with pytest.raises(PyEzvizError, match="JPEG"):
        jpeg_payload(SOI + frame + scan + b"x" + EOI)


def test_metadata_thumbnail_and_stuffed_scan_bytes() -> None:
    app = b"\xff\xe1" + (len(JPEG) + 2).to_bytes(2) + JPEG
    scan = b"a\xff\x00\xd9b\xff\xd0c"
    data = SOI + app + SOF + SOS + scan + EOI
    assert jpeg_payload(data) == data


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not a JPEG",
        b"x" + JPEG,
        SOI + EOI,
        SOI + SOF + EOI,
        SOI + SOS + b"x" + EOI,
        SOI + SOF + SOS + EOI,
        SOI + b"\xff\xe1\x00\x01" + JPEG[2:],
        SOI + b"\xff\xe1\xff\xff" + JPEG[2:],
        SOI + SOF + SOS + b"a\xff\x00\xd9",
        JPEG[:-1],
        JPEG[:-2],
        JPEG + JPEG,
        JPEG + b"tail",
        JPEG + b"!",
        JPEG[:-2] + JPEG,
        SOI + SOF + b"\xff",
        SOI + SOF + b"\xff\xda\x00",
        SOI + b"\xff\xc0\x00\x02" + SOS + b"a" + EOI,
        SOI + SOF + b"\xff\xda\x00\x02abc" + EOI,
        SOI + SOF + SOS + b"a\xff\xe1\x00\x04" + EOI,
        SOI + SOF + SOS + b"a\xff\xff",
        SOI + SOF + SOS + b"abc",
    ],
)
def test_bad_frame(data: bytes) -> None:
    with pytest.raises(PyEzvizError, match="JPEG"):
        jpeg_payload(data)


@pytest.mark.parametrize("channel", [0, -1, 256, True, 1.5, "1", None])
def test_bad_channel_before_connect(channel) -> None:
    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint("TEST", "192.0.2.1"),
        "test",
        socket_factory=lambda *_: pytest.fail("unexpected socket"),
    )
    with pytest.raises(PyEzvizError, match="channel"):
        client.capture_jpeg(channel)


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf")])
def test_bad_timeout_before_connect(timeout: float) -> None:
    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint("TEST", "192.0.2.1"),
        "test",
        timeout=timeout,
        socket_factory=lambda *_: pytest.fail("unexpected socket"),
    )
    with pytest.raises(PyEzvizError, match="timeout"):
        client.capture_jpeg()
