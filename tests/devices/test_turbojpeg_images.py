"""Exercise the actual native JPEG splitter with synthetic stacked camera views."""

import subprocess
import sys

import numpy as np
import pytest
import turbojpeg as tj

from pyezvizapi.devices import images
from pyezvizapi.exceptions import PyEzvizError


@pytest.fixture(scope="module")
def codec():
    return tj.TurboJPEG()


def stacked(codec, height, sampling=tj.TJSAMP_420, *, count=2, extra=0):
    """Mark every row, with a large brightness step right at the lens boundary."""
    rows = np.arange(height * count + extra)
    segment = np.minimum(rows // height, count - 1)
    pixels = (24 + segment * 84 + rows % 21).astype(np.uint8)
    frame = np.broadcast_to(pixels[:, None, None], (len(pixels), 65, 3)).copy()
    return codec.encode(frame, quality=97, jpeg_subsample=sampling)


@pytest.mark.parametrize(
    "height,sampling,count,extra",
    [
        (720, tj.TJSAMP_420, 2, 0),
        (1440, tj.TJSAMP_420, 2, 0),
        (1080, tj.TJSAMP_422, 2, 0),
        (1080, tj.TJSAMP_444, 2, 0),
        (32, tj.TJSAMP_420, 3, 1),
        (24, tj.TJSAMP_GRAY, 3, 2),
    ],
)
def test_aligned_keeps_quantized_image_and_discards_source_metadata(
    codec, height, sampling, count, extra
):
    raw = stacked(codec, height, sampling, count=count, extra=extra)
    # APP1 may contain a thumbnail of the entire camera view.
    tag = b"Exif\x00\x00synthetic-thumbnail"
    data = raw[:2] + b"\xff\xe1" + (len(tag) + 2).to_bytes(2) + tag + raw[2:]
    parts = images.split_composite_image(data, count)
    assert len(parts) == count
    source = codec.decode(raw)
    for index, piece in enumerate(parts):
        assert tag not in piece
        actual = height + (extra if index == count - 1 else 0)
        assert codec.decode_header(piece)[:3] == (65, actual, sampling)
        # Neutral chroma makes a sample-for-sample comparison valid at the seam.
        top = height * index
        np.testing.assert_array_equal(codec.decode(piece), source[top : top + actual])


@pytest.mark.parametrize("height,extra", [(1080, 0), (17, 1), (8, 1)])
def test_unaligned_never_rounds_into_a_neighbouring_lens(codec, height, extra):
    data = stacked(codec, height, extra=extra)
    source = codec.decode(data)
    top, bottom = images.split_composite_image(data, 2)
    assert codec.decode_header(top)[:2] == (65, height)
    assert codec.decode_header(bottom)[:2] == (65, height + extra)
    np.testing.assert_allclose(codec.decode(top), source[:height], atol=4)
    np.testing.assert_allclose(codec.decode(bottom), source[height:], atol=4)
    assert images.process_image_bytes(data, None, 2, 2) == bottom


@pytest.mark.parametrize("height", [32, 33])
def test_bad_entropy_after_valid_header_does_not_yield_partial_views(codec, height):
    data = stacked(codec, height)
    for damaged in (data[:-2], data[:-40] + b"\xff\xd9"):
        assert codec.decode_header(damaged)[:2] == (65, height * 2)
        assert images.split_composite_image(damaged, 2) == [damaged]


def test_parser_needs_no_pixel_codec():
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            """
import sys
sys.modules.update(dict(PIL=None, turbojpeg=None, numpy=None))
from pyezvizapi.devices.images import decode_image_records, process_image_bytes
raw = bytes.fromhex("ffd8ffd9")
assert len(decode_image_records(raw + raw)) == 2
assert process_image_bytes(raw + raw, None, 2, 2) == raw
assert process_image_bytes(raw, None, 1, 1) == raw
""",
        ],
        check=True,
    )


def test_without_native_library_only_composites_need_install_help(codec, monkeypatch):
    data = stacked(codec, 32)
    images._jpeg_codec.cache_clear()  # noqa: SLF001

    def unavailable():
        raise RuntimeError("no shared library")

    monkeypatch.setattr(tj, "TurboJPEG", unavailable)
    assert images.split_composite_image(data, 1) == [data]
    assert images.process_image_bytes(data + data, None, 1, 2) == data
    with pytest.raises(PyEzvizError, match="libturbojpeg"):
        images.split_composite_image(data, 2)
    monkeypatch.setitem(sys.modules, "turbojpeg", None)
    with pytest.raises(PyEzvizError, match=r"pyezvizapi\[images\]"):
        images.split_composite_image(data, 2)


def test_bounds_before_native_transform_or_buffer_allocation(codec, monkeypatch):
    data = stacked(codec, 16)
    with pytest.raises(PyEzvizError, match="fewer rows"):
        images.split_composite_image(data, 33)
    with pytest.raises(PyEzvizError, match="Too many lenses"):
        images.split_composite_image(data, 1_000_000)
    monkeypatch.setattr(tj.TurboJPEG, "decode_header", lambda *_: (65535, 65535, 2, 1))
    with pytest.raises(PyEzvizError, match="pixel limit"):
        images.split_composite_image(data, 2)


def test_never_accept_silently_resized_or_missing_crops(codec, monkeypatch):
    data = stacked(codec, 16)
    for wrong in ([data], [data, data]):
        monkeypatch.setattr(tj.TurboJPEG, "crop_multiple", lambda *_, result=wrong, **kw: result)
        with pytest.raises(PyEzvizError, match="crop dimensions"):
            images.split_composite_image(data, 2)


def test_header_failure_and_short_circuit_do_not_require_a_valid_buffer():
    for raw in (b"", b"not jpeg", b"\xff\xd8", b"\xff\xd8\xff\xd9"):
        assert images.split_composite_image(raw, 2) == [raw]


def test_failed_transform_retries_exact_rows_not_an_unsplit_image(codec, monkeypatch):
    def fail_transform(*args, **kwargs):
        raise OSError("unsupported transform")

    data = stacked(codec, 32)
    monkeypatch.setattr(tj.TurboJPEG, "crop_multiple", fail_transform)
    top, bottom = images.split_composite_image(data, 2)
    source = codec.decode(data)
    np.testing.assert_allclose(codec.decode(top), source[:32], atol=4)
    np.testing.assert_allclose(codec.decode(bottom), source[32:], atol=4)


@pytest.mark.parametrize(
    "pixel_format,sampling,channels",
    [(tj.TJPF_GRAY, tj.TJSAMP_GRAY, 1), (tj.TJPF_CMYK, tj.TJSAMP_444, 4)],
)
def test_unaligned_preserves_distinct_grayscale_and_cmyk_views(
    codec, pixel_format, sampling, channels
):
    frame = np.zeros((67, 65, channels), dtype=np.uint8)
    frame[33:] = 200
    data = codec.encode(frame, quality=97, pixel_format=pixel_format, jpeg_subsample=sampling)
    top, bottom = images.split_composite_image(data, 2)
    np.testing.assert_allclose(codec.decode(top, pixel_format=pixel_format), frame[:33], atol=3)
    np.testing.assert_allclose(codec.decode(bottom, pixel_format=pixel_format), frame[33:], atol=3)


@pytest.mark.parametrize("invalid", [b"", None, (b"unused", 0)])
def test_bad_second_encode_never_returns_a_partial_result(codec, monkeypatch, invalid):
    data = stacked(codec, 17)
    results = iter([data, invalid])
    monkeypatch.setattr(tj.TurboJPEG, "encode", lambda *args, **kwargs: next(results))
    with pytest.raises(PyEzvizError, match="encoder result"):
        images.split_composite_image(data, 2)
