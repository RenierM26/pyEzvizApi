"""EZVIZ concatenated JPEG and vertically stacked multi-lens image handling.

Only stacked JPEG splitting requires the ``images`` extra and libturbojpeg.
Call CPU-bound decoding from a worker in async apps.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from functools import cache
import logging
import re
from threading import Lock
from typing import TYPE_CHECKING
import warnings

from pyezvizapi._shared.image_crypto import ImageKeyMode
from pyezvizapi._shared.image_records import (
    MAX_LENSES,
    ImageRecord,
    decode_image_records as _decode_image_payload,
    is_image_envelope,
)
from pyezvizapi.devices import alarm_images as _alarm_images
from pyezvizapi.devices.channels import CameraChannel
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.utils import decrypt_image

if TYPE_CHECKING:
    from turbojpeg import TurboJPEG

# Keep both public imports bound to the original objects, not wrappers.
AlarmPicture = _alarm_images.AlarmPicture
select_alarm_image = _alarm_images.select_alarm_image

_LOGGER = logging.getLogger(__name__)
JPEG_SOI = b"\xff\xd8"
JPEG_EOI = b"\xff\xd9"


def process_channel_images(
    image_data: bytes,
    password: str | None,
    channels: Sequence[CameraChannel],
    *,
    source_channel: CameraChannel | None = None,
) -> dict[str, bytes]:
    """Decode once and select explicit image channels, with no last-lens fallback.

    Unindexed images have no proven lens identity. A sole JPEG returned from a
    channel-targeted capture or explicitly channel-tagged notification belongs to that requested channel; otherwise it is
    accepted only when the camera has exactly one reported channel. The legacy
    positional/composite API remains available separately for existing callers.
    """
    records = decode_image_records(image_data, password, preserve_zero_channel=True)
    indexed = any(record.channel_id is not None for record in records)
    result: dict[str, bytes] = {}
    if indexed:
        for channel in channels:
            match = next((r for r in records if r.channel_id == channel.channel_no), None)
            if match is not None:
                result[channel.key] = match.image_data
    elif len(records) == 1:
        target = source_channel or (channels[0] if len(channels) == 1 else None)
        if target is not None and target in channels:
            result[target.key] = records[0].image_data
    return result


def decode_image_records(
    image_data: bytes,
    password: str | None = None,
    *,
    key_mode: ImageKeyMode | str = ImageKeyMode.TEXT,
    key_candidates: Sequence[str] = (),
    preserve_zero_channel: bool = False,
) -> tuple[ImageRecord, ...]:
    """Return ordered, channel-aware decoded images and retained auxiliary data."""
    records = _decode_image_payload(
        image_data,
        password,
        key_mode=key_mode,
        key_candidates=key_candidates,
        preserve_zero_channel=preserve_zero_channel,
    )
    return _expand_image_records(records)


def _expand_image_records(records: Sequence[ImageRecord]) -> tuple[ImageRecord, ...]:
    """Split concatenated JPEGs after decoding, keeping each record's metadata."""
    result: list[ImageRecord] = []
    for record in records:
        segments = (
            extract_jpeg_segments(record.image_data)
            if record.image_data.startswith(JPEG_SOI)
            else []
        )
        if segments:
            result.extend(replace(record, image_data=part) for part in segments)
        else:
            result.append(record)
    return tuple(result)


def decode_alarm_records(
    image_data: bytes,
    password: str | None = None,
    *,
    key_mode: ImageKeyMode | str = ImageKeyMode.TEXT,
    key_candidates: Sequence[str] = (),
) -> tuple[ImageRecord, ...]:
    """Decode the original response once, keeping explicit channel zero for selection."""
    return decode_image_records(
        image_data,
        password,
        key_mode=key_mode,
        key_candidates=key_candidates,
        preserve_zero_channel=True,
    )


def process_image_bytes(
    image_data: bytes,
    password: str | None,
    lens_index: int,
    lens_total: int,
    *,
    key_mode: ImageKeyMode | str = ImageKeyMode.TEXT,
    key_candidates: Sequence[str] = (),
    image_index: int = 0,
) -> bytes:
    """Select an image without confusing channel identity with record position.

    Legacy positional API: use select_alarm_image for alarm snapshots.
    Clear images are unpacked too. Existing unindexed raw JPEGs keep positional
    selection and composite cropping; indexed envelopes require the named channel.
    """
    if any(
        type(value) is not int or value < minimum
        for value, minimum in ((lens_index, 1), (lens_total, 1), (image_index, 0))
    ):
        raise PyEzvizError("Image indexes and lens count must be valid integers")
    try:
        mode = ImageKeyMode(key_mode)
    except ValueError as err:
        raise PyEzvizError("Unsupported image key mode") from err
    if is_image_envelope(image_data) or key_candidates or mode is ImageKeyMode.HEX:
        records = decode_image_records(
            image_data, password, key_mode=mode, key_candidates=key_candidates
        )
        if any(record.channel_id is not None for record in records):
            matches = [record for record in records if record.channel_id == lens_index]
            if image_index >= len(matches):
                raise PyEzvizError("Requested image channel or occurrence is not present")
            return matches[image_index].image_data
        if image_index:
            raise PyEzvizError("Image occurrence requires channel-indexed records")
        segments = [record.image_data for record in records]
    else:
        if image_index:
            raise PyEzvizError("Image occurrence requires channel-indexed records")
        # Keep this compatibility hook for callers instrumenting legacy decryption.
        decrypted = decrypt_image(image_data, password) if password else image_data
        segments = (extract_jpeg_segments(decrypted) if decrypted.startswith(JPEG_SOI) else []) or [
            decrypted
        ]
    if len(segments) == 1 and lens_total > 1 and segments[0].startswith(JPEG_SOI):
        segments = split_composite_image(segments[0], lens_total)
    return segments[min(lens_index - 1, len(segments) - 1)]


# A final FF at the search boundary must still reach the marker parser:
# the byte just outside the window can complete a marker or a stuffed pair.
_JPEG_MARKER = re.compile(rb"\xff(?!\x00)")
_STUFFED_GAP = 256
_SCAN_WINDOW = 16 * 1024


def _jpeg_frame_end(image_data: bytes, start: int) -> int:
    """Walk marker lengths, treating APP metadata and stuffed scan bytes as opaque."""
    cursor = start + 2
    last_stuffed = -_STUFFED_GAP
    size = len(image_data)
    while cursor < size:
        marker_start = image_data.find(b"\xff", cursor)
        if marker_start == -1:
            break
        cursor = marker_start + 1
        # Stay on bytes.find for sparse markers. Two nearby FF00 pairs
        # justify skipping more in C, but only for a bounded span.
        if cursor < size and image_data[cursor] == 0:
            if cursor - last_stuffed <= _STUFFED_GAP:
                end = min(cursor + 1 + _SCAN_WINDOW, size)
                match = _JPEG_MARKER.search(image_data, cursor + 1, end)
                cursor = match.start() if match else end
                last_stuffed = -_STUFFED_GAP
            else:
                last_stuffed = cursor
                cursor += 1
            continue
        while cursor < size and image_data[cursor] == 0xFF:
            cursor += 1
        if cursor == size:
            break
        marker = image_data[cursor]
        cursor += 1
        if marker == 0xD9:
            return cursor
        if marker == 0xD8:
            # Tolerate a missing EOI before the next top-level frame.
            return marker_start
        if marker in (0x00, 0x01) or 0xD0 <= marker <= 0xD7:
            continue
        if cursor + 2 > size:
            break
        length = int.from_bytes(image_data[cursor : cursor + 2], "big")
        if length < 2 or cursor + length > size:
            break
        # Includes SOS headers; subsequent scan data uses FF00 byte stuffing
        # and restart markers, handled above. Never search inside APP segments.
        cursor += length
    return size


def extract_jpeg_segments(image_data: bytes) -> list[bytes]:
    """Extract top-level JPEG frames without splitting embedded EXIF thumbnails."""
    segments: list[bytes] = []
    cursor = image_data.find(JPEG_SOI)
    while cursor != -1:
        end = _jpeg_frame_end(image_data, cursor)
        segments.append(image_data[cursor:end])
        cursor = image_data.find(JPEG_SOI, end)
    return segments


# Four stacked 4K frames fit. Bound both the decoded buffer and the number
# of native transforms before allocating anything based on a JPEG header.
_MAX_COMPOSITE_PIXELS = 32 * 1024**2
_DECODE_LOCK = Lock()


@cache
def _jpeg_codec() -> TurboJPEG:
    """Load only for pixel processing; PyTurboJPEG creates a handle per operation."""
    try:
        from turbojpeg import TurboJPEG  # noqa: PLC0415
    except ImportError as err:
        raise PyEzvizError("JPEG splitting requires pyezvizapi[images] (PyTurboJPEG)") from err
    try:
        return TurboJPEG()
    except (AttributeError, OSError, RuntimeError) as err:
        raise PyEzvizError("JPEG splitting requires the native libturbojpeg library") from err


def _lossless_crops(
    codec: TurboJPEG, data: bytes, width: int, bounds: list[tuple[int, int]]
) -> list[bytes] | None:
    """Try one exact multi-crop, stripping any thumbnail of the other lenses."""
    regions = [(0, top, width, bottom - top) for top, bottom in bounds]
    try:
        crops = codec.crop_multiple(data, regions, copynone=True)
    except OSError:
        # Unsupported transforms and bad inputs can both fail here. Retry
        # through the strict pixel decoder rather than returning a full view.
        return None
    try:
        sizes = [codec.decode_header(crop)[:2] for crop in crops]
    except (OSError, UserWarning) as err:
        raise PyEzvizError("Invalid JPEG crop") from err
    if sizes != [region[2:] for region in regions]:
        raise PyEzvizError("Unexpected JPEG crop dimensions")
    return crops


def _row_bounds(
    width: int, height: int, parts: int, rows: Sequence[int] | None
) -> list[tuple[int, int]]:
    if width <= 0 or height <= 0:
        raise OSError("Invalid JPEG dimensions")
    if width * height > _MAX_COMPOSITE_PIXELS:
        raise PyEzvizError("Composite JPEG exceeds the pixel limit")
    if height < parts:
        raise PyEzvizError("Composite JPEG has fewer rows than lenses")
    if rows is None:
        step = height // parts
        return [(i * step, (i + 1) * step if i < parts - 1 else height) for i in range(parts)]
    if (
        not isinstance(rows, Sequence)
        or isinstance(rows, (bytes, bytearray, str))
        or len(rows) != parts
    ):
        raise PyEzvizError("Expected one row count per lens")
    rows = tuple(rows)
    if any(type(n) is not int or n <= 0 for n in rows) or sum(rows) != height:
        raise PyEzvizError("Lens row counts must be positive and cover the entire JPEG")
    start = 0
    bounds = []
    for size in rows:
        bounds.append((start, start + size))
        start += size
    return bounds


def split_composite_image(
    image_data: bytes, parts: int, *, row_heights: Sequence[int] | None = None
) -> list[bytes]:
    """Split a known stack. Explicit row heights require a complete, valid split."""
    if row_heights is not None and (
        type(parts) is not int or parts < 2 or not image_data.startswith(JPEG_SOI)
    ):
        raise PyEzvizError("Explicit lens rows require a stacked JPEG")
    if parts <= 1 or not image_data.startswith(JPEG_SOI):
        return [image_data]
    if parts > MAX_LENSES:
        raise PyEzvizError("Too many lenses for a composite JPEG")

    codec = _jpeg_codec()
    import turbojpeg as tj  # noqa: PLC0415

    # PyTurboJPEG can warn and return partially decoded data. Turn only its
    # warnings into errors and serialize the temporary filter on Python versions
    # where catch_warnings is process-wide.
    with _DECODE_LOCK, warnings.catch_warnings():
        warnings.filterwarnings("error", category=UserWarning, module=r"^turbojpeg$")
        try:
            width, height, sampling, color = codec.decode_header(image_data)
            bounds = _row_bounds(width, height, parts, row_heights)
            # crop() silently rounds the origin. Batch only exact starts; the
            # final view may end on a partial block at the bottom of the source.
            if 0 <= sampling < len(tj.tjMCUHeight) and all(
                top % tj.tjMCUHeight[sampling] == 0 for top, _ in bounds
            ):
                crops = _lossless_crops(codec, image_data, width, bounds)
                if crops is not None:
                    return crops

            # In particular, 1080 is not a multiple of 16 for a 4:2:0 JPEG.
            pixel_format, subsample = tj.TJPF_BGR, tj.TJSAMP_420
            if color == tj.TJCS_GRAY:
                pixel_format, subsample = tj.TJPF_GRAY, tj.TJSAMP_GRAY
            elif color in (tj.TJCS_CMYK, tj.TJCS_YCCK):
                pixel_format, subsample = tj.TJPF_CMYK, tj.TJSAMP_444
            frame = codec.decode(
                image_data,
                pixel_format=pixel_format,
                flags=tj.TJFLAG_ACCURATEDCT | tj.TJFLAG_LIMITSCANS,
            )
        except (OSError, UserWarning) as err:
            if row_heights is not None:
                raise PyEzvizError("Cannot decode the requested JPEG layout") from err
            _LOGGER.debug("Unable to decode composite multi-lens snapshot: %s", err)
            return [image_data]

    # Each slice is a view into the same buffer. Encoding errors must propagate,
    # never return a partial list or silently substitute another lens.
    segments: list[bytes] = []
    for top, bottom in bounds:
        piece = codec.encode(
            frame[top:bottom],
            quality=90,
            pixel_format=pixel_format,
            jpeg_subsample=subsample,
            flags=tj.TJFLAG_ACCURATEDCT,
        )
        if not isinstance(piece, bytes) or not piece:
            raise PyEzvizError("Invalid JPEG encoder result")
        segments.append(piece)
    return segments
