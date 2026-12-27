"""EZVIZ concatenated JPEG and vertically stacked multi-lens image handling.

Only stacked JPEG splitting requires the ``images`` extra and libturbojpeg.
Call CPU-bound decoding from a worker in async apps.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cache
import json
import logging
import re
from threading import Lock
from typing import TYPE_CHECKING, Self
import warnings

from pyezvizapi._shared.image_crypto import ImageKeyMode
from pyezvizapi._shared.image_records import (
    ImageRecord,
    decode_image_records as _decode_image_payload,
    is_clear_image,
    is_image_envelope,
)
from pyezvizapi.devices.channels import CameraChannel, _local_index
from pyezvizapi.devices.snapshot import _freeze, _thaw
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.utils import decrypt_image

if TYPE_CHECKING:
    from turbojpeg import TurboJPEG

_LOGGER = logging.getLogger(__name__)
_MAX_LAYOUT = 65536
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


def _metadata_key(value: object) -> object:
    """Compare frozen JSON without treating true, 1 and 1.0 as the same channel."""
    if isinstance(value, Mapping):
        return frozenset((k, _metadata_key(v)) for k, v in value.items())
    if isinstance(value, tuple):
        return type(value), tuple(_metadata_key(item) for item in value)
    return type(value), value


def _push_customer_info(ext: Mapping[str, object]) -> object:
    """Channel-99 may carry base64 JSON in a slot otherwise used for media URLs."""
    info = ext.get("customerInfo")
    alternate = ext.get("media_url_alt2")
    if info is not None or not isinstance(alternate, str) or not 0 < len(alternate) <= _MAX_LAYOUT:
        return info
    try:
        decoded = base64.b64decode(alternate, validate=True).decode()
    except ValueError:
        return None
    # Keep the original string: duplicate keys and malformed layouts must
    # reach the same strict validator as a directly supplied customerInfo.
    return decoded if decoded.lstrip().startswith("{") else None


@dataclass(frozen=True, slots=True)
class AlarmPicture:
    """Immutable source channel and layout for one push picture, not its URL or event ID.

    Equality compares selection metadata only. Pair it with the alarm identity
    and original URL when deciding whether two requests may share records.
    """

    channel: object = field(repr=False, compare=False)
    customer_info: object = field(default=None, repr=False, compare=False)
    _identity: tuple[object, object] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "channel", _freeze(self.channel))
            object.__setattr__(self, "customer_info", _freeze(self.customer_info))
            object.__setattr__(
                self, "_identity", (_metadata_key(self.channel), _metadata_key(self.customer_info))
            )
        except RecursionError:
            raise PyEzvizError("Alarm picture metadata nested too deeply") from None

    def __deepcopy__(self, memo: dict[int, object]) -> Self:
        """Immutable snapshots can also be part of a copied consumer state."""
        return self

    @classmethod
    def from_push(cls, ext: Mapping[str, object]) -> Self | None:
        """Snapshot a decoded push extension; return None for a legacy picture."""
        info = _push_customer_info(ext)
        if "channel_no" not in ext and info is None:
            return None
        return cls(ext.get("channel_no"), info)

    def select(
        self, records: Sequence[ImageRecord], channel: int | str, *, image_index: int = 0
    ) -> bytes | None:
        """Select the requested lens, returning None when source attribution is unsafe.

        Tags or an explicit layout can identify siblings. A sole untagged
        image needs a matching push source, and a request for channel zero
        must never substitute for a different source. Invalid layouts and
        absent tagged channels still raise PyEzvizError; do not retry by position.
        """
        requested = _channel_id(channel)
        untagged = len(records) == 1 and records[0].channel_id is None
        if (untagged or (requested == 0 and self.channel is not None)) and (
            _local_index(self.channel) != str(requested)
        ):
            return None
        return select_alarm_image(
            records,
            {"channel": requested, "ext": {"customerInfo": _thaw(self.customer_info)}},
            image_index=image_index,
        )


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise PyEzvizError("Duplicate alarm layout field")
    return result


def _layout_value(value: object) -> object:
    if not isinstance(value, str):
        return value
    if len(value) > _MAX_LAYOUT:
        raise PyEzvizError("Alarm layout metadata too large")
    try:
        return json.loads(value, object_pairs_hook=_unique_keys)
    except (ValueError, RecursionError):
        raise PyEzvizError("Invalid alarm layout metadata") from None


def _channel_id(value: object) -> int:
    index = _local_index(value)
    if index is None:
        raise PyEzvizError("Missing or invalid alarm image channel")
    return int(index)


def _joint_order(alarm: Mapping[str, object], *, tagged: bool) -> list[int] | None:
    """Read the order of separate pictures, not columns of a wide JPEG."""
    ext = alarm.get("ext")
    if ext is None:
        return None
    if not isinstance(ext, Mapping):
        raise PyEzvizError("Invalid alarm extension")
    value = ext.get("customerInfo")
    # The app's AlarmLogInfo getter substitutes "0" for an empty value.
    if value is None or value in ("", "0"):
        return None
    info = _layout_value(value)
    if not isinstance(info, Mapping):
        raise PyEzvizError("Invalid alarm customer info")
    if "image_layout" not in info and "jointChan" not in info:
        return None
    # Without a layout, jointChan can confirm record tags but cannot assign them.
    if "image_layout" in info:
        if info["image_layout"] != "horizontal":
            raise PyEzvizError("Unsupported alarm picture layout")
    elif not tagged:
        raise PyEzvizError("Missing layout for untagged alarm pictures")
    order = _layout_value(info.get("jointChan"))
    if not isinstance(order, list) or not 2 <= len(order) <= _MAX_LENSES:
        raise PyEzvizError("Invalid alarm picture order")
    channels = [_channel_id(n) for n in order]
    if len(set(channels)) != len(channels):
        raise PyEzvizError("Duplicate channel in alarm layout")
    return channels


def _record_channels(records: Sequence[ImageRecord]) -> list[int | None]:
    channels: list[int | None] = []
    for record in records:
        if not is_clear_image(record.image_data):
            raise PyEzvizError("Unrecognized alarm image")
        channel = record.channel_id
        if channel is None:
            if record.envelope in ("mutichhikpic", "mutichhiklit", "hiklittlepic"):
                raise PyEzvizError("Decode alarm images with preserve_zero_channel=True")
        elif type(channel) is not int or _local_index(channel) is None:
            raise PyEzvizError("Invalid image record channel")
        channels.append(channel)
    return channels


def select_alarm_image(
    records: Sequence[ImageRecord],
    alarm: Mapping[str, object],
    *,
    image_index: int = 0,
    vertical_layout: Sequence[tuple[int, int]] | None = None,
) -> bytes:
    """Select a view from one alarm's original records, never from a lens count.

    Use download_alarm_image_records or decode_image_records with
    preserve_zero_channel=True. The alarm's explicit channel identifies a sole
    untagged view. Repeated IDs use zero-based image_index. Only an explicit
    top-to-bottom sequence of (channel, row count) requests a vertical crop.
    """
    channel = _channel_id(alarm.get("channel"))
    if type(image_index) is not int or image_index < 0:
        raise PyEzvizError("Invalid alarm image occurrence")
    ids: Sequence[int | None] = _record_channels(records)
    tagged = any(i is not None for i in ids)
    order = _joint_order(alarm, tagged=tagged)
    if vertical_layout is not None:
        if tagged or order is not None or len(records) != 1 or image_index:
            raise PyEzvizError("Conflicting vertical alarm layout")
        return _vertical_view(records[0].image_data, channel, vertical_layout)
    if order is not None:
        if len(order) != len(records) or (tagged and ids != order):
            raise PyEzvizError("Alarm layout conflicts with image records")
        ids = order
    elif not tagged and len(records) == 1:
        ids = [channel]
    elif None in ids:
        raise PyEzvizError("Ambiguous alarm image channels")

    matches = [r for r, i in zip(records, ids, strict=True) if i == channel]
    if image_index >= len(matches):
        raise PyEzvizError("Alarm image channel or occurrence is not present")
    return matches[image_index].image_data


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
_MAX_LENSES = 64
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


def _vertical_view(data: bytes, channel: int, layout: Sequence[tuple[int, int]]) -> bytes:
    if not isinstance(layout, Sequence) or not 2 <= len(layout) <= _MAX_LENSES:
        raise PyEzvizError("Invalid vertical lens count")
    channels: list[int] = []
    heights: list[int] = []
    for pair in layout:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise PyEzvizError("Expected (channel, rows) for each vertical view")
        channels.append(_channel_id(pair[0]))
        heights.append(pair[1])
    if channel not in channels or len(set(channels)) != len(channels):
        raise PyEzvizError("Missing or duplicate vertical channel")
    views = split_composite_image(data, len(layout), row_heights=heights)
    return views[channels.index(channel)]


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
    if parts > _MAX_LENSES:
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
