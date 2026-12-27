"""Alarm picture metadata, layout validation and per-viewer lens selection.

Keep the public imports in devices.images. Ordinary selection operates on
already-decoded records and needs neither the inventory nor a JPEG codec.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import json
from typing import Self

from pyezvizapi._shared.frozen_metadata import _freeze, _metadata_key, _thaw
from pyezvizapi._shared.image_records import MAX_LENSES, ImageRecord, is_clear_image
from pyezvizapi.devices.channels import _local_index
from pyezvizapi.exceptions import PyEzvizError

_MAX_LAYOUT = 65536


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
    if not isinstance(order, list) or not 2 <= len(order) <= MAX_LENSES:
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


def _vertical_view(data: bytes, channel: int, layout: Sequence[tuple[int, int]]) -> bytes:
    if not isinstance(layout, Sequence) or not 2 <= len(layout) <= MAX_LENSES:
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
    # Only an explicit vertical layout needs the image processing module.
    from pyezvizapi.devices.images import split_composite_image  # noqa: PLC0415

    views = split_composite_image(data, len(layout), row_heights=heights)
    return views[channels.index(channel)]
