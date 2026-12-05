"""The native V30 motion arming slots are a fixed part of the packed picture GET."""

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk.motion import (
    EzvizLanMotionTimeSlot,
    decode_legacy_motion_schedule,
)
from tests.streaming.local.test_lan_osd_fields import camera as camera, picture  # noqa: PLC0414


def test_single_read_preserves_day_order_slot_order_and_all_four_bytes(camera):
    client, reads, writes = camera
    raw = bytearray(picture())
    slots = [bytes((day, slot, 16 + day, 10 + slot)) for day in range(7) for slot in range(8)]
    slots[:4] = [bytes((0, 0, 24, 0)), bytes(4), bytes((23, 59, 1, 2)), bytes([255] * 4)]
    raw[0x578:0x658] = b"".join(slots)
    reads.append(bytes(raw))
    schedule = client.motion_detection_schedule()
    assert len(schedule) == 7 and all(len(day) == 8 for day in schedule)
    assert [s for day in schedule for s in day] == [EzvizLanMotionTimeSlot(*v) for v in slots]
    assert not reads and not writes


@pytest.mark.parametrize("raw", [bytes(1968), picture()[:-1], picture() + b"X"])
def test_wrong_layout_is_not_an_empty_schedule(raw):
    with pytest.raises(PyEzvizError, match="layout"):
        decode_legacy_motion_schedule(raw)
