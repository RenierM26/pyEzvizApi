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


def advertise(client, monkeypatch, slots="8"):
    xml = f"<VideoPicAbility><MotionDetection><alarmTime>{slots}</alarmTime></MotionDetection></VideoPicAbility>"
    monkeypatch.setattr(client, "device_ability", lambda _: xml.encode())


@pytest.mark.parametrize(("day", "slot"), [(0, 0), (3, 4), (6, 7)])
def test_replace_one_slot(camera, monkeypatch, day, slot):
    client, reads, writes = camera
    advertise(client, monkeypatch)
    raw = bytearray(picture())
    offset = 0x578 + 32 * day + 4 * slot
    raw[offset : offset + 4] = bytes([0, 0, 24, 0])
    before = bytes(raw)
    raw[offset : offset + 4] = bytes([8, 15, 17, 45])
    reads.extend([before, bytes(raw), bytes(raw)])
    for _ in range(2):
        client.set_motion_detection_interval(day, slot, EzvizLanMotionTimeSlot(8, 15, 17, 45))
    assert not reads and len(writes) == 1
    assert writes[0].body_tail == b"\0\0\0\1" + raw


@pytest.mark.parametrize(
    "values", [(0, 0, 0, 0), (23, 15, 0, 5), (7, 0, 24, 1), (True, 0, 2, 0), (1, 60, 4, 0)]
)
def test_invalid_interval_before_io(camera, values):
    client, _, writes = camera
    with pytest.raises(PyEzvizError):
        client.set_motion_detection_interval(0, 0, EzvizLanMotionTimeSlot(*values))
    assert not writes


@pytest.mark.parametrize("slots", ["", "0", "9", "7", "x"])
def test_refuse_unsupported_slot_count(camera, monkeypatch, slots):
    client, _, writes = camera
    advertise(client, monkeypatch, slots)
    with pytest.raises(PyEzvizError, match="advertise"):
        client.set_motion_detection_interval(0, 0, EzvizLanMotionTimeSlot(0, 0, 24, 0))
    assert not writes


def test_refuse_unknown_existing_interval(camera, monkeypatch):
    client, reads, writes = camera
    advertise(client, monkeypatch)
    reads.append(picture())
    with pytest.raises(PyEzvizError, match="same-day"):
        client.set_motion_detection_interval(0, 0, EzvizLanMotionTimeSlot(8, 0, 16, 0))
    assert not writes
