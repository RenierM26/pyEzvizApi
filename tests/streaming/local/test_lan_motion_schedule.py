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


def test_clear_middle_slot_and_recreate_without_shifting(camera, monkeypatch):
    client, reads, writes = camera
    advertise(client, monkeypatch)
    raw = bytearray(picture())
    day = 0x578 + 4 * 32
    raw[day : day + 32] = b"".join(bytes([i, 15, i + 1, 30]) for i in range(8))
    offset = day + 3 * 4
    before = bytes(raw)
    raw[offset : offset + 4] = bytes(4)
    cleared = bytes(raw)
    reads.extend([before, cleared, cleared, cleared, before])
    client.set_motion_detection_interval(4, 3, None)
    client.set_motion_detection_interval(4, 3, None)
    client.set_motion_detection_interval(4, 3, EzvizLanMotionTimeSlot(3, 15, 4, 30))
    assert not reads
    assert [w.body_tail for w in writes] == [b"\0\0\0\1" + r for r in (cleared, before)]


@pytest.mark.parametrize("other", [bytes(4), bytes((23, 0, 1, 0)), bytes([255] * 4)])
@pytest.mark.parametrize("create", [False, True])
def test_empty_transition_requires_valid_sibling(camera, monkeypatch, other, create):
    client, reads, writes = camera
    advertise(client, monkeypatch)
    raw = bytearray(picture())
    raw[0x578:0x598] = bytes(32)
    raw[0x578:0x580] = (bytes(4) if create else bytes((0, 0, 24, 0))) + other
    reads.append(bytes(raw))
    with pytest.raises(PyEzvizError):
        client.set_motion_detection_interval(
            0, 0, EzvizLanMotionTimeSlot(9, 0, 10, 0) if create else None
        )
    assert not writes


def test_clear_requires_exact_readback(camera, monkeypatch):
    client, reads, writes = camera
    advertise(client, monkeypatch)
    raw = bytearray(picture())
    raw[0x578:0x598] = bytes((0, 0, 24, 0)) * 8
    reads.extend([bytes(raw)] * 2)
    with pytest.raises(PyEzvizError, match="read-back"):
        client.set_motion_detection_interval(0, 2, None)
    assert len(writes) == 1


@pytest.mark.parametrize(("day", "slot"), [(-1, 0), (7, 2), (True, 0), (0, 8), (0, False)])
def test_clear_invalid_index_before_io(camera, day, slot):
    client, _, writes = camera
    with pytest.raises(PyEzvizError, match="weekday"):
        client.set_motion_detection_interval(day, slot, None)
    assert not writes


def test_clear_requires_advertised_eight_slots(camera, monkeypatch):
    client, _, writes = camera
    advertise(client, monkeypatch, "4")
    with pytest.raises(PyEzvizError, match="advertise"):
        client.set_motion_detection_interval(0, 0, None)
    assert not writes
