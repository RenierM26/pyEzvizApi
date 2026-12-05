"""Verify hour and weekday display controls using offline packed picture records."""

from struct import pack

import pytest

from pyezvizapi.exceptions import PyEzvizError
from tests.streaming.local.test_lan_osd_fields import (
    camera as camera,  # noqa: PLC0414 -- pytest fixture
    picture,
)


def display_record(*, hour=0, weekday=0):
    raw = bytearray(picture())
    raw[0x795] = weekday
    raw[0x797] = hour
    return bytes(raw)


def advertise(monkeypatch, client, *, hours="24Hour,12Hour", week="true"):
    xml = (
        f'<VideoPicAbility><OSD><OSDHourType opt="{hours}"/>'
        f"<Week><enabled>{week}</enabled></Week></OSD></VideoPicAbility>"
    )
    monkeypatch.setattr(client, "device_ability", lambda _: xml.encode())


@pytest.mark.parametrize(("old", "new"), [(0, 1), (1, 0)])
def test_hour_encoding_and_full_record_verification(camera, monkeypatch, old, new):
    client, reads, writes = camera
    advertise(monkeypatch, client)
    before, after = (display_record(hour=v, weekday=1) for v in (old, new))
    reads.extend([before, before, after, after])
    hours = (24, 12)
    assert client.timestamp_hour_format() == hours[old]
    client.set_timestamp_hour_format(hours[new])
    client.set_timestamp_hour_format(hours[new])
    assert not reads
    (write,) = writes
    assert (write.command_id, write.body_tail) == (0x110011, pack(">I", 1) + after)


@pytest.mark.parametrize(("old", "new"), [(False, True), (True, False)])
def test_weekday_encoding_and_full_record_verification(camera, monkeypatch, old, new):
    client, reads, writes = camera
    advertise(monkeypatch, client)
    before, after = (display_record(hour=1, weekday=v) for v in (old, new))
    reads.extend([before, before, after, after])
    assert client.weekday_visible() is old
    client.set_weekday_visible(new)
    client.set_weekday_visible(new)
    assert not reads
    (write,) = writes
    assert (write.command_id, write.body_tail) == (0x110011, pack(">I", 1) + after)


def test_lc1c_advertises_only_24_hour_format(camera, monkeypatch):
    client, reads, writes = camera
    advertise(monkeypatch, client, hours="24Hour")
    with pytest.raises(PyEzvizError, match="requested hour format"):
        client.set_timestamp_hour_format(12)
    reads.append(display_record())
    client.set_timestamp_hour_format(24)
    assert not reads and not writes


@pytest.mark.parametrize(
    ("method", "arg"),
    [
        ("set_timestamp_hour_format", 1),
        ("set_timestamp_hour_format", 24.0),
        ("set_timestamp_hour_format", True),
        ("set_weekday_visible", 1),
    ],
)
def test_invalid_arguments_before_any_io(camera, monkeypatch, method, arg):
    client, _, writes = camera
    monkeypatch.setattr(client, "device_ability", lambda _: pytest.fail("unexpected ability read"))
    with pytest.raises(PyEzvizError):
        getattr(client, method)(arg)
    assert not writes


def test_missing_capabilities_fail_closed(camera, monkeypatch):
    client, _, writes = camera
    monkeypatch.setattr(client, "device_ability", lambda _: b"<VideoPicAbility/>")
    with pytest.raises(PyEzvizError, match="weekday display"):
        client.set_weekday_visible(True)
    with pytest.raises(PyEzvizError, match="requested hour format"):
        client.set_timestamp_hour_format(24)
    assert not writes


@pytest.mark.parametrize(
    ("method", "args", "raw"),
    [
        ("timestamp_hour_format", (), display_record(hour=2)),
        ("set_timestamp_hour_format", (12,), display_record(hour=2)),
        ("weekday_visible", (), display_record(weekday=255)),
        ("set_weekday_visible", (False,), display_record(weekday=2)),
        ("set_timestamp_hour_format", (12,), display_record()[:-1]),
        ("set_weekday_visible", (True,), display_record() + b"suffix"),
    ],
)
def test_unrecognized_record_or_value_prevents_write(camera, monkeypatch, method, args, raw):
    client, reads, writes = camera
    advertise(monkeypatch, client)
    reads.append(raw)
    with pytest.raises(PyEzvizError):
        getattr(client, method)(*args)
    assert not writes


def test_unadvertised_start_mode_prevents_write(camera, monkeypatch):
    client, reads, writes = camera
    advertise(monkeypatch, client, hours="24Hour")
    reads.append(display_record(hour=1))
    with pytest.raises(PyEzvizError, match="current hour format"):
        client.set_timestamp_hour_format(24)
    assert not writes


@pytest.mark.parametrize(
    ("field", "arg", "expected"),
    [
        ("set_weekday_visible", True, display_record(weekday=1)),
        ("set_timestamp_hour_format", 12, display_record(hour=1)),
    ],
)
def test_readback_needs_exact_match_including_unrelated_fields(
    camera, monkeypatch, field, arg, expected
):
    client, reads, writes = camera
    advertise(monkeypatch, client)
    changed = bytearray(expected)
    changed[-1] ^= 1
    reads.extend([display_record(), bytes(changed)])
    with pytest.raises(PyEzvizError, match="read-back did not match"):
        getattr(client, field)(arg)
    assert len(writes) == 1
