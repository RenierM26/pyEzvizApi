"""Camera clock evidence for individual image events, without host-local inference."""

import datetime as dt
from zoneinfo import ZoneInfo

import pytest

from pyezvizapi import parse_alarm_timestamp, parse_camera_timezone
from pyezvizapi._shared.alarm_time import parse_timezone_value

INSTANT = dt.datetime(2026, 11, 8, 10, tzinfo=dt.UTC)


@pytest.mark.parametrize(
    ("value", "minutes"),
    [
        ("UTC+02:00", 120),
        (" gmt-5 ", -300),
        ("+0545", 345),
        ("-03:30", -210),
        ("2", 120),
        (2, 120),
        (120, 120),
        (7200, 120),
        (0, 0),
        ("UTC+0", 0),
        (-14, -840),
        (15, 15),
        (-1439, -1439),
        (-1441, -24),
        (86399, 1439),
    ],
)
def test_camera_offsets_match_rendered_poll_clock(value, minutes):
    zone = parse_camera_timezone(value)
    assert isinstance(zone, dt.timezone)
    assert zone.utcoffset(None) == dt.timedelta(minutes=minutes)
    assert zone == parse_timezone_value(value)
    wall_time = INSTANT.astimezone(zone).replace(tzinfo=None)
    assert parse_alarm_timestamp(wall_time.isoformat(), zone) == INSTANT
    assert parse_alarm_timestamp(wall_time, zone) == INSTANT


def test_named_camera_zone_uses_rules_at_event_time():
    zone = parse_camera_timezone("Europe/Paris")
    assert isinstance(zone, ZoneInfo)
    assert zone == parse_timezone_value("Europe/Paris")
    winter = parse_alarm_timestamp("2026-01-15 12:00:00", zone)
    summer = parse_alarm_timestamp("2026-07-15 12:00:00", zone)
    assert winter == dt.datetime(2026, 1, 15, 11, tzinfo=dt.UTC)
    assert summer == dt.datetime(2026, 7, 15, 10, tzinfo=dt.UTC)
    fixed = parse_camera_timezone("UTC+01:00")
    assert parse_alarm_timestamp("2026-07-15 12:00:00", fixed) == dt.datetime(
        2026, 7, 15, 11, tzinfo=dt.UTC
    )


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        2.0,
        {},
        1440,
        -1440,
        86400,
        -86400,
        10**1000,
        "",
        "EST",
        "UTC",
        "GMT",
        "UTC+24:00",
        "+0260",
        "+2:0",
        "Unknown/Zone",
        "/absolute",
        "../zone",
        "UTC+02:00" + " " * 128,
        "UTC+\uff10\uff10:\uff10\uff10",
        "UTC+02GMT",
        "GMTUTC+2",
    ],
)
def test_unresolved_zone_never_supplies_a_host_offset(value):
    assert parse_camera_timezone(value) is None
    assert parse_alarm_timestamp(
        "2026-11-08 12:00:00", parse_camera_timezone(value)
    ) == dt.datetime(2026, 11, 8, 12)


def test_legacy_fallback_and_tolerant_offset_parsing_are_preserved():
    assert parse_timezone_value("Unknown/Zone") == parse_timezone_value(None)
    assert parse_timezone_value(None) is not None
    assert parse_timezone_value("GMTUTC+2") == dt.timezone(dt.timedelta(hours=2))
    assert parse_timezone_value("UTC+\uff10\uff12:\uff10\uff10") == dt.timezone(
        dt.timedelta(hours=2)
    )


@pytest.mark.parametrize(
    "raw",
    [
        1794132000,
        "1794132000",
        1794132000000,
        "1794132000000",
        "2026-11-08T10:00:00Z",
        "2026-11-08 12:00:00+02:00",
        "2026-11-08T05:00:00-0500",
        INSTANT,
    ],
)
def test_explicit_instants_do_not_move_with_camera_zone(raw):
    for zone in (None, parse_camera_timezone("GMT-5"), parse_camera_timezone("Europe/Paris")):
        stamp = parse_alarm_timestamp(raw, zone)
        assert stamp == INSTANT and stamp.tzinfo is dt.UTC


def test_fractional_fields_and_original_wall_clock():
    expected = INSTANT.replace(microsecond=123000)
    assert parse_alarm_timestamp("1794132000123") == expected
    wall = parse_alarm_timestamp("2026-11-08 12:00:00.123")
    assert wall == dt.datetime(2026, 11, 8, 12, 0, 0, 123000)
    assert parse_alarm_timestamp(wall, parse_camera_timezone(120)) == expected
    assert wall.tzinfo is None


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        0,
        "0",
        -1,
        "-1",
        1.5,
        "1.5",
        "",
        "n/a",
        [],
        10**1000,
        "0001-01-01T01:00:00+02:00",
        "9999-12-31T23:00:00-02:00",
    ],
)
def test_invalid_event_time_is_not_usable_ordering_evidence(value):
    assert parse_alarm_timestamp(value) is None
