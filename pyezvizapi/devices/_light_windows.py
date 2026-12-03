"""Type-11 weekly clock windows used by Android's RegularBrightnessDetail."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import itertools
import re
from typing import TypedDict

from pyezvizapi.exceptions import PyEzvizError

_MAX_WINDOWS = 4
_DAY = 24 * 60
_WEEK = 7 * _DAY
_CLOCK = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")


class ScheduledLightWindow(TypedDict):
    """One legacy scheduled light window in device-local time."""

    week: str
    startTime: str
    endTime: str


class ScheduledLightPlan(TypedDict):
    """Legacy scheduled light state and windows."""

    enabled: bool
    windows: list[ScheduledLightWindow]


def _minutes(clock: str) -> int:
    if not isinstance(clock, str) or not _CLOCK.fullmatch(clock):
        raise ValueError("Expected a zero-padded 24-hour clock time (HH:MM)")
    return 60 * int(clock[:2]) + int(clock[3:])


def _intervals(window: ScheduledLightWindow) -> list[tuple[int, int]]:
    start = _minutes(window["startTime"])
    end_time = window["endTime"]
    if not isinstance(end_time, str):
        raise ValueError("Invalid scheduled light end time")
    end = _minutes(end_time.removeprefix("n")) + (_DAY if end_time.startswith("n") else 0)
    if not 0 < end - start <= _DAY:
        raise ValueError("A scheduled light window must last more than zero and at most 24 hours")
    week = window["week"]
    if not re.fullmatch(r"[0-6](?:,[0-6]){0,6}", week):
        raise ValueError("Expected weekdays 0 (Monday) through 6 (Sunday)")
    days = week.split(",")
    if len(set(days)) != len(days):
        raise ValueError("Duplicate weekday in light window")
    # Split Sunday overnight at the week boundary to detect overlaps with Monday.
    spans = []
    for day in days:
        offset = int(day) * _DAY
        spans.append((offset + start, min(offset + end, _WEEK)))
        if offset + end > _WEEK:
            spans.append((0, offset + end - _WEEK))
    return spans


def make_window(weekdays: Sequence[int], start_time: str, end_time: str) -> ScheduledLightWindow:
    """Build an editor row from explicit weekdays and a possibly next-day end clock."""
    if (
        not isinstance(weekdays, Sequence)
        or isinstance(weekdays, (str, bytes, bytearray))
        or not 1 <= len(weekdays) <= 7
        or any(type(day) is not int or not 0 <= day <= 6 for day in weekdays)
    ):
        raise ValueError("Expected one to seven weekday numbers (Monday=0)")
    window: ScheduledLightWindow = {
        "week": ",".join(str(day) for day in sorted(weekdays)),
        "startTime": start_time,
        "endTime": end_time,
    }
    _intervals(window)
    return window


def validate_windows(windows: list[ScheduledLightWindow]) -> None:
    if len(windows) > _MAX_WINDOWS:
        raise ValueError("At most four scheduled light windows are supported")
    spans = sorted(span for window in windows for span in _intervals(window))
    if any(right[0] < left[1] for left, right in itertools.pairwise(spans)):
        raise ValueError("Scheduled light windows overlap")


def _read_window(row: object, *, for_write: bool) -> ScheduledLightWindow:
    if not isinstance(row, Mapping):
        raise PyEzvizError("Invalid scheduled light window")
    times = row.get("timeVos")
    if not isinstance(times, list) or len(times) != 1 or not isinstance(times[0], Mapping):
        raise PyEzvizError("Cannot round-trip scheduled light windows")
    if for_write and (
        row.keys() != {"week", "timeVos"} or times[0].keys() != {"startTime", "endTime"}
    ):
        raise PyEzvizError("Cannot replace unrecognized scheduled light window fields")
    week, start, end = row.get("week"), times[0].get("startTime"), times[0].get("endTime")
    if not (
        isinstance(week, str)
        and week
        and isinstance(start, str)
        and start
        and isinstance(end, str)
        and end
    ):
        raise PyEzvizError("Invalid scheduled light window")
    return {"week": week, "startTime": start, "endTime": end}


def read_plan(data: object, *, for_write: bool) -> ScheduledLightPlan:
    """Decode the GET envelope; only permit a full-plan PUT for losslessly editable rows."""
    plans = data.get("timingPlanInfos") if isinstance(data, Mapping) else None
    if not isinstance(plans, list) or len(plans) != 1 or not isinstance(plans[0], Mapping):
        raise PyEzvizError("Expected one legacy scheduled light plan")
    plan = plans[0]
    if for_write and plan.keys() != {"enable", "timingPlanInfos"}:
        raise PyEzvizError("Cannot replace unrecognized scheduled light plan fields")
    enabled, rows = plan.get("enable"), plan.get("timingPlanInfos")
    if type(enabled) is not int or enabled not in (0, 1) or not isinstance(rows, list):
        raise PyEzvizError("Invalid scheduled light plan")
    windows = [_read_window(row, for_write=for_write) for row in rows]
    if for_write:
        try:
            validate_windows(windows)
        except ValueError as err:
            raise PyEzvizError(f"Cannot edit reported light plan: {err}") from err
    return {"enabled": bool(enabled), "windows": windows}


def index_of(windows: list[ScheduledLightWindow], expected: ScheduledLightWindow) -> int:
    """Never turn a stale position or missing match into an edit of a different row."""
    if windows.count(expected) != 1:
        raise PyEzvizError("Expected light window no longer matches a unique row")
    return windows.index(expected)
