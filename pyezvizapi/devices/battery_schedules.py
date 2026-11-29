"""Android type-17 schedules for numeric battery work modes."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import time
from itertools import pairwise
import json
import re
from typing import TYPE_CHECKING, Any

from pyezvizapi.constants import BatteryCameraWorkMode
from pyezvizapi.devices.battery import (
    _MODE_KEY,
    _require_battery_inventory,
    _require_time_lapse_inactive,
    battery_work_mode_options,
)
from pyezvizapi.devices.firmware import integer_code
from pyezvizapi.exceptions import PyEzvizError

if TYPE_CHECKING:
    from pyezvizapi.client import EzvizClient

_BASE_PLAN = "/v3/devconfig/v2/base/plan"
_MINUTES_PER_DAY = 1440
_CLOCK = re.compile(r"(?:[01]?[0-9]|2[0-3]):[0-5][0-9]")
_EVENT_MODE = re.compile(r"mode:([0-9])")


@dataclass(frozen=True, slots=True)
class BatteryWorkSlot:
    """One device-local time range, with ISO weekdays (Monday=1, Sunday=7)."""

    start: time
    end: time
    weekdays: tuple[int, ...]
    mode: BatteryCameraWorkMode


def _plan_params(serial: str, channel: int, overnight: bool) -> dict[str, Any]:
    if type(channel) is not int or channel < 0:
        raise ValueError("channel must be a nonnegative integer")
    if type(overnight) is not bool:
        raise ValueError("overnight must be a bool")
    return {
        "deviceSerial": serial,
        "channelNo": channel,
        "timingPlanType": 17,
        "secondDayEnable": "true" if overnight else "false",
    }


def get_battery_work_schedule(
    client: EzvizClient, serial: str, *, channel: int, overnight: bool
) -> dict[str, Any] | None:
    """Read the type-17 plan group (or None for no plan) on the chosen editor route."""
    response = client._request_json(  # noqa: SLF001
        "GET", _BASE_PLAN, params=_plan_params(serial, channel, overnight)
    )
    client._ensure_ok(response, "Could not read battery work schedule")  # noqa: SLF001
    groups = response.get("timingPlanVos")
    if not isinstance(groups, list):
        raise PyEzvizError("Invalid battery work schedule response")
    if not groups:
        return None
    if (
        len(groups) != 1
        or not isinstance(group := groups[0], dict)
        or not isinstance(rows := group.get("timingBasicPlanVos"), list)
        or not all(isinstance(row, dict) for row in rows)
    ):
        raise PyEzvizError("Invalid battery work schedule group")
    return group


def _minutes(value: time) -> int:
    if not isinstance(value, time) or value.tzinfo is not None or value.second or value.microsecond:
        raise ValueError("Battery schedule times must be local wall times at minute precision")
    return value.hour * 60 + value.minute


def _encode_schedule(
    slots: Sequence[BatteryWorkSlot], modes: tuple[BatteryCameraWorkMode, ...], *, overnight: bool
) -> list[dict[str, Any]]:
    if len(slots) > 4:
        raise ValueError("A battery work schedule accepts at most four slots")
    intervals: list[list[tuple[int, int]]] = [[] for _ in range(7)]
    rows: list[dict[str, Any]] = []
    for slot in slots:
        if (
            not isinstance(slot, BatteryWorkSlot)
            or slot.mode not in modes
            or slot.mode is BatteryCameraWorkMode.CUSTOM
        ):
            raise ValueError("Each slot must use an advertised non-Custom battery work mode")
        days = slot.weekdays
        if (
            not isinstance(days, (list, tuple))
            or not days
            or any(type(day) is not int or not 1 <= day <= 7 for day in days)
            or len(set(days)) != len(days)
        ):
            raise ValueError("Slot weekdays must be distinct ISO weekdays (1-7)")
        start, end = _minutes(slot.start), _minutes(slot.end)
        if start == end or (end < start and not overnight):
            raise ValueError("Schedule range is empty or crosses midnight in a same-day editor")
        next_day = end < start
        for day in days:
            intervals[day - 1].append((start, _MINUTES_PER_DAY - 1 if next_day else end))
            if next_day:
                intervals[day % 7].append((0, end))
        rows.append(
            {
                "startTime": slot.start.isoformat(timespec="minutes"),
                "endTime": ("n" if next_day else "") + slot.end.isoformat(timespec="minutes"),
                "week": [str(day % 7) for day in sorted(days)],
                "eventArg": f"mode:{slot.mode.value}",
            }
        )
    for day_intervals in intervals:
        day_intervals.sort()
        if any(right >= next_left for (_, right), (next_left, _) in pairwise(day_intervals)):
            raise ValueError("Battery work schedule slots must not overlap or share an endpoint")
    return rows


def _custom_modes(serial: str, device_data: Mapping[str, Any]) -> tuple[BatteryCameraWorkMode, ...]:
    _require_battery_inventory(serial, device_data)
    modes = battery_work_mode_options(device_data)
    if BatteryCameraWorkMode.CUSTOM not in modes:
        raise PyEzvizError("Device does not advertise a Custom battery work schedule")
    return modes


def set_battery_work_schedule(
    client: EzvizClient,
    serial: str,
    slots: Sequence[BatteryWorkSlot],
    device_data: Mapping[str, Any],
    *,
    channel: int,
    overnight: bool,
) -> None:
    """Replace the schedule without changing the current battery work mode.

    To clear it, pass no slots after switching to a non-Custom mode. The
    selected Android editor determines whether overnight windows are legal.
    """
    data = _plan_params(serial, channel, overnight)
    modes = _custom_modes(serial, device_data)
    rows = _encode_schedule(slots, modes, overnight=overnight)
    data.update(enable=1, timingPlanQos=json.dumps(rows, separators=(",", ":")))
    with client._battery_config_lock:  # noqa: SLF001 - serialize the mode prerequisite and write
        _require_time_lapse_inactive(client, serial, device_data)
        if not rows:
            current = integer_code(
                client.get_dev_config(serial, channel, _MODE_KEY).get("valueInfo")
            )
            if not any(
                mode.value == current for mode in modes if mode is not BatteryCameraWorkMode.CUSTOM
            ):
                raise PyEzvizError("Select and confirm a non-Custom battery work mode first")
        response = client._request_json("PUT", _BASE_PLAN, data=data)  # noqa: SLF001
        client._ensure_ok(response, "Could not write battery work schedule")  # noqa: SLF001


def _read_slot(row: Mapping[str, Any]) -> BatteryWorkSlot:
    start, end, week, event = (row.get(key) for key in ("startTime", "endTime", "week", "eventArg"))
    if not (
        isinstance(start, str)
        and _CLOCK.fullmatch(start)
        and isinstance(end, str)
        and _CLOCK.fullmatch(end.removeprefix("n"))
        and isinstance(event, str)
        and (match := _EVENT_MODE.fullmatch(event))
        and isinstance(week, list)
    ):
        raise ValueError("Invalid battery schedule slot")
    begin = time.fromisoformat(start.zfill(5))
    finish = time.fromisoformat(end.removeprefix("n").zfill(5))
    if end.startswith("n") != (finish < begin):
        raise ValueError("Invalid battery schedule day boundary")
    codes = [integer_code(day) for day in week]
    if any(code is None or not 0 <= code <= 6 for code in codes):
        raise ValueError("Invalid battery schedule weekday")
    days = tuple(code or 7 for code in codes)
    return BatteryWorkSlot(begin, finish, days, BatteryCameraWorkMode(int(match[1])))


def activate_custom_battery_work_mode(
    client: EzvizClient,
    serial: str,
    device_data: Mapping[str, Any],
    *,
    channel: int,
    overnight: bool,
) -> None:
    """Select mode 4 only after reading a usable, enabled plan on the same channel."""
    modes = _custom_modes(serial, device_data)
    _plan_params(serial, channel, overnight)
    with client._battery_config_lock:  # noqa: SLF001 - serialize plan read and activation
        _require_time_lapse_inactive(client, serial, device_data)
        plan = get_battery_work_schedule(client, serial, channel=channel, overnight=overnight)
        problem = "Configure and enable a valid Custom battery work schedule first"
        if plan is None or not (
            plan.get("enable") is True or integer_code(plan.get("enable")) == 1
        ):
            raise PyEzvizError(problem)
        try:
            slots = [_read_slot(row) for row in plan["timingBasicPlanVos"]]
            if not _encode_schedule(slots, modes, overnight=overnight):
                raise ValueError("Empty battery schedule")
        except ValueError as err:
            raise PyEzvizError(problem) from err
        client.set_device_key_value(
            serial, channel, _MODE_KEY, str(BatteryCameraWorkMode.CUSTOM.value)
        )
