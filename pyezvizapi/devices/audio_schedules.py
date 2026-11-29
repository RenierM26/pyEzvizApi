"""The Android warning-sound editors: an IoT feature and a separate legacy timer."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import time
from itertools import pairwise
import json
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from pyezvizapi.constants import SoundMode, SupportExt
from pyezvizapi.devices.capabilities import SupportExtView
from pyezvizapi.exceptions import PyEzvizError

if TYPE_CHECKING:
    from pyezvizapi.client import EzvizClient

_SOUND_PLAN = "SoundPlan"
_SOUND_DOMAIN = "SoundSetting"
_BASE_PLAN = "/v3/devconfig/v2/base/plan"
_MAX_SLOTS = 4
_DAY_MINUTES = 1440
_WEEK_MINUTES = 7 * _DAY_MINUTES


@dataclass(frozen=True, slots=True)
class AlarmSoundSlot:
    """A weekly slot in device-local time with ISO weekdays (Monday=1, Sunday=7)."""

    start: time
    end: time
    weekdays: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class LegacyAlarmSoundSlot(AlarmSoundSlot):
    """Legacy slot with a tone or a recording ID and its display name."""

    voice_index: int
    voice_name: str


def _minute(value: time) -> int:
    if not isinstance(value, time) or value.second or value.microsecond or value.tzinfo is not None:
        raise ValueError("Warning sound times must be local and at minute precision")
    return value.hour * 60 + value.minute


def _schedule(
    slots: Sequence[AlarmSoundSlot], *, overnight: bool
) -> list[tuple[AlarmSoundSlot, int]]:
    if len(slots) > _MAX_SLOTS:
        raise ValueError("A warning sound schedule supports at most four slots")
    encoded = []
    intervals: list[tuple[int, int]] = []
    for slot in slots:
        if not isinstance(slot, AlarmSoundSlot):
            raise ValueError("Expected an AlarmSoundSlot")
        start, end = _minute(slot.start), _minute(slot.end)
        if (
            not isinstance(slot.weekdays, tuple)
            or not slot.weekdays
            or any(type(day) is not int or not 1 <= day <= 7 for day in slot.weekdays)
            or len(set(slot.weekdays)) != len(slot.weekdays)
        ):
            raise ValueError("Use unique ISO weekdays from 1 to 7")
        if not overnight and end <= start:
            raise ValueError("A modern warning sound slot must end later on the same day")
        duration = end - start
        if duration <= 0:
            duration += _DAY_MINUTES
        for day in slot.weekdays:
            left = (day - 1) * _DAY_MINUTES + start
            right = left + duration
            intervals.append((left, min(right, _WEEK_MINUTES)))
            if right > _WEEK_MINUTES:
                intervals.append((0, right - _WEEK_MINUTES))
        encoded.append((slot, duration))

    intervals.sort()
    if any(right > next_left for (_, right), (next_left, _) in pairwise(intervals)):
        raise ValueError("Warning sound slots must not overlap")
    return encoded


def get_alarm_sound_plan(client: EzvizClient, serial: str) -> dict[str, Any]:
    """Read the modern Video/1 SoundPlan object on an advertising product."""
    response = client.get_device_feature_value(
        serial, "Video", _SOUND_DOMAIN, _SOUND_PLAN, local_index="1"
    )
    data = response.get("data")
    if (
        not isinstance(data, dict)
        or not isinstance(rows := data.get("plan"), list)
        or not all(isinstance(row, dict) for row in rows)
    ):
        raise PyEzvizError("Missing or invalid warning sound plan")
    return data


def get_alarm_sound_plan_enabled(client: EzvizClient, serial: str) -> bool | None:
    """Return the reported plan flag, or None if the device does not report it."""
    value = get_alarm_sound_plan(client, serial).get("enabled")
    return value if type(value) is bool else None


def _set_alarm_sound_plan(client: EzvizClient, serial: str, plan: dict[str, Any]) -> None:
    client.set_iot_feature(serial, "Video", "1", _SOUND_DOMAIN, _SOUND_PLAN, {"value": plan})


def set_alarm_sound_plan_enabled(client: EzvizClient, serial: str, enabled: bool) -> None:
    """Toggle the modern plan without replacing its schedule or global alarm mode."""
    if type(enabled) is not bool:
        raise ValueError("enabled must be a bool")
    plan = get_alarm_sound_plan(client, serial)
    if enabled and not plan["plan"]:
        raise PyEzvizError("Configure a warning sound schedule before enabling the plan")
    if plan.get("enabled") is not enabled:
        _set_alarm_sound_plan(client, serial, {**plan, "enabled": enabled})


def set_alarm_sound_plan_schedule(
    client: EzvizClient, serial: str, slots: Sequence[AlarmSoundSlot], *, enabled: bool = True
) -> None:
    """Replace the modern schedule, preserving reported top-level sibling fields."""
    if type(enabled) is not bool:
        raise ValueError("enabled must be a bool")
    rows = [
        {
            "repeatPeriod": list(slot.weekdays),
            "startTime": slot.start.isoformat(),
            "sustain": duration,
            "enabled": True,
            "action": [{"actionType": _SOUND_PLAN, "startValue": True}],
        }
        for slot, duration in _schedule(slots, overnight=False)
    ]
    if enabled and not rows:
        raise ValueError("Pass enabled=False to clear the warning sound schedule")
    current = get_alarm_sound_plan(client, serial)
    _set_alarm_sound_plan(client, serial, {**current, "plan": rows, "enabled": enabled})


def _legacy_params(serial: str, channel: int) -> dict[str, Any]:
    if type(channel) is not int or channel < 0:
        raise ValueError("channel must be a nonnegative integer")
    return {
        "deviceSerial": serial,
        "channelNo": channel,
        "timingPlanType": 7,
        "secondDayEnable": "true",
    }


def _require_legacy_plan(camera_data: Mapping[str, Any]) -> None:
    support = SupportExtView.from_camera_data(camera_data)
    if str(support.get(str(SupportExt.SupportCustomVoicePlan.value))).strip() != "1":
        raise PyEzvizError("Device does not advertise the legacy warning sound schedule")


def get_legacy_alarm_sound_plan(
    client: EzvizClient, serial: str, *, channel: int
) -> dict[str, Any] | None:
    """Read the type-7 plan, returning its raw group or None for an empty response list."""
    response = client._request_json("GET", _BASE_PLAN, params=_legacy_params(serial, channel))  # noqa: SLF001
    client._ensure_ok(response, "Could not read the legacy warning sound schedule")  # noqa: SLF001
    groups = response.get("timingPlanVos")
    if not isinstance(groups, list):
        raise PyEzvizError("Invalid legacy warning sound schedule response")
    if not groups:
        return None
    if (
        len(groups) != 1
        or not isinstance(group := groups[0], dict)
        or not isinstance(rows := group.get("timingBasicPlanVos"), list)
        or not all(isinstance(row, dict) for row in rows)
    ):
        raise PyEzvizError("Invalid legacy warning sound schedule group")
    return group


def _legacy_slot(slot: AlarmSoundSlot) -> dict[str, Any]:
    if (
        not isinstance(slot, LegacyAlarmSoundSlot)
        or type(slot.voice_index) is not int
        or slot.voice_index <= 0
        or not isinstance(slot.voice_name, str)
        or not slot.voice_name.strip()
        or not slot.voice_name.isprintable()
    ):
        raise ValueError("Legacy warning sound slots require a valid voice index and name")
    start, end = (t.isoformat(timespec="minutes") for t in (slot.start, slot.end))
    return {
        "startTime": start,
        "endTime": f"n{end}" if end <= start else end,
        "week": [str(day % 7) for day in sorted(slot.weekdays)],
        "eventArg": f"index:{slot.voice_index} content:{slot.voice_name}",
    }


def set_legacy_alarm_sound_plan(
    client: EzvizClient,
    serial: str,
    slots: Sequence[LegacyAlarmSoundSlot],
    camera_data: Mapping[str, Any],
    *,
    channel: int,
    enabled: bool = True,
) -> None:
    """Replace a type-7 plan; this does not select global mode 4.

    Use the owner account on a device offering the legacy editor. The caller
    must verify each voice index and its name for this device before writing.
    """
    _require_legacy_plan(camera_data)
    if type(enabled) is not bool:
        raise ValueError("enabled must be a bool")
    rows = [_legacy_slot(slot) for slot, _ in _schedule(slots, overnight=True)]
    if enabled and not rows:
        raise ValueError("Pass enabled=False to clear the warning sound schedule")
    data = _legacy_params(serial, channel)
    data.update(enable=int(enabled), timingPlanQos=json.dumps(rows, separators=(",", ":")))
    response = client._request_json("PUT", _BASE_PLAN, data=data)  # noqa: SLF001
    client._ensure_ok(response, "Could not write the legacy warning sound schedule")  # noqa: SLF001


def activate_legacy_alarm_sound_plan(
    client: EzvizClient, serial: str, camera_data: Mapping[str, Any], *, channel: int
) -> None:
    """Select global mode 4 only after reading a nonempty, enabled type-7 plan."""
    _require_legacy_plan(camera_data)
    plan = get_legacy_alarm_sound_plan(client, serial, channel=channel)
    enabled = plan.get("enable") if plan else None
    if (
        plan is None
        or not (enabled is True or (type(enabled) in (int, str) and enabled in (1, "1")))
        or not (rows := plan["timingBasicPlanVos"])
        or not all(
            all(
                isinstance(row.get(key), str) and row[key]
                for key in ("startTime", "endTime", "eventArg")
            )
            and isinstance(row.get("week"), list)
            and bool(row["week"])
            for row in rows
        )
    ):
        raise PyEzvizError("Configure and enable a legacy warning sound schedule first")
    response = client._request_json(  # noqa: SLF001
        "PUT",
        f"/v3/devices/{quote(serial, safe='')}/alarm/sound",
        params={"enable": 1, "soundType": SoundMode.PLAN.value, "voiceId": 0},
    )
    client._ensure_ok(response, "Could not activate the legacy warning sound schedule")  # noqa: SLF001
