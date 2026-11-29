"""Battery settings and reported telemetry traced in EZVIZ Android."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from pyezvizapi.constants import BatteryCameraWorkMode, SupportExt
from pyezvizapi.devices.capabilities import SupportExtView
from pyezvizapi.devices.features import optionals_mapping, resolve_channel
from pyezvizapi.devices.firmware import integer_code
from pyezvizapi.exceptions import PyEzvizError

if TYPE_CHECKING:
    from pyezvizapi.client import EzvizClient

_MODE_KEY = "batteryCameraWorkMode"
_LEGACY = {"3": 2, "5": 5, "2": 1, "1": 0, "4": 3, "10": 4}
_MODERN = {"8": 7, "2": 5, "9": 1, "1": 3, "3": 2, "10": 4}
_SD7 = {"1": 2, "2": 5}


@dataclass(frozen=True, slots=True)
class BatteryTelemetry:
    """Reported charge percentage and raw supply/status codes, without defaults."""

    percentage: int | None
    power_type: int | None
    power_status: int | None

    @property
    def charging(self) -> bool | None:
        """Report charging for the app's recognized charging/full cases."""
        if self.power_type == 1 and self.power_status in (1, 2):
            return self.power_status == 1
        return None


def battery_telemetry(device_data: Mapping[str, Any]) -> BatteryTelemetry:
    """Decode the device snapshot without fetching anything or clamping bad readings."""
    options = optionals_mapping(device_data)
    level = integer_code(options.get("powerRemaining"))
    return BatteryTelemetry(
        level if level is not None and 0 <= level <= 100 else None,
        integer_code(options.get("powerType")),
        integer_code(options.get("powerStatus")),
    )


def reported_battery_work_mode(device_data: Mapping[str, Any]) -> BatteryCameraWorkMode:
    """Decode the legacy numeric field; enum names are not universal UI labels."""
    code = integer_code(optionals_mapping(device_data).get(_MODE_KEY))
    try:
        return BatteryCameraWorkMode(code)
    except ValueError:
        return BatteryCameraWorkMode.UNKNOWN


def _tokens(view: SupportExtView, capability: int) -> set[str]:
    value = view.get(str(capability))
    if type(value) not in (int, str) or str(value).strip() in ("", "0", "-1"):
        return set()
    return {token for item in str(value).split(",") if (token := item.strip())}


def battery_work_mode_options(
    device_data: Mapping[str, Any],
) -> tuple[BatteryCameraWorkMode, ...]:
    """Return advertised numeric choices, not inferred from the current state.

    Lock categories have a separate profile-backed picker and are excluded
    conservatively. A custom choice also needs a configured plan to select it.
    """
    info = device_data.get("deviceInfos", device_data)
    category = device_data.get("device_category")
    if category is None and isinstance(info, Mapping):
        category = info.get("deviceCategory")
    if category in ("DoorLock", "VideoLock"):
        return ()
    support = SupportExtView.from_camera_data(device_data)
    for capability, codes in (
        (SupportExt.SupportNewWorkMode.value, _MODERN),
        (SupportExt.SupportWorkModeList.value, _LEGACY),
        (797, _SD7),
    ):
        tokens = _tokens(support, capability)
        if tokens:
            if codes is _MODERN and "2" in tokens:
                tokens.discard("9")
            return tuple(
                BatteryCameraWorkMode(code) for token, code in codes.items() if token in tokens
            )
    return ()


def set_battery_work_mode(
    client: EzvizClient, serial: str, mode: BatteryCameraWorkMode, device_data: Mapping[str, Any]
) -> None:
    """Select an advertised non-custom mode via Android's query-based route."""
    if not isinstance(mode, BatteryCameraWorkMode):
        raise ValueError("mode must be a BatteryCameraWorkMode")
    info = device_data.get("deviceInfos", device_data)
    if isinstance(info, Mapping) and info.get("deviceSerial", serial) != serial:
        raise ValueError("Battery inventory must match the requested device")
    if mode not in battery_work_mode_options(device_data):
        raise PyEzvizError("Device does not advertise the requested battery work mode")
    if mode is BatteryCameraWorkMode.CUSTOM:
        raise PyEzvizError("Custom work mode requires a configured device schedule")
    client.set_device_key_value(serial, resolve_channel(device_data), _MODE_KEY, str(mode.value))


class BatteryEnergyMode(StrEnum):
    """Separate EnergyModeCfg options for supported lock profiles."""

    STANDARD = "normal"
    SAVING = "super-saving"
    CUSTOM = "user"


def get_battery_energy_mode(client: EzvizClient, serial: str) -> BatteryEnergyMode | None:
    """Read Video/1 EnergyModeCfg on a device whose product profile exposes it."""
    data = client.get_device_feature_value(serial, "Video", "EnergySaving", "EnergyModeCfg").get(
        "data"
    )
    if not isinstance(data, Mapping) or not isinstance(value := data.get("energyMode"), str):
        return None
    try:
        return BatteryEnergyMode(value)
    except ValueError:
        return None


def set_battery_energy_mode(client: EzvizClient, serial: str, mode: BatteryEnergyMode) -> None:
    """Set the profile-backed energy mode; callers must confirm profile support."""
    if not isinstance(mode, BatteryEnergyMode):
        raise ValueError("mode must be a BatteryEnergyMode")
    client.set_iot_feature(
        serial, "Video", "1", "EnergySaving", "EnergyModeCfg", {"value": {"energyMode": mode.value}}
    )


def get_battery_status(
    client: EzvizClient, serial: str, *, global_resource: bool = False
) -> dict[str, Any]:
    """Read BatteryStatus from the profile-selected route, without guessing a fallback."""
    resource, index = ("global", "0") if global_resource else ("Video", "1")
    data = client.get_device_feature_value(
        serial, resource, "BatteryMgr", "BatteryStatus", local_index=index
    ).get("data")
    if not isinstance(data, dict):
        raise PyEzvizError("Invalid battery status response")
    return data


def get_battery_details(client: EzvizClient, serial: str) -> tuple[dict[str, Any], ...]:
    """Read the per-battery details/health rows on a profile exposing BatteryDetails."""
    data = client.get_device_feature_value(serial, "Video", "PowerMgr", "BatteryDetails").get(
        "data"
    )
    if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
        raise PyEzvizError("Invalid battery details response")
    return tuple(data)


def get_advanced_power_saving(client: EzvizClient, serial: str) -> dict[str, Any]:
    """Read the configuration on a profile exposing Video/1 AdvancedPowerSavingParam."""
    data = client.get_device_feature_value(
        serial, "Video", "PowerMgr", "AdvancedPowerSavingParam"
    ).get("data")
    if not isinstance(data, dict) or type(data.get("enabled")) is not bool:
        raise PyEzvizError("Invalid advanced power saving configuration")
    return data


def set_advanced_power_saving(
    client: EzvizClient, serial: str, *, enabled: bool | None = None, threshold: int | None = None
) -> None:
    """Patch the low-battery saving switch or threshold, retaining other policy fields."""
    if enabled is None and threshold is None:
        raise ValueError("Specify enabled or threshold")
    if enabled is not None and type(enabled) is not bool:
        raise ValueError("enabled must be a bool")
    if threshold is not None and (type(threshold) is not int or threshold not in (10, 20, 30, 40)):
        raise ValueError("threshold must be 10, 20, 30, or 40 percent")
    with client._battery_config_lock:  # noqa: SLF001 - serialize whole-object writes
        current = get_advanced_power_saving(client, serial)
        updated = dict(current)
        if enabled is not None:
            updated["enabled"] = enabled
        if threshold is not None:
            policy = current.get("lowPriorityPolicy")
            if not updated["enabled"] or not isinstance(policy, dict):
                raise PyEzvizError("Threshold requires an enabled, reported low-battery policy")
            updated["lowPriorityPolicy"] = {**policy, "rsocThreshold": threshold}
        if updated != current:
            client.set_iot_feature(
                serial, "Video", "1", "PowerMgr", "AdvancedPowerSavingParam", {"value": updated}
            )
