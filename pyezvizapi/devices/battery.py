"""Battery settings and reported telemetry traced in EZVIZ Android."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from pyezvizapi._shared.coercion import decode_json
from pyezvizapi.constants import BatteryCameraWorkMode, DeviceSwitchType, SupportExt
from pyezvizapi.devices.capabilities import SupportExtView
from pyezvizapi.devices.features import optionals_mapping
from pyezvizapi.devices.firmware import integer_code
from pyezvizapi.devices.observation import power_state
from pyezvizapi.devices.payload import switch_rows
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
        if self.power_type in (0, 1, 2):
            if self.power_status in (1, 2):
                return self.power_status == 1
            if self.power_type in (0, 2) and self.power_status == 0:
                return True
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


def _work_mode_family(device_data: Mapping[str, Any]) -> tuple[int, set[str]] | None:
    info = device_data.get("deviceInfos", device_data)
    category = device_data.get("device_category")
    if category is None and isinstance(info, Mapping):
        category = info.get("deviceCategory")
    if category in ("DoorLock", "VideoLock"):
        return None
    support = SupportExtView.from_camera_data(device_data)
    for family in (SupportExt.SupportNewWorkMode.value, SupportExt.SupportWorkModeList.value, 797):
        if tokens := _tokens(support, family):
            return family, tokens
    return None


def battery_work_mode_options(
    device_data: Mapping[str, Any],
) -> tuple[BatteryCameraWorkMode, ...]:
    """Return advertised numeric choices, not inferred from current state.

    Lock categories have a separate profile-backed picker and are excluded
    conservatively. A custom choice also needs a configured plan to select it.
    """
    family = _work_mode_family(device_data)
    if family is None:
        return ()
    capability, tokens = family
    if capability == SupportExt.SupportNewWorkMode.value:
        codes = _MODERN
        if "2" in tokens:
            tokens.discard("9")
    else:
        codes = _LEGACY if capability == SupportExt.SupportWorkModeList.value else _SD7
    return tuple(BatteryCameraWorkMode(code) for token, code in codes.items() if token in tokens)


def _require_battery_inventory(serial: str, device_data: Mapping[str, Any]) -> None:
    info = device_data.get("deviceInfos", device_data)
    if isinstance(info, Mapping) and info.get("deviceSerial", serial) != serial:
        raise ValueError("Battery inventory must match the requested device")


def _battery_product_profile(client: EzvizClient, serial: str) -> Mapping[str, Any]:
    page = client.get_page_list()
    devices = page.get("deviceInfos") if isinstance(page, Mapping) else None
    matches = [
        row
        for row in (devices if isinstance(devices, list) else ())
        if isinstance(row, Mapping) and row.get("deviceSerial") == serial
    ]
    if len(matches) != 1:
        raise PyEzvizError("Missing or ambiguous device for the battery product profile")
    model, version = matches[0].get("deviceType"), matches[0].get("version")
    if not (isinstance(model, str) and model and isinstance(version, str) and version):
        raise PyEzvizError("Missing device type or firmware for the battery product profile")
    products = page.get("PRODUCTS_INFO")
    key = f"PV(productId={model}, version={version})"
    product = products.get(key) if isinstance(products, Mapping) else None
    profile = decode_json(product.get("profile")) if isinstance(product, Mapping) else None
    if not isinstance(profile, Mapping):
        raise PyEzvizError("Missing or invalid battery product profile")
    return profile


def _profile_points(value: object) -> list[Mapping[str, Any]]:
    if not isinstance(value, list) or not all(
        isinstance(row, Mapping) and isinstance(row.get("identifier"), str) and row["identifier"]
        for row in value
    ):
        raise PyEzvizError("Invalid battery product profile definition")
    return value


def _profile_supports_time_lapse(profile: Mapping[str, Any]) -> bool:
    # The app checks the Video/1 definition independently of the devconfig channel.
    for resource in _profile_points(profile.get("resources")):
        if resource["identifier"] != "Video":
            continue
        indexes = resource.get("localIndex")
        if (
            not isinstance(indexes, list)
            or not indexes
            or any((code := integer_code(index)) is None or code < 0 for index in indexes)
        ):
            raise PyEzvizError("Invalid battery product profile local index")
        if not any(integer_code(index) == 1 for index in indexes):
            continue
        for domain in _profile_points(resource.get("domains")):
            if domain["identifier"] != "BatCustomSpecial":
                continue
            # Android's support lookup checks all three definition lists.
            for section in ("props", "actions", "events"):
                if any(
                    point["identifier"] == "TimeLapseMode"
                    for point in _profile_points(domain.get(section, []))
                ):
                    return True
    return False


def _require_time_lapse_inactive(client: EzvizClient, serial: str) -> None:
    # FEATURE_INFO can omit a supported property. Resolve support from the
    # current firmware profile, then check the live value before writing.
    profile = _battery_product_profile(client, serial)
    if (
        _profile_supports_time_lapse(profile)
        and get_battery_time_lapse(client, serial)["enable"] != 0
    ):
        raise PyEzvizError("Turn off time-lapse before changing the battery work mode")


def _battery_work_channel(device_data: Mapping[str, Any], channel: int | None) -> int:
    if channel is not None:
        if type(channel) is not int or channel < 0:
            raise ValueError("channel must be a nonnegative integer")
        return channel
    for key in ("channelNo", "channel_no"):
        candidate = integer_code(device_data.get(key))
        if candidate is not None and candidate >= 0:
            return candidate
    return 1


def set_battery_work_mode(
    client: EzvizClient,
    serial: str,
    mode: BatteryCameraWorkMode,
    device_data: Mapping[str, Any],
    *,
    channel: int | None = None,
) -> None:
    """Select an advertised non-Custom mode on the specified devconfig channel.

    When omitted, use the top-level inventory channel (including 0), or 1 if
    absent. Pass the same explicit channel used to configure a Custom plan.
    Check the current product profile and require time-lapse to be off if supported.
    """
    channel = _battery_work_channel(device_data, channel)
    if not isinstance(mode, BatteryCameraWorkMode):
        raise ValueError("mode must be a BatteryCameraWorkMode")
    _require_battery_inventory(serial, device_data)
    if mode not in battery_work_mode_options(device_data):
        raise PyEzvizError("Device does not advertise the requested battery work mode")
    if mode is BatteryCameraWorkMode.CUSTOM:
        raise PyEzvizError("Custom work mode requires a configured device schedule")
    with client._battery_config_lock:  # noqa: SLF001 - serialize with Custom schedule edits
        _require_time_lapse_inactive(client, serial)
        client.set_device_key_value(serial, channel, _MODE_KEY, str(mode.value))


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


def get_battery_details(
    client: EzvizClient, serial: str, *, resource_identifier: str = "Video", local_index: str = "1"
) -> tuple[dict[str, Any], ...]:
    """Read the per-battery details/health rows from the selected profile resource."""
    data = client.get_device_feature_value(
        serial, resource_identifier, "PowerMgr", "BatteryDetails", local_index=local_index
    ).get("data")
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


_WAKEUP_INTERVALS = (4, 8, 20, 40, 60, 180, 300)
_LEGACY_WAKEUP_INTERVALS = (*range(4, 60, 4), 60, 120, 180, 240, 300)
_TIME_LAPSE_INTERVALS = (4, 12, 24, 60, 300)
_PEAK_SWITCH = 800


def battery_wakeup_interval_options(
    device_data: Mapping[str, Any], *, legacy_picker: bool = False
) -> tuple[int, ...]:
    """Return the timed wake-up picker values in seconds (666 means Auto)."""
    if legacy_picker:
        return _LEGACY_WAKEUP_INTERVALS
    variant = integer_code(SupportExtView.from_camera_data(device_data).get("809"))
    if variant == 1:
        return (666, *_WAKEUP_INTERVALS)
    if variant == 2:
        return (666, 1, 2, *_WAKEUP_INTERVALS)
    if variant == 3:
        return (666, *_WAKEUP_INTERVALS[1:])
    return _WAKEUP_INTERVALS


def _get_interval_config(
    client: EzvizClient, serial: str, domain: str, key: str, *, enable_key: str
) -> dict[str, Any]:
    data = client.get_device_feature_value(serial, "Video", domain, key).get("data")
    if not isinstance(data, dict) or type(data.get("interval")) is not int or data["interval"] < 0:
        raise PyEzvizError(f"Invalid {key} configuration")
    flag = data.get(enable_key)
    valid = type(flag) is bool if enable_key == "enabled" else type(flag) is int and flag >= 0
    if not valid:
        raise PyEzvizError(f"Invalid {key} configuration")
    return data


def get_battery_wakeup_strategy(client: EzvizClient, serial: str) -> dict[str, Any]:
    """Read the timed wake-up strategy of a device exposing WakeupStrategyCfg."""
    return _get_interval_config(
        client, serial, "EnergySaving", "WakeupStrategyCfg", enable_key="enabled"
    )


def _check_interval_update(
    enabled: bool | None, interval: int | None, choices: tuple[int, ...]
) -> None:
    if enabled is not None and type(enabled) is not bool:
        raise ValueError("enabled must be a bool")
    if interval is not None and (type(interval) is not int or interval not in choices):
        raise ValueError(f"interval must be a supported picker value: {choices}")


def _check_aov_microphone(
    client: EzvizClient, serial: str, *, enabling_audio: bool, changing_wakeup: bool
) -> None:
    # Android uses the device-wide Sound switch (22), not the saved AOV flag
    # on its own. Refresh it before a write; a coordinator snapshot may be old.
    inventory = client.get_device_infos(serial)
    row = switch_rows(inventory.get("SWITCH")).get(DeviceSwitchType.SOUND.value)
    if row is None:
        capability = SupportExtView.from_camera_data(inventory).get(
            str(SupportExt.SupportAudioOnoff.value)
        )
        if integer_code(capability) in (0, -1):
            return  # Reported to have no master switch, not just a missing state.
    microphone = power_state(row.get("enable")) if row is not None else None
    if microphone is None:
        raise PyEzvizError("Could not confirm the camera microphone switch")
    if enabling_audio and not microphone:
        raise PyEzvizError("Turn on the camera microphone before enabling AOV audio")
    if changing_wakeup and microphone:
        raise PyEzvizError("Turn off AOV audio before changing the timed wake-up strategy")


def set_battery_wakeup_strategy(
    client: EzvizClient,
    serial: str,
    *,
    device_data: Mapping[str, Any] | None = None,
    enabled: bool | None = None,
    interval: int | None = None,
    audio_enabled: bool | None = None,
    legacy_picker: bool = False,
) -> None:
    """Patch timed wake-up and optional AOV audio without overwriting sibling fields.

    Use the matching inventory for model-specific intervals. AOV audio is a
    separate option. Check the current master microphone state when needed,
    but never change that switch.
    """
    if enabled is None and interval is None and audio_enabled is None:
        raise ValueError("Specify enabled, interval or audio_enabled")
    if audio_enabled is not None and type(audio_enabled) is not bool:
        raise ValueError("audio_enabled must be a bool")
    inventory = device_data if device_data is not None else {}
    _require_battery_inventory(serial, inventory)
    _check_interval_update(
        enabled, interval, battery_wakeup_interval_options(inventory, legacy_picker=legacy_picker)
    )
    with client._battery_config_lock:  # noqa: SLF001 - serialize whole-object writes
        current = get_battery_wakeup_strategy(client, serial)
        updated = dict(current)
        if audio_enabled is not None:
            audio = current.get("audioEnable")
            if audio not in ("off", "on", "halfOn"):
                raise PyEzvizError("Device does not report a supported AOV audio setting")
            if not audio_enabled:
                updated["audioEnable"] = "off"
            elif audio == "off":
                updated["audioEnable"] = "on"
        if enabled is not None:
            updated["enabled"] = enabled
        if interval is not None:
            updated["interval"] = interval
        changing_wakeup = any(updated[key] != current[key] for key in ("enabled", "interval"))
        if updated.get("audioEnable") in ("on", "halfOn") and (audio_enabled or changing_wakeup):
            _check_aov_microphone(
                client,
                serial,
                enabling_audio=audio_enabled is True,
                changing_wakeup=changing_wakeup,
            )
        if updated != current:
            client.set_iot_feature(
                serial, "Video", "1", "EnergySaving", "WakeupStrategyCfg", {"value": updated}
            )


def get_battery_time_lapse(client: EzvizClient, serial: str) -> dict[str, Any]:
    """Read the time-lapse configuration, preserving numeric enable/lock codes."""
    return _get_interval_config(
        client, serial, "BatCustomSpecial", "TimeLapseMode", enable_key="enable"
    )


def set_battery_time_lapse(
    client: EzvizClient, serial: str, *, enabled: bool | None = None, interval: int | None = None
) -> None:
    """Set time-lapse enable or sampling interval, preserving the current configuration."""
    if enabled is None and interval is None:
        raise ValueError("Specify enabled or interval")
    _check_interval_update(enabled, interval, _TIME_LAPSE_INTERVALS)
    with client._battery_config_lock:  # noqa: SLF001 - serialize whole-object writes
        current = get_battery_time_lapse(client, serial)
        updated = dict(current)
        if current["enable"] not in (0, 1, 2):
            raise PyEzvizError("Unknown time-lapse state")
        if enabled is not None:
            if current["enable"] == 2:
                raise PyEzvizError("Time-lapse enable is locked by the device")
            updated["enable"] = int(enabled)
        if interval is not None:
            if not updated["enable"]:
                raise PyEzvizError("Enable time-lapse before changing its interval")
            updated["interval"] = interval
        if updated != current:
            client.set_iot_feature(
                serial, "Video", "1", "BatCustomSpecial", "TimeLapseMode", {"value": updated}
            )


def supports_battery_peak_mode(device_data: Mapping[str, Any]) -> bool:
    """Check the Peak mode capability, independently of switch 800's state."""
    flag = integer_code(SupportExtView.from_camera_data(device_data).get("691"))
    return flag is not None and flag > 0


def reported_battery_peak_mode(device_data: Mapping[str, Any], *, channel: int = 0) -> bool | None:
    """Read switch 800 without I/O, preferring the specified inventory channel."""
    rows = device_data.get("SWITCH", device_data.get("switchStatusInfos"))
    row = switch_rows(rows, channel_no=channel).get(_PEAK_SWITCH)
    enabled = row.get("enable") if row is not None else None
    if type(enabled) is bool:
        return enabled
    code = integer_code(enabled)
    return bool(code) if code in (0, 1) else None


def set_battery_peak_mode(
    client: EzvizClient,
    serial: str,
    device_data: Mapping[str, Any],
    *,
    enabled: bool,
    shared: bool = False,
) -> None:
    """Set Peak mode through the app's owner (0) or shared (1) v3 switch route."""
    if type(enabled) is not bool or type(shared) is not bool:
        raise ValueError("enabled and shared must be bools")
    _require_battery_inventory(serial, device_data)
    if not supports_battery_peak_mode(device_data):
        raise PyEzvizError("Device does not advertise battery Peak mode")
    client.set_switch_v3(serial, _PEAK_SWITCH, enabled, channel=int(shared))
