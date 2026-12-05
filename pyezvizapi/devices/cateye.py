"""Panel and Wi-Fi sleep controls reported on the CP2 peephole viewer."""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from pyezvizapi.devices.features import optionals_mapping
from pyezvizapi.devices.firmware import integer_code
from pyezvizapi.devices.metadata import device_category, snapshot_matches_serial
from pyezvizapi.exceptions import PyEzvizError

if TYPE_CHECKING:
    from pyezvizapi.client import EzvizClient


class Cp2Setting(StrEnum):
    """Reported devconfig keys with a qualified CP2 write route."""

    SCREEN_BRIGHTNESS = "device_screen_lightness"
    SCREEN_TIMEOUT = "device_screen_overtime"
    WIFI_SLEEP_MODE = "device_wifi_mode"


# (write channel, permitted wire values). An accepted request on another
# channel is not confirmation that a sleeping CP2 applied the setting.
_ROUTES = {
    Cp2Setting.SCREEN_BRIGHTNESS: (1, range(1, 16)),
    Cp2Setting.SCREEN_TIMEOUT: (1, range(10, 31, 5)),
    Cp2Setting.WIFI_SLEEP_MODE: (0, range(2)),
}


def _is_cp2(data: Mapping[str, Any]) -> bool:
    if device_category(data, require_agreement=True) != "CatEye":
        return False
    info = data.get("deviceInfos")
    info = info if isinstance(info, Mapping) else {}
    # A stale projection must not overrule a different subtype or physical SKU.
    models = [
        value
        for value in (
            data.get("device_sub_category"),
            info.get("deviceSubCategory"),
            info.get("device_sub_category"),
            info.get("deviceType"),
        )
        if value is not None and value != ""
    ]
    return bool(models) and all(
        isinstance(model, str)
        and (model == "CP2" or (model.startswith("CS-CP2-") and model != "CS-CP2-"))
        for model in models
    )


def reported_cp2_setting(data: Mapping[str, Any], setting: Cp2Setting) -> int | None:
    """Read one value from a current snapshot without waking the device."""
    if not isinstance(setting, Cp2Setting) or not _is_cp2(data):
        return None
    value = integer_code(optionals_mapping(data).get(setting.value))
    return value if value is not None and value in _ROUTES[setting][1] else None


def set_cp2_setting(
    client: EzvizClient, serial: str, setting: Cp2Setting, value: int, data: Mapping[str, Any]
) -> bool:
    """Write an observed setting on the identified CP2; confirmation is caller-owned."""
    if reported_cp2_setting(data, setting) is None:
        raise PyEzvizError("CP2 does not report a usable value for the requested setting")
    if not snapshot_matches_serial(data, serial):
        raise PyEzvizError("CP2 setting snapshot does not match the requested serial")
    channel, allowed = _ROUTES[setting]
    if type(value) is not int or value not in allowed:
        raise PyEzvizError("Invalid value for the requested CP2 setting")
    client.set_dev_config_kv(serial, channel, setting.value, value)
    return True
