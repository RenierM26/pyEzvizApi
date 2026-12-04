"""Availability of Android's NightVision_Model slider and separate exposure switch."""

from collections.abc import Mapping
from typing import Any

from pyezvizapi._shared.coercion import decode_json
from pyezvizapi.devices._video_profile import device_row, has_video_property, video_one_domains
from pyezvizapi.exceptions import PyEzvizError

_DOMAIN = "SupplementLightMgr"
_PROPERTY = "ImageSupplementLightEventIntelligenceModeParams"


def _profile(page: object, serial: str) -> tuple[Mapping[str, Any], list[Mapping[str, Any]]]:
    if not isinstance(page, Mapping):
        raise PyEzvizError("Missing spotlight inventory")
    device = device_row(page, serial)
    return device, video_one_domains(page, device)


def require_exposure_writer(page: object, serial: str) -> None:
    _, domains = _profile(page, serial)
    if not has_video_property(domains, _DOMAIN, _PROPERTY, write=True):
        raise PyEzvizError("Spotlight exposure compensation is not writable")


def manual_slider(page: object, serial: str) -> tuple[bool, bool]:
    """Require the single-slider editor; return (battery camera, must check exposure)."""
    device, domains = _profile(page, serial)
    flags = decode_json(device.get("supportExt"))
    if not isinstance(flags, Mapping) or str(flags.get("646", 0)) not in ("0", "-1"):
        raise PyEzvizError("Manual spotlight luminance is unavailable")
    new_modes = str(flags.get("688", "0"))
    if new_modes not in ("0", "-1", ""):
        if (
            not isinstance(subcategory := device.get("deviceSubCategory"), str)
            or not subcategory.strip()
            or subcategory in ("EP3x", "HP3")
            or not {"1", "2", "7", "9"}.intersection(new_modes.split(","))
            or has_video_property(domains, "FillLight", "BrightnessCfg")
        ):
            raise PyEzvizError("Camera does not use the single manual spotlight slider")
    elif str(flags.get("274")) not in ("1", "2", "3", "4", "7"):
        raise PyEzvizError("Manual spotlight luminance is not advertised")
    category = device.get("deviceCategory")
    if not isinstance(category, str) or not category:
        raise PyEzvizError("Unknown camera category for the spotlight slider")
    return category == "BatteryCamera", has_video_property(domains, _DOMAIN, _PROPERTY)
