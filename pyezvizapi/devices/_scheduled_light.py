"""The map location used by the Android sunrise/sunset light editor (Video/1)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pyezvizapi._shared.coercion import decode_json
from pyezvizapi.cloud.endpoints import API_ENDPOINT_IOT_FEATURE
from pyezvizapi.devices._video_profile import device_row, require_video_one_property
from pyezvizapi.exceptions import PyEzvizError

_PROPERTY = "DeviceLongitudeLatitude"


def location_path(page: object, serial: str, *, write: bool) -> str:
    """Resolve the map property from the exact firmware, never from cached GPS state."""
    if not isinstance(page, Mapping):
        raise PyEzvizError("Missing scheduled-light inventory")
    device = device_row(page, serial)
    support = decode_json(device.get("supportExt"))
    if not isinstance(support, Mapping) or str(support.get("384")) != "1":
        raise PyEzvizError("Scheduled light is not advertised")
    require_video_one_property(page, device, "InfoMgr", _PROPERTY, write=write)
    return f"{API_ENDPOINT_IOT_FEATURE}{serial}/Video/1/InfoMgr/{_PROPERTY}"


def _axis_magnitude(parts: object, limit: int) -> float:
    if not isinstance(parts, Mapping) or parts.keys() != {"degree", "minute", "sec"}:
        raise PyEzvizError("Invalid scheduled-light coordinate fields")
    degree, minute, sec = parts["degree"], parts["minute"], parts["sec"]
    if not (
        type(degree) is int
        and 0 <= degree <= limit
        and type(minute) is int
        and 0 <= minute < 60
        and type(sec) in (int, float)
        and 0 <= sec < 60
        and (degree < limit or (minute == 0 and sec == 0))
    ):
        raise PyEzvizError("Invalid scheduled-light degrees, minutes or seconds")
    magnitude = degree + (minute + sec / 60) / 60
    if magnitude == 0 and sec != 0:
        raise PyEzvizError("Scheduled-light coordinate is too small to represent")
    return magnitude


def coordinates(data: object) -> tuple[float, float] | None:
    """Decode the map value, distinguishing an explicit off state from missing fields."""
    if not isinstance(data, Mapping) or data.keys() != {
        "Latitude",
        "Longitude",
        "latitudeType",
        "longitudeType",
    }:
        raise PyEzvizError("Invalid scheduled-light location fields")
    lat = _axis_magnitude(data["Latitude"], 90)
    lon = _axis_magnitude(data["Longitude"], 180)
    ns, ew = data["latitudeType"], data["longitudeType"]
    # The app tests all six DMS components, not the hemisphere labels.
    # Inventory can report empty labels for an unconfigured location.
    if lat == lon == 0 and ns == ew == "":
        return None
    if ns not in ("N", "S") or ew not in ("E", "W"):
        raise PyEzvizError("Invalid scheduled-light hemisphere")
    if lat == lon == 0:
        return None
    return (-lat if ns == "S" else lat, -lon if ew == "W" else lon)


def _dms(value: float, limit: int) -> dict[str, float]:
    if type(value) not in (int, float) or not -limit <= value <= limit:
        raise ValueError(f"Expected a finite coordinate between {-limit} and {limit} degrees")
    magnitude = abs(value)
    degree = int(magnitude)
    minutes = (magnitude - degree) * 60
    minute = int(minutes)
    return {"degree": degree, "minute": minute, "sec": (minutes - minute) * 60}


def map_value(location: tuple[float, float] | None) -> dict[str, Any]:
    """Encode a selected location, or Android's explicit clear sentinel for None."""
    lat, lon = (0, 0) if location is None else location
    latitude, longitude = _dms(lat, 90), _dms(lon, 180)
    if location is not None and lat == lon == 0:
        raise ValueError("(0, 0) means off; use clear_scheduled_light_location()")
    return {
        "Latitude": latitude,
        "Longitude": longitude,
        "latitudeType": "N" if lat > 0 else "S",
        "longitudeType": "W" if lon < 0 else "E",
    }
