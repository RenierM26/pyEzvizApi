"""The map location used by the Android sunrise/sunset light editor (Video/1)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from pyezvizapi._shared.coercion import decode_json
from pyezvizapi.cloud.endpoints import API_ENDPOINT_IOT_FEATURE
from pyezvizapi.exceptions import PyEzvizError

if TYPE_CHECKING:
    from pyezvizapi.client import EzvizClient

_PROPERTY = "DeviceLongitudeLatitude"


def _rows(value: Any) -> list[Mapping[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(row, Mapping) for row in value):
        raise PyEzvizError("Invalid scheduled-light profile")
    return value


def _one(rows: list[Mapping[str, Any]], label: str) -> Mapping[str, Any]:
    if len(rows) != 1:
        raise PyEzvizError(f"Missing or ambiguous scheduled-light {label}")
    return rows[0]


def _location_path(client: EzvizClient, serial: str, *, write: bool) -> str:
    # FEATURE_INFO can report a GPS-shaped value even on legacy-only cameras.
    page = client.get_page_list()
    if not isinstance(page, Mapping):
        raise PyEzvizError("Missing scheduled-light inventory")
    device = _one(
        [row for row in _rows(page.get("deviceInfos")) if row.get("deviceSerial") == serial],
        "device",
    )
    support = decode_json(device.get("supportExt"))
    if not isinstance(support, Mapping) or str(support.get("384")) != "1":
        raise PyEzvizError("Scheduled light is not advertised")
    model, version = device.get("deviceType"), device.get("version")
    if not (isinstance(model, str) and model and isinstance(version, str) and version):
        raise PyEzvizError("Missing scheduled-light device type or firmware")
    products = page.get("PRODUCTS_INFO")
    key = f"PV(productId={model}, version={version})"
    product = products.get(key) if isinstance(products, Mapping) else None
    profile = decode_json(product.get("profile")) if isinstance(product, Mapping) else None
    if not isinstance(profile, Mapping):
        raise PyEzvizError("Missing scheduled-light firmware profile")
    resource = _one(
        [
            row
            for row in _rows(profile.get("resources"))
            if row.get("identifier") == "Video"
            and isinstance(indexes := row.get("localIndex"), list)
            and any(str(index) == "1" for index in indexes)
        ],
        "Video/1 resource",
    )
    domain = _one(
        [d for d in _rows(resource.get("domains")) if d.get("identifier") == "InfoMgr"], "domain"
    )
    prop = _one(
        [p for p in _rows(domain.get("props")) if p.get("identifier") == _PROPERTY],
        "location property",
    )
    if prop.get("access") not in (("rw",) if write else ("rw", "r")):
        raise PyEzvizError("Scheduled-light location lacks the required property access")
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


def _coordinates(data: object) -> tuple[float, float] | None:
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


def _read(client: EzvizClient, path: str) -> tuple[float, float] | None:
    response = client._request_json("GET", path, retry_401=False, allow_redirects=False)  # noqa: SLF001
    if not client._meta_ok(response):  # noqa: SLF001
        raise PyEzvizError("Could not read scheduled-light location")
    return _coordinates(response.get("data"))


def get_location(client: EzvizClient, serial: str) -> tuple[float, float] | None:
    """Read the map property on the device's currently advertised firmware."""
    return _read(client, _location_path(client, serial, write=False))


def set_location(client: EzvizClient, serial: str, location: tuple[float, float] | None) -> None:
    """Update only the map property. None is the explicit clear operation."""
    lat, lon = (0, 0) if location is None else location
    latitude, longitude = _dms(lat, 90), _dms(lon, 180)
    if location is not None and lat == lon == 0:
        raise ValueError("(0, 0) means off; use clear_scheduled_light_location()")
    value = {
        "Latitude": latitude,
        "Longitude": longitude,
        "latitudeType": "N" if lat > 0 else "S",
        "longitudeType": "W" if lon < 0 else "E",
    }
    path = _location_path(client, serial, write=True)
    if _read(client, path) == _coordinates(value):
        return
    response = client._request_json(  # noqa: SLF001 - never redirect or replay a location write
        "PUT", path, json_body={"value": value}, retry_401=False, allow_redirects=False
    )
    if not client._meta_ok(response):  # noqa: SLF001
        raise PyEzvizError("Could not set scheduled-light location")
