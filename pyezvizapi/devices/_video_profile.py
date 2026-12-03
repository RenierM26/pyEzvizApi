"""Match an Android Video/1 editor to its unique property on the current firmware."""

from collections.abc import Mapping
from typing import Any

from pyezvizapi._shared.coercion import decode_json
from pyezvizapi.exceptions import PyEzvizError


def _rows(value: Any) -> list[Mapping[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(row, Mapping) for row in value):
        raise PyEzvizError("Invalid firmware profile rows")
    return value


def _one(rows: list[Mapping[str, Any]], label: str) -> Mapping[str, Any]:
    if len(rows) != 1:
        raise PyEzvizError(f"Missing or ambiguous {label}")
    return rows[0]


def device_row(page: Mapping[str, Any], serial: str) -> Mapping[str, Any]:
    """Select only the requested camera from the fresh pagelist."""
    return _one(
        [row for row in _rows(page.get("deviceInfos")) if row.get("deviceSerial") == serial],
        "device",
    )


def require_video_one_property(
    page: Mapping[str, Any],
    device: Mapping[str, Any],
    domain_id: str,
    prop_id: str,
    *,
    write: bool,
) -> None:
    """Require one profile property with sufficient access on the fixed Video/1 route."""
    model, version = device.get("deviceType"), device.get("version")
    if not (isinstance(model, str) and model and isinstance(version, str) and version):
        raise PyEzvizError("Missing device type or firmware")
    products = page.get("PRODUCTS_INFO")
    key = f"PV(productId={model}, version={version})"
    product = products.get(key) if isinstance(products, Mapping) else None
    profile = decode_json(product.get("profile")) if isinstance(product, Mapping) else None
    if not isinstance(profile, Mapping):
        raise PyEzvizError("Missing firmware profile")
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
        [d for d in _rows(resource.get("domains")) if d.get("identifier") == domain_id], domain_id
    )
    prop = _one(
        [p for p in _rows(domain.get("props")) if p.get("identifier") == prop_id],
        prop_id,
    )
    if prop.get("access") not in (("rw",) if write else ("rw", "r")):
        raise PyEzvizError(f"{domain_id}/{prop_id} lacks the required property access")
