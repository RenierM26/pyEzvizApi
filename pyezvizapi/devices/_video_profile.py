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


def video_one_domains(
    page: Mapping[str, Any], device: Mapping[str, Any]
) -> list[Mapping[str, Any]]:
    """Resolve domains on the current model and firmware, never a different video route."""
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
    return _rows(resource.get("domains"))


def _named(rows: object, name: str) -> list[Mapping[str, Any]]:
    entries = _rows(rows)
    if not all(isinstance(row.get("identifier"), str) and row["identifier"] for row in entries):
        raise PyEzvizError("Invalid firmware profile identifier")
    return [row for row in entries if row["identifier"] == name]


def has_video_property(
    domains: list[Mapping[str, Any]], domain_id: str, prop_id: str, *, write: bool = False
) -> bool:
    """Only a verified absence returns False; ambiguous or unreadable guards fail closed."""
    matches = _named(domains, domain_id)
    if not matches:
        return False
    domain = _one(matches, domain_id)
    props = _named(domain.get("props"), prop_id)
    if not props:
        # Android's presence check also looks in these lists. Never treat an
        # unclassified function point as an absent prerequisite.
        if any(_named(domain.get(section, []), prop_id) for section in ("actions", "events")):
            raise PyEzvizError(f"{domain_id}/{prop_id} is not a readable property")
        return False
    prop = _one(props, prop_id)
    if prop.get("access") not in (("rw",) if write else ("rw", "r")):
        raise PyEzvizError(f"{domain_id}/{prop_id} lacks the required property access")
    return True


def require_video_one_property(
    page: Mapping[str, Any], device: Mapping[str, Any], domain_id: str, prop_id: str, *, write: bool
) -> None:
    """Require one profile property with sufficient access on the fixed Video/1 route."""
    if not has_video_property(video_one_domains(page, device), domain_id, prop_id, write=write):
        raise PyEzvizError(f"Missing {domain_id}/{prop_id} on Video/1")
