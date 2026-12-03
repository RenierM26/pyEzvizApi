"""Shared Android intelligent-app discovery and property writes."""

from abc import abstractmethod
from collections.abc import Mapping
from typing import Any, Protocol

from pyezvizapi.exceptions import PyEzvizError


class _AppActionClient(Protocol):
    @abstractmethod
    def set_iot_action(
        self,
        serial: str,
        resource_identifier: str,
        local_index: str,
        domain_id: str,
        action_id: str,
        value: Any,
        /,
    ) -> dict[str, Any]:
        """Send a single IoT action and return its response."""


def set_intelligent_app_config(
    client: _AppActionClient,
    serial: str,
    app_id: str,
    *,
    resource_identifier: str,
    local_index: str,
    path: str,
    payload: str,
) -> None:
    """Write one app property using the reported resource, full app ID and encoded value."""
    if not all(
        isinstance(value, str) and value.strip()
        for value in (app_id, resource_identifier, local_index)
    ):
        raise PyEzvizError("App config requires a reported app ID and resource route")
    if not isinstance(path, str) or not path.startswith("/") or not path.strip("/").strip():
        raise PyEzvizError("App config requires an absolute property path")
    if not isinstance(payload, str):
        raise PyEzvizError("App config requires a device-encoded string payload")
    client.set_iot_action(
        serial,
        resource_identifier,
        local_index,
        "IntelligentAPP",
        "ModifyAppFunctionCfgs",
        {"value": {"configLists": [{"appId": app_id, "path": path, "payload": payload}]}},
    )


def video_one_app_resource_id(rows: Any) -> str:
    """Resolve one device's Video/1 discovery ID, not the local index used for writes."""
    rows = rows if isinstance(rows, list) else []
    matches = [
        row for row in rows if isinstance(row, Mapping) and str(row.get("localIndex")) == "1"
    ]
    if (
        len(matches) != 1
        or matches[0].get("resourceIdentifier") != "Video"
        or str(matches[0].get("resourceType", 50)) != "50"
    ):
        raise PyEzvizError("Missing or ambiguous Video/1 app resource")
    resource_id = matches[0].get("resourceId")
    if (
        not isinstance(resource_id, str)
        or not resource_id.strip()
        or resource_id != resource_id.strip()
        or resource_id in (".", "..")
        or sum(isinstance(row, Mapping) and row.get("resourceId") == resource_id for row in rows)
        != 1
    ):
        raise PyEzvizError("Missing or ambiguous app resource ID")
    return resource_id


def advertises_ability(row: Any, key: str) -> bool:
    """Does this app config advertise the exact ability?"""
    abilities = row.get("abilityList") if isinstance(row, Mapping) else None
    return isinstance(abilities, list) and any(
        isinstance(item, Mapping) and item.get("abilityKey") == key for item in abilities
    )


def require_app_ability(detail: Mapping[str, Any], app_id: str, key: str) -> None:
    """Require the ability on the unique config for the full app ID."""
    configs = detail.get("abilityConfigs")
    matches = (
        [row for row in configs if isinstance(row, Mapping) and row.get("appId") == app_id]
        if isinstance(configs, list)
        else []
    )
    if len(matches) != 1 or not advertises_ability(matches[0], key):
        raise PyEzvizError(f"The requested app does not uniquely advertise {key}")


def native_load_status(detail: Mapping[str, Any], app_id: str) -> object:
    """Read the unique native app status; different editors accept different states."""
    native = detail.get("nativeList")
    matches = (
        [row for row in native if isinstance(row, Mapping) and row.get("id") == app_id]
        if isinstance(native, list)
        else []
    )
    if len(matches) != 1:
        raise PyEzvizError("Missing or ambiguous native app")
    return matches[0].get("loadStatus")
