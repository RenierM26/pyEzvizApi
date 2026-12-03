"""Shared transport for writing intelligent-app properties."""

from abc import abstractmethod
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
