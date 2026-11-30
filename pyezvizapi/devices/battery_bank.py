"""Camera-mediated EZVIZ battery bank and battery bar management."""

from __future__ import annotations

from collections.abc import Mapping
import re
from typing import TYPE_CHECKING, Any

import requests

from pyezvizapi.cloud.endpoints import API_ENDPOINT_IOT_ACTION
from pyezvizapi.cloud.responses import object_section
from pyezvizapi.devices.battery import get_battery_details
from pyezvizapi.devices.capabilities import SupportExtView
from pyezvizapi.devices.channels import camera_channels, reported_video_channel_numbers
from pyezvizapi.devices.firmware import integer_code
from pyezvizapi.exceptions import PyEzvizError

if TYPE_CHECKING:
    from pyezvizapi.client import EzvizClient

_ROUTE_SEGMENT = re.compile(r"[A-Za-z0-9_-]+")


def _profile_routes(
    profile: Mapping[str, Any], domain: str, identifier: str, *, action: bool = False
) -> set[tuple[str, str]]:
    """Find exact points, raising on malformed metadata rather than treating it as absent."""
    resources = profile.get("resources")
    routes: set[tuple[str, str]] = set()
    for resource in resources if isinstance(resources, list) else ():
        domains = resource.get("domains") if isinstance(resource, Mapping) else None
        for item in domains if isinstance(domains, list) else ():
            if not isinstance(item, Mapping) or item.get("identifier") != domain:
                continue
            points = item.get("actions" if action else "props")
            if not isinstance(points, list) or not any(
                isinstance(point, Mapping) and point.get("identifier") == identifier
                for point in points
            ):
                continue
            name, indexes = resource.get("identifier"), resource.get("localIndex")
            if not (
                isinstance(name, str)
                and _ROUTE_SEGMENT.fullmatch(name)
                and isinstance(indexes, list)
                and indexes
            ):
                raise PyEzvizError(f"Invalid battery bank route for {identifier}")
            for candidate in indexes:
                index = integer_code(candidate)
                if index is None or index < 0:
                    raise PyEzvizError(f"Invalid battery bank route for {identifier}")
                routes.add((name, str(index)))
    return routes


def _single_profile_route(routes: set[tuple[str, str]], identifier: str) -> tuple[str, str]:
    if len(routes) != 1:
        raise PyEzvizError(f"No unambiguous battery bank profile route for {identifier}")
    return next(iter(routes))


def _profile_route(profile: Mapping[str, Any], domain: str, identifier: str) -> tuple[str, str]:
    return _single_profile_route(_profile_routes(profile, domain, identifier), identifier)


def _bank_action_route(
    client: EzvizClient, serial: str, profile: Mapping[str, Any], action: str
) -> tuple[str, str]:
    routes = _profile_routes(profile, "DeviceManagement", action, action=True)
    if routes or action != "SearchDevices":
        return _single_profile_route(routes, action)

    # With no advertised SearchDevices, Android uses the current camera
    # resource. Only emulate that default when the live context is unambiguous
    # and corroborated by the profile's battery-bank properties.
    details_route = _profile_route(profile, "PowerMgr", "BatteryDetails")
    description_route = _profile_route(profile, "InfoMgr", "DeviceDescription")
    inventory = client.get_device_infos(serial)
    support = SupportExtView.from_camera_data(inventory)
    channels = camera_channels(inventory)
    if (
        len(channels) == 1
        and reported_video_channel_numbers(inventory) == (channels[0].channel_no,)
        and any(integer_code(support.get(flag)) == 1 for flag in ("742", "785"))
    ):
        channel = channels[0]
        route = (channel.resource_identifier, channel.local_index)
        if route == details_route == description_route:
            return route
    raise PyEzvizError("Could not confirm a single camera resource for battery bank reconnect")


def get_battery_bank_details(
    client: EzvizClient, serial: str, *, profile: Mapping[str, Any] | None = None
) -> dict[str, Any] | None:
    """Read the type-2 battery row, or None if the camera reports no such row."""
    route = (
        ("Video", "1") if profile is None else _profile_route(profile, "PowerMgr", "BatteryDetails")
    )
    rows = get_battery_details(client, serial, resource_identifier=route[0], local_index=route[1])
    banks = [row for row in rows if integer_code(row.get("type")) == 2]
    if len(banks) > 1:
        raise PyEzvizError("Camera reported more than one battery bank")
    return banks[0] if banks else None


def get_battery_bank_description(
    client: EzvizClient, serial: str, *, profile: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Read the accessory description (model, serial and firmware as reported)."""
    resource, index = (
        ("Video", "1")
        if profile is None
        else _profile_route(profile, "InfoMgr", "DeviceDescription")
    )
    response = client.get_device_feature_value(
        serial, resource, "InfoMgr", "DeviceDescription", local_index=index
    )
    return object_section(response, "data", required=True)


def _serial(value: str, label: str) -> str:
    if not isinstance(value, str) or not _ROUTE_SEGMENT.fullmatch(value):
        raise ValueError(f"{label} must be a valid serial number")
    return value


def _bank_action(
    client: EzvizClient,
    serial: str,
    profile: Mapping[str, Any],
    action: str,
    value: dict[str, Any],
    *,
    bank_serial: str,
) -> None:
    serial = _serial(serial, "Camera serial").upper()
    if serial == bank_serial.upper():
        raise ValueError("Accessory and camera serial numbers must be different")
    with client._battery_config_lock:  # noqa: SLF001 - serialize accessory read and write
        resource, index = _bank_action_route(client, serial, profile, action)
        path = f"{API_ENDPOINT_IOT_ACTION}{serial}/{resource}/{index}/DeviceManagement/{action}"
        bank = get_battery_bank_details(client, serial, profile=profile)
        if action == "AddDevices":
            if bank is not None and bank.get("boundingStatus") != "unbound":
                raise PyEzvizError("The camera has not reported an unbound battery bank")
        else:
            if bank is None or bank.get("boundingStatus") != "bounding":
                raise PyEzvizError("The camera has not reported a bound battery bank")
            # The app targets the serial from DeviceDescription, not the status row.
            description = get_battery_bank_description(client, serial, profile=profile)
            if description.get("serialNumber") != bank_serial:
                raise PyEzvizError("The specified battery bank is not reported bound to the camera")
        _send_bank_action(client, path, action, value)


def _send_bank_action(client: EzvizClient, path: str, action: str, value: dict[str, Any]) -> None:
    # Do not replay a pairing action on 401 or follow redirects with the QR code.
    request = requests.Request("PUT", client._url(path), json={"value": value})  # noqa: SLF001
    prepared = client._session.prepare_request(request)  # noqa: SLF001
    response = client._send_prepared(prepared, retry_401=False, allow_redirects=False)  # noqa: SLF001
    if 300 <= response.status_code < 400:
        raise PyEzvizError("Battery bank action returned a redirect")
    result = object_section(client._parse_json(response), "meta", required=True)  # noqa: SLF001
    if result.get("code") != 200:
        raise PyEzvizError(f"Could not execute battery bank {action}")


def bind_battery_bank(
    client: EzvizClient,
    serial: str,
    profile: Mapping[str, Any],
    *,
    bank_serial: str,
    verification_code: str,
    model: str,
) -> None:
    """Request pairing using the accessory label/QR values; confirm by reading details."""
    bank_serial = _serial(bank_serial, "Accessory serial")
    if (
        not isinstance(verification_code, str)
        or not verification_code
        or not verification_code.isalnum()
        or not verification_code.isascii()
    ):
        raise ValueError("Provide the accessory verification code as text")
    if (
        not isinstance(model, str)
        or not model.startswith("CS-PB")
        or not _ROUTE_SEGMENT.fullmatch(model)
    ):
        raise ValueError("Provide the CS-PB or CS-PBC accessory model from its label")
    value = {
        "AddDevicesInfo": [
            {
                "protocolType": "private",
                "deviceName": model,
                "PrivateParams": {
                    "deviceIP": "",
                    "devicePort": 0,
                    "username": bank_serial,
                    "password": verification_code,
                },
            }
        ]
    }
    _bank_action(client, serial, profile, "AddDevices", value, bank_serial=bank_serial)


def unbind_battery_bank(
    client: EzvizClient, serial: str, profile: Mapping[str, Any], *, bank_serial: str
) -> None:
    """Request removal of the specified accessory, not the camera itself."""
    bank_serial = _serial(bank_serial, "Accessory serial")
    _bank_action(
        client,
        serial,
        profile,
        "DeleteDevices",
        {"DeviceIDList": [bank_serial]},
        bank_serial=bank_serial,
    )


def reconnect_battery_bank(
    client: EzvizClient, serial: str, profile: Mapping[str, Any], *, bank_serial: str
) -> None:
    """Ask the camera to search for its confirmed bound accessory.

    Use the profile's SearchDevices route or a uniquely confirmed battery-bank
    camera resource. Acknowledgment is not a connection.
    """
    bank_serial = _serial(bank_serial, "Accessory serial")
    _bank_action(
        client,
        serial,
        profile,
        "SearchDevices",
        {
            "searchID": "1",
            "searchResultPosition": 1,
            "maxResults": 1,
            "Filter": {"deviceID": bank_serial},
        },
        bank_serial=bank_serial,
    )
