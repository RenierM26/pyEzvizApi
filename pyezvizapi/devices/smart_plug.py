"""Ezviz smart plug API.

Smart plug specific helpers to read device status and control
features exposed via the Ezviz cloud API.
"""

from __future__ import annotations

from datetime import datetime
import json
import re
from typing import Any, Literal, TypedDict

from pyezvizapi._shared.utils import fetch_nested_value
from pyezvizapi.constants import DeviceSwitchType
from pyezvizapi.devices.firmware import firmware_status
from pyezvizapi.devices.payload import local_ip_address, switch_values
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.models import EzvizDeviceRecord


class OutletSchedule(TypedDict):
    """One weekly outlet schedule in the app's wire format."""

    index: int
    weekDay: str
    openTime: str
    closeTime: str
    enable: Literal[0, 1]
    openEnable: Literal[0, 1]
    closeEnable: Literal[0, 1]


_OUTLET = "/v3/smarthome/outlet"
_SCHEDULE = f"{_OUTLET}/v1/schedule/op"
_COUNTDOWN = f"{_OUTLET}/v1/countDown/op"
_HOUR_MINUTE = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")


class EzvizSmartPlug:
    """Representation of an Ezviz smart plug.

    Provides a thin, typed wrapper over the pagelist/device payload
    for a smart plug. This class mirrors the camera interface where
    possible to keep integration code simple.
    """

    def __init__(
        self,
        client: Any,
        serial: str,
        device_obj: EzvizDeviceRecord | dict | None = None,
    ) -> None:
        """Initialize the smart plug object.

        Raises:
            InvalidURL: If the API endpoint/connection is invalid when fetching device info.
            HTTPError: If the API returns a non-success HTTP status while fetching device info.
            PyEzvizError: On Ezviz API contract errors or decoding failures.
        """
        self._client = client
        self._serial = serial
        if device_obj is None:
            self._device = self._client.get_device_infos(self._serial)
        elif isinstance(device_obj, EzvizDeviceRecord):
            self._device = dict(device_obj.raw)
        else:
            self._device = device_obj
        self._switch = switch_values(self._device.get("SWITCH"), channel_no=0)

    def fetch_key(self, keys: list[Any], default_value: Any = None) -> Any:
        """Fetch a nested key from the device payload.

        Uses the same semantics as the camera helper.
        """
        return fetch_nested_value(self._device, keys, default_value)

    def _local_ip(self) -> str:
        """Return the preferred reported local address without network access."""
        return local_ip_address(self._device.get("WIFI"), self._device.get("CONNECTION"))

    def status(self) -> dict[Any, Any]:
        """Return a status dictionary mirroring the camera status shape where possible."""
        return {
            "serial": self._serial,
            "name": self.fetch_key(["deviceInfos", "name"]),
            "version": self.fetch_key(["deviceInfos", "version"]),
            **firmware_status(self.fetch_key(["UPGRADE"]), self.fetch_key(["STATUS"])),
            "status": self.fetch_key(["deviceInfos", "status"]),
            "device_category": self.fetch_key(["deviceInfos", "deviceCategory"]),
            "device_sub_category": self.fetch_key(["deviceInfos", "deviceSubCategory"]),
            "upgrade_percent": self.fetch_key(["STATUS", "upgradeProcess"]),
            "latest_firmware_info": self.fetch_key(["UPGRADE", "upgradePackageInfo"]),
            "local_ip": self._local_ip(),
            "wan_ip": self.fetch_key(["CONNECTION", "netIp"]),
            "mac_address": self.fetch_key(["deviceInfos", "mac"]),
            "supported_channels": self.fetch_key(["deviceInfos", "channelNumber"]),
            "wifiInfos": self._device["WIFI"],
            "switches": self._switch,
            "optionals": self.fetch_key(["STATUS", "optionals"]),
            "supportExt": self._device["deviceInfos"]["supportExt"],
            "ezDeviceCapability": self.fetch_key(["deviceInfos", "ezDeviceCapability"]),
            "is_on": self._switch.get(DeviceSwitchType.PLUG.value),
        }

    def _write_state(self, state: int) -> bool:
        """Set the socket state.

        If ``state`` is None, the current state will be toggled.
        Returns True on success.

        Raises:
            PyEzvizError: On API failures.
            InvalidURL: If the API endpoint/connection is invalid.
            HTTPError: If the API returns a non-success HTTP status.
        """
        self._client.set_switch(self._serial, DeviceSwitchType.PLUG.value, state)
        return True

    def power_on(self) -> bool:
        """Power the smart plug on."""
        return self._write_state(1)

    def power_off(self) -> bool:
        """Power the smart plug off."""
        return self._write_state(0)

    def _outlet_request(
        self, method: str, path: str, *, data: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        payload: dict[str, Any] = self._client._request_json(  # noqa: SLF001
            method,
            path,
            params={"deviceSerial": self._serial} if path != _SCHEDULE or method == "GET" else None,
            data=data,
            retry_401=method == "GET",
            allow_redirects=False,
        )
        self._client._ensure_ok(payload, "Outlet request rejected")  # noqa: SLF001
        return payload

    def get_weekly_schedules(self) -> tuple[dict[str, Any], ...]:
        """Return the outlet schedule rows, without dropping unknown fields."""
        return self._rows(self._outlet_request("GET", _SCHEDULE).get("outletSchedules"))

    def replace_weekly_schedules(self, schedules: list[OutletSchedule]) -> None:
        """Replace the entire schedule list. An empty list clears it."""
        indices: set[int] = set()
        for row in schedules:
            index = row.get("index")
            if type(index) is not int or index < 0 or index in indices:
                raise ValueError("Each outlet schedule needs a unique nonnegative index")
            indices.add(index)
            days = row.get("weekDay", "").split(",")
            if any(day not in "1234567" or len(day) != 1 for day in days) or len(set(days)) != len(
                days
            ):
                raise ValueError("weekDay must contain unique comma-separated days 1 through 7")
            for field in ("enable", "openEnable", "closeEnable"):
                value = row.get(field)
                if type(value) is not int or value not in (0, 1):
                    raise ValueError(f"{field} must be 0 or 1")
            start, end = row.get("openTime", ""), row.get("closeTime", "")
            if (
                not (start or end)
                or start == end
                or any(value and not _HOUR_MINUTE.fullmatch(value) for value in (start, end))
            ):
                raise ValueError("Specify one or two distinct outlet times in HH:MM format")
        self._outlet_request(
            "POST",
            _SCHEDULE,
            data={"deviceSerial": self._serial, "scheduleContentQos": json.dumps(schedules)},
        )

    def get_countdown(self) -> dict[str, Any]:
        """Return the app's countdown state, including remaining time in milliseconds."""
        state = self._outlet_request("GET", _COUNTDOWN).get("countDownInfo")
        if not isinstance(state, dict):
            raise PyEzvizError("Invalid outlet countdown response")
        return state

    def set_countdown(self, minutes: int, *, power_on: bool) -> None:
        """Schedule a power transition after whole minutes; zero cancels."""
        if type(minutes) is not int or minutes < 0 or type(power_on) is not bool:
            raise ValueError("Expected nonnegative whole minutes and a boolean power_on")
        self._outlet_request("POST", _COUNTDOWN, data={"minutes": minutes, "enable": int(power_on)})

    @staticmethod
    def _rows(value: object) -> tuple[dict[str, Any], ...]:
        if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
            raise PyEzvizError("Invalid outlet records response")
        return tuple(value)

    def get_energy_history(
        self, period: Literal["hour", "day", "month"], *, start: datetime, end: datetime
    ) -> tuple[dict[str, Any], ...]:
        """Return raw app history buckets using outlet-local wall-clock bounds."""
        formats = {"hour": "%Y-%m-%d %H", "day": "%Y-%m-%d", "month": "%Y-%m"}
        if period not in formats:
            raise ValueError("period must be hour, day, or month")
        if start.tzinfo is not None or end.tzinfo is not None or start > end:
            raise ValueError("Use ordered, naive outlet-local start and end times")
        fmt = formats[period]
        path = f"{_OUTLET}/records/{period}/from/{start.strftime(fmt)}/to/{end.strftime(fmt)}"
        return self._rows(self._outlet_request("GET", path).get("data"))
