"""Configure one camera and one LAN alarm TCP endpoint."""

from __future__ import annotations

from ipaddress import IPv4Address
from typing import Any

from homeassistant import config_entries
from homeassistant.config_entries import ConfigFlowResult
import probatio as vol


def _host(raw: str) -> str:
    host = IPv4Address(raw.strip())
    if host.is_unspecified or host.is_multicast or int(host) == 0xFFFFFFFF:
        raise ValueError("expected a specific unicast IPv4 address")
    return str(host)


_SCHEMA = vol.Schema(
    {
        vol.Required("bind_host"): str,
        vol.Required("port", default=7200): vol.All(vol.Coerce(int), vol.Range(min=1, max=65535)),
        vol.Required("expected_peer"): str,
        vol.Required("expected_serial"): str,
        vol.Required("hold_seconds", default=15): vol.All(
            vol.Coerce(int), vol.Range(min=1, max=300)
        ),
    }
)


class AlarmConfigFlow(config_entries.ConfigFlow, domain="ezviz_lan_alarm"):
    """Each camera must have a unique listener address/port."""

    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            data = dict(user_input)
            for key in ("bind_host", "expected_peer"):
                try:
                    data[key] = _host(data[key])
                except ValueError:
                    errors[key] = "invalid_host"
            serial = data["expected_serial"].strip()
            if len(serial) != 9 or not serial.isascii() or not serial.isalnum():
                errors["expected_serial"] = "invalid_serial"
            if not errors:
                data["expected_serial"] = serial
                await self.async_set_unique_id(serial)
                self._abort_if_unique_id_configured()
                if any(
                    entry.data["bind_host"] == data["bind_host"]
                    and entry.data["port"] == data["port"]
                    for entry in self._async_current_entries()
                ):
                    errors["port"] = "endpoint_in_use"
                else:
                    return self.async_create_entry(
                        title=f"EZVIZ LAN alarm ({data['expected_peer']})", data=data
                    )
        return self.async_show_form(
            step_id="user",
            data_schema=self.add_suggested_values_to_schema(_SCHEMA, user_input),
            errors=errors,
        )
