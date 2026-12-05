"""Maintain a passive LAN alarm subscription for one camera."""

from __future__ import annotations

import asyncio
from collections.abc import Callable

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EVENT_HOMEASSISTANT_STOP, Platform
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryNotReady

from ._bridge import HuskyMotionListener

DOMAIN = "ezviz_lan_alarm"
PLATFORMS = [Platform.BINARY_SENSOR]


class MotionRuntime:
    """Retriggerable indication of recently received motion records."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        self._loop = hass.loop
        self._hold: int = entry.data["hold_seconds"]
        self.active = False
        self._closed = False
        self._timer: asyncio.TimerHandle | None = None
        self.notify: Callable[[], None] | None = None
        self.listener = HuskyMotionListener(
            bind_host=entry.data["bind_host"],
            port=entry.data["port"],
            expected_peer=entry.data["expected_peer"],
            expected_serial=entry.data["expected_serial"],
            on_motion=self._on_motion,
        )

    @callback
    def _on_motion(self) -> None:
        if self._closed:
            return
        if self._timer is not None:
            self._timer.cancel()
        self._timer = self._loop.call_later(self._hold, self._expire)
        if not self.active:
            self.active = True
            if self.notify is not None:
                self.notify()

    @callback
    def _expire(self) -> None:
        self._timer = None
        self.active = False
        if self.notify is not None:
            self.notify()

    async def close(self) -> None:
        self._closed = True
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        self.active = False
        await self.listener.close()


type AlarmEntry = ConfigEntry[MotionRuntime]


async def async_setup_entry(hass: HomeAssistant, entry: AlarmEntry) -> bool:
    runtime = MotionRuntime(hass, entry)
    entry.runtime_data = runtime

    async def stop(_event: Event) -> None:
        await runtime.close()

    try:
        try:
            await runtime.listener.start()
        except OSError as exc:
            raise ConfigEntryNotReady("Could not bind the configured alarm listener") from exc
        entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, stop))
        await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    except BaseException:
        await runtime.close()
        raise
    return True


async def async_unload_entry(hass: HomeAssistant, entry: AlarmEntry) -> bool:
    if not await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        return False
    await entry.runtime_data.close()
    return True
