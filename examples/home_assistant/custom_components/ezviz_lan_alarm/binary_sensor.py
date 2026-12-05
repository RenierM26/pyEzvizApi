"""A single channel-one motion activity sensor per configured receiver."""

from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import DOMAIN, AlarmEntry


async def async_setup_entry(
    _hass: HomeAssistant, entry: AlarmEntry, async_add_entities: AddEntitiesCallback
) -> None:
    async_add_entities([MotionSensor(entry)])


class MotionSensor(BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.MOTION
    _attr_has_entity_name = True
    _attr_translation_key = "motion"
    _attr_should_poll = False

    def __init__(self, entry: AlarmEntry) -> None:
        self._runtime = entry.runtime_data
        self._attr_unique_id = f"{entry.entry_id}_motion_1"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)}, name=entry.title, manufacturer="EZVIZ"
        )

    @property
    def is_on(self) -> bool:
        return self._runtime.active

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self._runtime.notify = self.async_write_ha_state

    async def async_will_remove_from_hass(self) -> None:
        self._runtime.notify = None
        await super().async_will_remove_from_hass()
