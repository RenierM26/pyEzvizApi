"""Explicit self-hosted command grants, independent of observed device properties."""

from __future__ import annotations

from collections.abc import Set
from dataclasses import dataclass
from enum import Enum


class DeviceCategory(Enum):
    """Select the command and report formats, not a model or a set of permissions."""

    CAMERA = "camera"
    PLUG = "plug"


class DeviceCapability(Enum):
    """An operator-enabled command, not a claim of hardware support."""

    STATUS_LED = "status_led"
    RELAY = "relay"
    CONFIGURED_SWITCHES = "configured_switches"
    GET_MOTION_SENSITIVITY = "get_motion_sensitivity"
    SET_MOTION_SENSITIVITY = "set_motion_sensitivity"
    GET_MOTION_DETECTION_AREA = "get_motion_detection_area"
    SET_MOTION_DETECTION_AREA = "set_motion_detection_area"
    SET_WIDE_DYNAMIC_RANGE = "set_wide_dynamic_range"
    SET_IMAGE_PARAMETERS = "set_image_parameters"
    SET_DAY_NIGHT_SENSITIVITY = "set_day_night_sensitivity"
    SET_ALARM_TONE = "set_alarm_tone"
    SET_CLOUD_RECORDING_ALL_DAY = "set_cloud_recording_all_day"
    RECEIVE_ALARM_PICTURES = "receive_alarm_pictures"
    RECEIVE_NATIVE_RECORDINGS = "receive_native_recordings"


_ALLOWED = {
    DeviceCategory.PLUG: {DeviceCapability.STATUS_LED, DeviceCapability.RELAY},
    DeviceCategory.CAMERA: {
        DeviceCapability.STATUS_LED,
        DeviceCapability.CONFIGURED_SWITCHES,
        DeviceCapability.GET_MOTION_SENSITIVITY,
        DeviceCapability.SET_MOTION_SENSITIVITY,
        DeviceCapability.GET_MOTION_DETECTION_AREA,
        DeviceCapability.SET_MOTION_DETECTION_AREA,
        DeviceCapability.SET_WIDE_DYNAMIC_RANGE,
        DeviceCapability.SET_IMAGE_PARAMETERS,
        DeviceCapability.SET_DAY_NIGHT_SENSITIVITY,
        DeviceCapability.SET_ALARM_TONE,
        DeviceCapability.SET_CLOUD_RECORDING_ALL_DAY,
        DeviceCapability.RECEIVE_ALARM_PICTURES,
        DeviceCapability.RECEIVE_NATIVE_RECORDINGS,
    },
}


@dataclass(frozen=True, slots=True)
class DevicePolicy:
    """Per-device command allowlist. An empty set receives reports without controls."""

    category: DeviceCategory
    capabilities: Set[DeviceCapability] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.category, DeviceCategory):
            raise ValueError("Expected a DeviceCategory")
        if not isinstance(self.capabilities, Set):
            raise ValueError("Expected a set of DeviceCapability members")
        grants = frozenset(self.capabilities)
        if not grants <= _ALLOWED[self.category]:
            raise ValueError(f"Unsupported capability for {self.category.value}")
        object.__setattr__(self, "capabilities", grants)

    def require(self, capability: DeviceCapability) -> None:
        """Reject unauthorized commands before encoding, queueing or using reports."""
        if capability not in self.capabilities:
            raise ValueError(f"Device policy does not enable {capability.value}")
