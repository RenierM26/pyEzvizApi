"""Self-hosted LBS/DAS server: control EZVIZ devices on the LAN without the cloud."""

from pyezvizapi.devices.camera_events import CameraEvent

from ._policy import DeviceCapability, DeviceCategory, DevicePolicy
from ._settings import DevicePlan, MotionDetectionArea
from .server import (
    DEFAULT_DAS_PORT,
    DEFAULT_LBS_PORT,
    SWITCH_RELAY,
    SWITCH_STATUS_LED,
    DeviceCommandError,
    DeviceNotConnected,
    DeviceProfile,
    DeviceState,
    SelfHostedServer,
)

__all__ = [
    "DEFAULT_DAS_PORT",
    "DEFAULT_LBS_PORT",
    "SWITCH_RELAY",
    "SWITCH_STATUS_LED",
    "CameraEvent",
    "DeviceCapability",
    "DeviceCategory",
    "DeviceCommandError",
    "DeviceNotConnected",
    "DevicePlan",
    "DevicePolicy",
    "DeviceProfile",
    "DeviceState",
    "MotionDetectionArea",
    "SelfHostedServer",
]
