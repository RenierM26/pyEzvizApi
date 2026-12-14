"""Self-hosted LBS/DAS server: control EZVIZ devices on the LAN without the cloud."""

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
    "DeviceCommandError",
    "DeviceNotConnected",
    "DevicePlan",
    "DeviceProfile",
    "DeviceState",
    "MotionDetectionArea",
    "SelfHostedServer",
]
