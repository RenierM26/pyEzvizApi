"""Self-hosted LBS/DAS server: control EZVIZ devices on the LAN without the cloud."""

from pyezvizapi.devices.camera_events import CameraEvent

from ._cloud_recording import RecordingObservation
from ._native_motion import (
    NativeConversionFailure,
    NativeMotionClip,
    NativeMotionConfig,
    NativeTimelineFailure,
)
from ._native_upload import NativeLabelBoundary, NativeSetFailure
from ._picture_http import AlarmPictureListener
from ._pictures import AlarmPicture
from ._policy import DeviceCapability, DeviceCategory, DevicePolicy
from ._settings import DevicePlan, MotionDetectionArea
from .native_hub import NativeCameraConfig, NativeRecordingHub
from .native_recording import NativeRecordingServer, NativeUploadStatus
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
    "AlarmPicture",
    "AlarmPictureListener",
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
    "NativeCameraConfig",
    "NativeConversionFailure",
    "NativeLabelBoundary",
    "NativeMotionClip",
    "NativeMotionConfig",
    "NativeRecordingHub",
    "NativeRecordingServer",
    "NativeSetFailure",
    "NativeTimelineFailure",
    "NativeUploadStatus",
    "RecordingObservation",
    "SelfHostedServer",
]
