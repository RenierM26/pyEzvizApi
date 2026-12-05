"""pyezvizapi camera api."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import datetime
import json
import logging
from typing import Any, Literal, TypedDict, cast

from pyezvizapi._shared.coercion import decode_json
from pyezvizapi._shared.utils import (
    compute_motion_from_alarm,
    fetch_nested_value,
    parse_timezone_value,
    string_to_list,
)
from pyezvizapi.cloud.endpoints import API_ENDPOINT_IOT_FEATURE, API_ENDPOINT_TIME_PLAN_INFOS
from pyezvizapi.constants import BatteryCameraWorkMode, DeviceSwitchType
from pyezvizapi.devices import _light_windows, _lingering, _scheduled_light, _spotlight
from pyezvizapi.devices._app_config import (
    LIGHT_PATH,
    linkage_token,
    require_loaded_linkage_app,
    set_intelligent_app_config,
    video_one_app_resource_id,
)
from pyezvizapi.devices._event_recording import (
    RECORDING_PATH,
    recording_resource,
    require_recording_app,
)
from pyezvizapi.devices._light_windows import ScheduledLightPlan, ScheduledLightWindow
from pyezvizapi.devices.capabilities import SupportExtView
from pyezvizapi.devices.firmware import firmware_status
from pyezvizapi.devices.intercom_events import intercom_event_type
from pyezvizapi.devices.metadata import device_category
from pyezvizapi.devices.observation import do_not_disturb_value, power_state
from pyezvizapi.devices.payload import local_ip_address, reported_alarm_sound_mode, switch_values
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.models import EzvizChimeMusic, EzvizDeviceChimeInfo, EzvizDeviceRecord

_LOGGER = logging.getLogger("pyezvizapi.camera")

DEFAULT_ALARM_IMAGE_URL = (
    "https://eustatics.ezvizlife.com/ovs_mall/web/img/index/EZVIZ_logo.png?ver=3007907502"
)
UNIFIEDMSG_LOOKBACK_DAYS = 7


def _alarm_notify_enabled(value: object) -> bool:
    """Decode Android's aggregate defence status, retaining the legacy boolean default."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        digits = value.strip()
        if not digits.isascii() or not digits.isdecimal():
            return False
        return digits.lstrip("0") not in ("", "32")
    return type(value) is int and value not in (0, 32)


def _push_enabled(suppressed: object) -> bool:
    """Invert known wire flags; retain the legacy boolean for absent/unknown data."""
    state = power_state(suppressed)
    return not (bool(suppressed) if state is None else state)


def _reported_local_rtsp_port(value: object) -> int | None:
    """Normalize the cloud's port hint without inferring RTSP support."""
    if isinstance(value, str):
        if not (value.isascii() and value.isdecimal()):
            return None
        digits = value.lstrip("0")
        if len(digits) > 5:
            return None
        value = int(digits or "0")
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 65535:
        return value
    return None


def _detection_seconds(value: object) -> int:
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 10:
        value = int(value)
    if type(value) is not int or value < 0:
        raise PyEzvizError("Invalid detection or notification interval")
    return value


class CameraStatus(TypedDict, total=False):
    """Typed mapping for Ezviz camera status payload."""

    serial: str
    name: str | None
    version: str | None
    upgrade_available: bool
    status: int | None
    device_category: str | None
    device_sub_category: str | None
    upgrade_percent: Any
    upgrade_in_progress: bool
    upgrade_status: int | None
    upgrade_phase: str | None
    latest_firmware_info: Any
    alarm_notify: bool
    alarm_schedules_enabled: bool
    alarm_sound_mod: str
    encrypted: bool
    encrypted_pwd_hash: Any
    local_ip: str
    wan_ip: Any
    mac_address: Any
    offline_notify: bool
    last_offline_time: Any
    reported_local_rtsp_port: int | None
    local_rtsp_port: str
    supported_channels: Any
    battery_level: Any
    PIR_Status: Any
    Motion_Trigger: bool
    Seconds_Last_Trigger: Any
    last_alarm_time: Any
    last_alarm_pic: str
    last_alarm_type_code: str
    last_alarm_type_name: str
    cam_timezone: Any
    do_not_disturb: bool | None
    push_notify_alarm: bool
    push_notify_call: bool
    alarm_light_luminance: Any
    Alarm_DetectHumanCar: Any
    diskCapacity: Any
    NightVision_Model: Any
    battery_camera_work_mode: Any
    Alarm_AdvancedDetect: Any
    resouceid: Any
    supportExt: Any
    # Backwards-compatibility aliases used by integration layers
    optionals: Any
    switches: dict[int, bool]
    # Note: Top-level pagelist keys like 'WIFI', 'SWITCH', 'STATUS', etc. are
    # merged into the returned dict dynamically in status() to allow consumers
    # to access new data without library changes. We intentionally avoid adding
    # parallel curated aliases like 'wifiInfos', 'switches', or 'optionals'.


class EzvizCamera:
    """Representation of an Ezviz camera device.

    Wraps the Ezviz pagelist/device mapping and surfaces a stable API
    to query status and perform common actions (PTZ, switches, alarm
    settings, etc.). Designed for use in Home Assistant and scripts.
    """

    def __init__(
        self,
        client: Any,
        serial: str,
        device_obj: EzvizDeviceRecord | dict | None = None,
        *,
        switches: Mapping[int, bool] | None = None,
    ) -> None:
        """Initialize the camera object.

        Raises:
            InvalidURL: If the API endpoint/connection is invalid when fetching device info.
            HTTPError: If the API returns a non-success HTTP status while fetching device info.
            PyEzvizError: On Ezviz API contract errors or decoding failures.
        """
        self._client = client
        self._serial = serial
        self._alarmmotiontrigger: dict[str, Any] = {
            "alarm_trigger_active": False,
            "timepassed": None,
            "last_alarm_time_str": None,
        }
        self._record: EzvizDeviceRecord | None = None

        if device_obj is None:
            self._device = self._client.get_device_infos(self._serial)
        elif isinstance(device_obj, EzvizDeviceRecord):
            # Accept either a typed record or the original dict
            self._record = device_obj
            self._device = dict(device_obj.raw)
        else:
            self._device = device_obj or {}
        self._last_alarm: dict[str, Any] = {}
        self._switch: dict[int, bool] = {}
        if switches is not None:
            self._switch = dict(switches)
        elif self._record and getattr(self._record, "switches", None):
            self._switch = {int(k): bool(v) for k, v in self._record.switches.items()}
        else:
            self._switch = switch_values(self._device.get("SWITCH"))

    def fetch_key(self, keys: list[Any], default_value: Any = None) -> Any:
        """Fetch dictionary key."""
        return fetch_nested_value(self._device, keys, default_value)

    def _alarm_list(self, prefetched: dict[str, Any] | None = None) -> None:
        """Populate last alarm info for this camera.

        Args:
            prefetched: Optional unified message payload provided by the caller to
                avoid an extra API request. When ``None``, the camera will query the
                cloud API directly with a short date lookback window.

        Raises:
            InvalidURL: If the API endpoint/connection is invalid.
            HTTPError: If the API returns a non-success HTTP status.
            PyEzvizError: On Ezviz API contract errors or decoding failures.
        """
        if prefetched:
            self._last_alarm = self._normalize_unified_message(prefetched)
            _LOGGER.debug("Using prefetched alarm for %s: %s", self._serial, self._last_alarm)
            self._motion_trigger()
            return

        response = self._client.get_device_messages_list(
            serials=self._serial,
            limit=1,
            date="",
            end_time="",
        )
        messages = response.get("message") or response.get("messages") or []
        if not isinstance(messages, list):
            messages = []
        latest_message = next(
            (
                msg
                for msg in messages
                if isinstance(msg, dict) and msg.get("deviceSerial") == self._serial
            ),
            None,
        )
        if latest_message is None:
            _LOGGER.debug(
                "No unified messages found for %s today",
                self._serial,
            )
            return
        self._last_alarm = self._normalize_unified_message(latest_message)
        _LOGGER.debug("Fetched last alarm for %s: %s", self._serial, self._last_alarm)
        self._motion_trigger()

    def _local_ip(self) -> str:
        """Return the preferred reported local address without network access."""
        wifi = self._record.wifi if self._record else self._device.get("WIFI")
        connection = self._record.connection if self._record else self._device.get("CONNECTION")
        return local_ip_address(wifi, connection)

    def _resource_route(
        self,
    ) -> tuple[str, str, str | None, str | None]:
        """Return feature resource identifier, local index, token, and type."""
        resource_infos = self._device.get("resourceInfos") or []
        resources: list[dict[str, Any]] = []
        if isinstance(resource_infos, list):
            resources = [item for item in resource_infos if isinstance(item, dict)]
        elif isinstance(resource_infos, dict):
            resources = [item for item in resource_infos.values() if isinstance(item, dict)]

        device_info = self._device.get("deviceInfos")
        if isinstance(device_info, dict) and device_info.get("deviceCategory") == "BDoorBell":
            # The app's intercom relay actions use Video, not whichever resource
            # pagelist happens to list first (often global). DoorLockMgr config
            # elsewhere in FEATURE_INFO does not establish an actuator route.
            video_resources = [
                item for item in resources if item.get("resourceIdentifier") == "Video"
            ]
            if len(video_resources) > 1:
                raise PyEzvizError(
                    "Ambiguous intercom Video resources; select an explicit resource and "
                    "local index through the client's remote_unlock/remote_lock API"
                )
            if video_resources:
                resources = video_resources
        info = next(iter(resources), None)

        resource_id = "Video"
        local_index: str = "1"
        stream_token: str | None = None
        lock_type: str | None = None

        if info:
            # Feature action URLs use the namespace (e.g. Video/DoorLock),
            # not the opaque resourceId used by resource management APIs.
            identifier = info.get("resourceIdentifier")
            if isinstance(identifier, str) and identifier:
                resource_id = identifier
            elif isinstance(info.get("resourceId"), str):
                # Preserve legacy callers supplying the namespace in resourceId.
                resource_id = info["resourceId"]
            local_idx_value = info.get("localIndex")
            if isinstance(local_idx_value, (int, str)):
                local_index = str(local_idx_value)
            stream_token = info.get("streamToken")
            if isinstance(info.get("type"), str):
                lock_type = info["type"]

        return resource_id, local_index, stream_token, lock_type

    def chime_music(self) -> EzvizChimeMusic | None:
        """Return parsed chime music metadata from status optionals."""
        if self._record:
            return self._record.chime_music
        optionals = self.fetch_key(["STATUS", "optionals"])
        if isinstance(optionals, dict):
            return EzvizChimeMusic.from_api(optionals.get("ChimeMusic"))
        return None

    def get_device_chime_info(self, channel_no: int = 1) -> EzvizDeviceChimeInfo:
        """Return the doorbell chime type/duration configuration."""
        return EzvizDeviceChimeInfo.from_api(
            self._client.get_device_chime_info(self._serial, channel_no)
        )

    def set_device_chime_info(self, sound_type: int, duration: int, channel_no: int = 1) -> bool:
        """Set the doorbell chime type/duration configuration."""
        self._client.set_device_chime_info(
            self._serial,
            channel_no,
            sound_type=sound_type,
            duration=duration,
        )
        return True

    def _motion_trigger(self) -> None:
        """Create motion sensor based on last alarm time.

        Prefer numeric epoch fields if available to avoid parsing localized strings.
        """
        tzinfo = self._get_tzinfo()
        active, seconds_out, last_alarm_str = compute_motion_from_alarm(self._last_alarm, tzinfo)
        if intercom_event_type(self._last_alarm.get("alarmType")) is not None:
            active = False

        self._alarmmotiontrigger = {
            "alarm_trigger_active": active,
            "timepassed": seconds_out,
            "last_alarm_time_str": last_alarm_str,
        }

    def _normalize_unified_message(self, message: dict[str, Any]) -> dict[str, Any]:
        """Normalize unified message payload to legacy alarm shape."""
        ext = message.get("ext")
        if not isinstance(ext, dict):
            ext = {}

        pics_field = ext.get("pics")
        multi_pic = None
        if isinstance(pics_field, str) and pics_field:
            multi_pic = next((part for part in pics_field.split(";") if part), None)

        def _first_valid(*candidates: Any) -> str:
            for candidate in candidates:
                if isinstance(candidate, str) and candidate:
                    return candidate
            return DEFAULT_ALARM_IMAGE_URL

        pic_url = _first_valid(
            message.get("pic"),
            multi_pic,
            message.get("defaultPic"),
        )

        alarm_name = (
            message.get("title") or message.get("detail") or message.get("sampleName") or "NoAlarm"
        )
        alarm_type = ext.get("alarmType") or message.get("subType") or "0000"

        time_value: Any = message.get("time")
        if isinstance(time_value, str):
            try:
                time_value = int(time_value)
            except (TypeError, ValueError):
                try:
                    time_value = float(time_value)
                except (TypeError, ValueError):
                    time_value = None

        time_str = message.get("timeStr") or ext.get("alarmStartTime")

        return {
            "alarmId": message.get("msgId"),
            "deviceSerial": message.get("deviceSerial"),
            "channel": message.get("channel"),
            "alarmStartTime": time_value,
            "alarmStartTimeStr": time_str,
            "alarmTime": time_value,
            "alarmTimeStr": time_str,
            "picUrl": pic_url,
            "picChecksum": message.get("picChecksum") or ext.get("picChecksum"),
            "picCrypt": message.get("picCrypt") or ext.get("picCrypt"),
            "sampleName": alarm_name,
            "alarmType": alarm_type,
            "msgSource": "unifiedmsg",
            "ext": ext,
        }

    def _get_tzinfo(self) -> datetime.tzinfo:
        """Return tzinfo from camera setting if recognizable, else local tzinfo."""
        tz_val = self.fetch_key(["STATUS", "optionals", "timeZone"])
        return parse_timezone_value(tz_val)

    def _is_alarm_schedules_enabled(self) -> bool:
        """Check if alarm schedules enabled."""
        plans = self.fetch_key(["TIME_PLAN"], []) or []
        sched = next(
            (item for item in plans if isinstance(item, dict) and item.get("type") == 2),
            None,
        )
        return bool(sched and sched.get("enable"))

    def status(
        self,
        refresh: bool = True,
        *,
        latest_alarm: dict[str, Any] | None = None,
    ) -> CameraStatus:
        """Return the status of the camera.

        refresh: if True, updates alarm info via network before composing status.
        latest_alarm: Optional prefetched unified message payload to avoid an extra
            HTTP request when ``refresh`` is True.

        Raises:
            InvalidURL: If the API endpoint/connection is invalid while refreshing.
            HTTPError: If the API returns a non-success HTTP status while refreshing.
            PyEzvizError: On Ezviz API contract errors or decoding failures.
        """
        if refresh:
            self._alarm_list(prefetched=latest_alarm)

        name = self._record.name if self._record else self.fetch_key(["deviceInfos", "name"])
        version = (
            self._record.version if self._record else self.fetch_key(["deviceInfos", "version"])
        )
        dev_status = (
            self._record.status if self._record else self.fetch_key(["deviceInfos", "status"])
        )
        category = (
            self._record.device_category
            if self._record
            else device_category(self._device, require_agreement=True)
        )
        device_sub_category = (
            self._record.device_sub_category
            if self._record
            else self.fetch_key(["deviceInfos", "deviceSubCategory"])
        )
        conn = (self._record.connection if self._record else self._device.get("CONNECTION")) or {}
        wan_ip = conn.get("netIp") or self.fetch_key(["CONNECTION", "netIp"])
        local_rtsp_port = self.fetch_key(["CONNECTION", "localRtspPort"])

        data: dict[str, Any] = {
            "serial": self._serial,
            "name": name,
            "version": version,
            **firmware_status(self.fetch_key(["UPGRADE"]), self.fetch_key(["STATUS"])),
            "status": dev_status,
            "device_category": category,
            "device_sub_category": device_sub_category,
            "upgrade_percent": self.fetch_key(["STATUS", "upgradeProcess"]),
            "latest_firmware_info": self.fetch_key(["UPGRADE", "upgradePackageInfo"]),
            "alarm_notify": _alarm_notify_enabled(self.fetch_key(["STATUS", "globalStatus"])),
            "alarm_schedules_enabled": self._is_alarm_schedules_enabled(),
            "alarm_sound_mod": reported_alarm_sound_mode(self._device).name,
            "encrypted": bool(self.fetch_key(["STATUS", "isEncrypt"])),
            "encrypted_pwd_hash": self.fetch_key(["STATUS", "encryptPwd"]),
            "local_ip": self._local_ip(),
            "wan_ip": wan_ip,
            "supportExt": (
                self._record.support_ext
                if self._record
                else self.fetch_key(["deviceInfos", "supportExt"])  # convenience top-level
            ),
            # Backwards-compatibility aliases
            "optionals": self.fetch_key(["STATUS", "optionals"]),
            "switches": self._switch,
            "mac_address": self.fetch_key(["deviceInfos", "mac"]),
            "offline_notify": bool(self.fetch_key(["deviceInfos", "offlineNotify"])),
            "last_offline_time": self.fetch_key(["deviceInfos", "offlineTime"]),
            "reported_local_rtsp_port": _reported_local_rtsp_port(local_rtsp_port),
            "local_rtsp_port": (
                "554" if local_rtsp_port in (0, "0", None) else str(local_rtsp_port)
            ),
            "supported_channels": self.fetch_key(["deviceInfos", "channelNumber"]),
            "battery_level": self.fetch_key(["STATUS", "optionals", "powerRemaining"]),
            "PIR_Status": self.fetch_key(["STATUS", "pirStatus"]),
            "Motion_Trigger": self._alarmmotiontrigger["alarm_trigger_active"],
            "Seconds_Last_Trigger": self._alarmmotiontrigger["timepassed"],
            # Keep last_alarm_time in sync with the time actually used to
            # compute Motion_Trigger/Seconds_Last_Trigger.
            "last_alarm_time": self._alarmmotiontrigger.get("last_alarm_time_str")
            or self._last_alarm.get("alarmStartTimeStr"),
            "last_alarm_pic": self._last_alarm.get(
                "picUrl",
                DEFAULT_ALARM_IMAGE_URL,
            ),
            "last_alarm_type_code": self._last_alarm.get("alarmType", "0000"),
            "last_alarm_type_name": self._last_alarm.get("sampleName", "NoAlarm"),
            "cam_timezone": self.fetch_key(["STATUS", "optionals", "timeZone"]),
            "push_notify_alarm": _push_enabled(self.fetch_key(["NODISTURB", "alarmEnable"])),
            "push_notify_call": _push_enabled(self.fetch_key(["NODISTURB", "callingEnable"])),
            "alarm_light_luminance": self.fetch_key(
                ["STATUS", "optionals", "Alarm_Light", "luminance"]
            ),
            "Alarm_DetectHumanCar": self.fetch_key(
                ["STATUS", "optionals", "Alarm_DetectHumanCar", "type"]
            ),
            "diskCapacity": string_to_list(self.fetch_key(["STATUS", "optionals", "diskCapacity"])),
            "NightVision_Model": self.fetch_key(["STATUS", "optionals", "NightVision_Model"]),
            "battery_camera_work_mode": self.fetch_key(
                ["STATUS", "optionals", "batteryCameraWorkMode"], -1
            ),
            "Alarm_AdvancedDetect": self.fetch_key(
                ["STATUS", "optionals", "Alarm_AdvancedDetect", "type"]
            ),
            "resouceid": self.fetch_key(["resourceInfos", 0, "resourceId"]),
        }

        if category in ("BDoorBell", "DBScreen"):
            data["do_not_disturb"] = do_not_disturb_value(self._device)

        # Include all top-level keys from the pagelist/device mapping to allow
        # consumers to access new fields without library updates. We do not
        # overwrite curated keys above if there is a name collision.
        source_map = dict(self._record.raw) if self._record else dict(self._device)
        for key, value in source_map.items():
            if key not in data:
                data[key] = value

        return cast(CameraStatus, data)

    # essential_status() was removed in favor of including all top-level
    # pagelist keys directly in status().

    def move(
        self,
        direction: Literal["right", "left", "down", "up"],
        speed: int = 5,
        *,
        channel: int | None = None,
    ) -> bool:
        """Send a START followed immediately by a STOP on the same playback channel.

        This convenience method does not wait for physical movement. It
        returns True only after both requests succeed; if START raises, STOP
        is not sent.

        direction: one of "right", "left", "down", "up".
        speed: movement speed, expected range 1..10 (inclusive).
        channel: reported playback channel; omit for the existing channel-1 default.

        Raises:
            PyEzvizError: On invalid parameters or API failures.
            InvalidURL: If the API endpoint/connection is invalid.
            HTTPError: If the API returns a non-success HTTP status.
        """
        if speed < 1 or speed > 10:
            raise PyEzvizError(f"Invalid speed: {speed}. Expected 1..10")

        dir_up = direction.upper()
        _LOGGER.debug("PTZ %s at speed %s for %s", dir_up, speed, self._serial)
        # Omit the new keyword for existing client adapters on the default route.
        route = {} if channel is None else {"channel": channel}
        self._client.ptz_control(dir_up, self._serial, "START", speed, **route)
        self._client.ptz_control(dir_up, self._serial, "STOP", speed, **route)

        return True

    # Public helper to refresh alarms without calling status()
    def refresh_alarms(self) -> None:
        """Refresh last alarm information from the API."""
        self._alarm_list()

    def move_coordinates(self, x_axis: float, y_axis: float) -> bool:
        """Move camera to specified coordinates.

        Raises:
            PyEzvizError: On API failures.
            InvalidURL: If the API endpoint/connection is invalid.
            HTTPError: If the API returns a non-success HTTP status.
        """
        _LOGGER.debug("PTZ move to coordinates x=%s y=%s for %s", x_axis, y_axis, self._serial)
        return self._client.ptz_control_coordinates(self._serial, x_axis, y_axis)

    def door_unlock(self) -> bool:
        """Unlock the door lock.

        Raises:
            PyEzvizError: On API failures.
            InvalidURL: If the API endpoint/connection is invalid.
            HTTPError: If the API returns a non-success HTTP status.
        """
        _LOGGER.debug("Remote door unlock for %s", self._serial)
        user = str(getattr(self._client, "_token", {}).get("username", ""))
        resource_id, local_index, stream_token, lock_type = self._resource_route()
        return self._client.remote_unlock(
            self._serial,
            user,
            2,
            resource_id=resource_id,
            local_index=local_index,
            stream_token=stream_token,
            lock_type=lock_type,
        )

    def gate_unlock(self) -> bool:
        """Unlock the gate lock.

        Raises:
            PyEzvizError: On API failures.
            InvalidURL: If the API endpoint/connection is invalid.
            HTTPError: If the API returns a non-success HTTP status.
        """
        _LOGGER.debug("Remote gate unlock for %s", self._serial)
        user = str(getattr(self._client, "_token", {}).get("username", ""))
        resource_id, local_index, stream_token, lock_type = self._resource_route()
        return self._client.remote_unlock(
            self._serial,
            user,
            1,
            resource_id=resource_id,
            local_index=local_index,
            stream_token=stream_token,
            lock_type=lock_type,
        )

    def door_lock(self) -> bool:
        """Lock the door remotely."""
        _LOGGER.debug("Remote door lock for %s", self._serial)
        user = str(getattr(self._client, "_token", {}).get("username", ""))
        resource_id, local_index, stream_token, lock_type = self._resource_route()
        return self._client.remote_lock(
            self._serial,
            user,
            2,
            resource_id=resource_id,
            local_index=local_index,
            stream_token=stream_token,
            lock_type=lock_type,
        )

    def gate_lock(self) -> bool:
        """Lock the gate remotely."""
        _LOGGER.debug("Remote gate lock for %s", self._serial)
        user = str(getattr(self._client, "_token", {}).get("username", ""))
        resource_id, local_index, stream_token, lock_type = self._resource_route()
        return self._client.remote_lock(
            self._serial,
            user,
            1,
            resource_id=resource_id,
            local_index=local_index,
            stream_token=stream_token,
            lock_type=lock_type,
        )

    def alarm_notify(self, enable: bool) -> bool:
        """Enable/Disable camera notification when movement is detected.

        Raises:
            PyEzvizError: On API failures.
            InvalidURL: If the API endpoint/connection is invalid.
            HTTPError: If the API returns a non-success HTTP status.
        """
        _LOGGER.debug("Set alarm notify=%s for %s", enable, self._serial)
        return self._client.set_camera_defence(self._serial, int(enable))

    def alarm_sound(self, sound_type: int) -> bool:
        """Enable/Disable camera sound when movement is detected.

        Raises:
            PyEzvizError: On API failures.
            InvalidURL: If the API endpoint/connection is invalid.
            HTTPError: If the API returns a non-success HTTP status.
        """
        # we force enable = 1 , to make sound...
        _LOGGER.debug("Trigger alarm sound type=%s for %s", sound_type, self._serial)
        return self._client.alarm_sound(self._serial, sound_type, 1)

    def do_not_disturb(self, enable: bool) -> bool:
        """Enable/Disable do not disturb.

        if motion triggers are normally sent to your device as a
        notification, then enabling this feature stops these notification being sent.
        The alarm event is still recorded in the EzViz app as normal.

        Raises:
            PyEzvizError: On API failures.
            InvalidURL: If the API endpoint/connection is invalid.
            HTTPError: If the API returns a non-success HTTP status.
        """
        _LOGGER.debug("Set do_not_disturb=%s for %s", enable, self._serial)
        return self._client.do_not_disturb(self._serial, int(enable))

    def alarm_detection_sensitivity(self, sensitivity: int, type_value: int = 0) -> bool:
        """Set motion detection sensitivity.

        sensitivity: device-specific integer scale.
        type_value: optional type selector for devices supporting multiple types.

        Raises:
            PyEzvizError: On API failures.
            InvalidURL: If the API endpoint/connection is invalid.
            HTTPError: If the API returns a non-success HTTP status.
        """
        _LOGGER.debug(
            "Set detection sensitivity=%s type=%s for %s",
            sensitivity,
            type_value,
            self._serial,
        )
        return bool(self._client.detection_sensibility(self._serial, sensitivity, type_value))

    # Generic switch helper
    def set_switch(self, switch: DeviceSwitchType, enable: bool = False) -> bool:
        """Set a device switch to enabled/disabled.

        Raises:
            PyEzvizError: On API failures.
            InvalidURL: If the API endpoint/connection is invalid.
            HTTPError: If the API returns a non-success HTTP status.
        """
        _LOGGER.debug("Set switch %s=%s for %s", switch.name, enable, self._serial)
        return self._client.switch_status(self._serial, switch.value, int(enable))

    def switch_device_audio(self, enable: bool = False) -> bool:
        """Switch audio status on a device.

        Raises:
            PyEzvizError, InvalidURL, HTTPError
        """
        return self.set_switch(DeviceSwitchType.SOUND, enable)

    def switch_device_state_led(self, enable: bool = False) -> bool:
        """Switch led status on a device.

        Raises:
            PyEzvizError, InvalidURL, HTTPError
        """
        return self.set_switch(DeviceSwitchType.LIGHT, enable)

    def switch_device_ir_led(self, enable: bool = False) -> bool:
        """Switch ir status on a device.

        Raises:
            PyEzvizError, InvalidURL, HTTPError
        """
        return self.set_switch(DeviceSwitchType.INFRARED_LIGHT, enable)

    def switch_privacy_mode(self, enable: bool = False) -> bool:
        """Switch privacy mode on a device.

        Raises:
            PyEzvizError, InvalidURL, HTTPError
        """
        return self.set_switch(DeviceSwitchType.PRIVACY, enable)

    def switch_sleep_mode(self, enable: bool = False) -> bool:
        """Switch sleep mode on a device.

        Raises:
            PyEzvizError, InvalidURL, HTTPError
        """
        return self.set_switch(DeviceSwitchType.SLEEP, enable)

    def switch_follow_move(self, enable: bool = False) -> bool:
        """Switch follow move.

        Raises:
            PyEzvizError, InvalidURL, HTTPError
        """
        return self.set_switch(DeviceSwitchType.MOBILE_TRACKING, enable)

    def switch_chime_indicator_light(self, enable: bool = False, channel_no: int = 1) -> bool:
        """Switch the HP7/doorbell chime indicator light."""
        return self._client.switch_status(
            self._serial,
            DeviceSwitchType.CHIME_INDICATOR_LIGHT.value,
            int(enable),
            channel_no=channel_no,
        )

    def switch_sound_alarm(self, enable: int | bool = False) -> bool:
        """Sound alarm on a device.

        Raises:
            PyEzvizError, InvalidURL, HTTPError
        """
        _LOGGER.debug("Set sound alarm enable=%s for %s", enable, self._serial)
        return self._client.sound_alarm(self._serial, int(enable))

    def change_defence_schedule(self, schedule: str, enable: int = 0) -> bool:
        """Change defence schedule. Requires json formatted schedules.

        Raises:
            PyEzvizError, InvalidURL, HTTPError
        """
        _LOGGER.debug(
            "Change defence schedule enable=%s for %s payload_len=%s",
            enable,
            self._serial,
            len(schedule) if isinstance(schedule, str) else None,
        )
        return self._client.api_set_defence_schedule(self._serial, schedule, enable)

    @staticmethod
    def _validate_detection_channel(channel: int) -> None:
        if type(channel) is not int or channel < 0:
            raise ValueError("channel must be a nonnegative integer")

    def _message_interval_channel(self, channel: int, device: Mapping[str, Any]) -> int:
        info = device.get("deviceInfos")
        category = info.get("deviceSubCategory") if isinstance(info, Mapping) else None
        if not isinstance(category, str) or not category.strip():
            raise PyEzvizError("Cannot route notification cooldown without a device subcategory")
        return 2 if category == "C8PF" else channel

    def get_device_message_interval(self, *, channel: int) -> int:
        """Read the notification cooldown in seconds."""
        self._validate_detection_channel(channel)
        device = self._client.get_device_infos(self._serial)
        payload = self._client.get_alarm_interval(
            self._serial, self._message_interval_channel(channel, device)
        )
        return _detection_seconds(payload.get("value"))

    def set_device_message_interval(self, minutes: int, *, channel: int) -> None:
        """Set a cooldown of 1 to 30 whole minutes."""
        if type(minutes) is not int or not 1 <= minutes <= 30:
            raise ValueError("minutes must be an integer between 1 and 30")
        self._validate_detection_channel(channel)
        device = self._client.get_device_infos(self._serial)
        target = self._message_interval_channel(channel, device)
        support = SupportExtView.from_camera_data(device)
        self._client.set_alarm_interval(
            self._serial, target, 60 * minutes, device_sync=str(support.get("406")) == "1"
        )

    def get_human_detection_duration(self, *, channel: int) -> int:
        """Read the minimum human detection duration in seconds."""
        self._validate_detection_channel(channel)
        payload = self._client._guarded_config(  # noqa: SLF001
            "GET", self._serial, channel, "BodyDetectTimeInterval"
        )
        return _detection_seconds(payload.get("valueInfo"))

    def set_human_detection_duration(self, seconds: int, *, channel: int) -> None:
        """Set a duration advertised by support extension 363."""
        self._validate_detection_channel(channel)
        if type(seconds) is not int or not 1 <= seconds <= 15:
            raise ValueError("seconds must be an integer between 1 and 15")
        device = self._client.get_device_infos(self._serial)
        variant = str(SupportExtView.from_camera_data(device).get("363"))
        options = {"1": range(1, 11), "2": range(1, 16), "3": (5, 10, 15)}
        if variant not in options:
            raise PyEzvizError("Human detection duration is not advertised")
        if seconds not in options[variant]:
            raise ValueError("Duration is not supported by this camera")
        self._client.set_body_detect_time_interval(self._serial, channel, seconds)

    def get_sound_detection(self, *, channel: int) -> dict[str, Any]:
        """Read the sound classification and its stored dB threshold."""
        return self._notification_config(channel, "sound_detect_type")

    def set_sound_detection_type(self, sound_type: int, *, channel: int) -> None:
        """Select an advertised sound classification without changing its threshold."""
        self._validate_detection_channel(channel)
        tokens = {0: "2", 1: "1", 3: "4"}
        if type(sound_type) is not int or sound_type not in tokens:
            raise ValueError("Sound type must be 0 (noise), 1 (crying), or 3 (pets)")
        support = SupportExtView.from_camera_data(self._client.get_device_infos(self._serial))
        if not support.has("548", [tokens[sound_type]]) or (
            sound_type != 0 and support.has("548", ["-1"])
        ):
            raise PyEzvizError("Sound type is not advertised")
        config = self.get_sound_detection(channel=channel)
        if type(config.get("db")) is not int:
            raise PyEzvizError("Missing sound detection threshold")
        if str(config.get("type")) != str(sound_type):
            config["type"] = sound_type
            self._write_config(channel, "sound_detect_type", config)

    def _loud_noise_uses_legacy_threshold(self) -> bool:
        support = SupportExtView.from_camera_data(self._client.get_device_infos(self._serial))
        flags = {token.strip() for token in str(support.get("549", "")).split(",")} - {""}
        if not support.match_any(("548",), ("2",)) or "-1" in flags or "2" not in flags:
            raise PyEzvizError("Loud-noise sensitivity is not advertised")
        return "0" in flags

    def get_loud_noise_sensitivity(self, *, channel: int) -> Literal["low", "medium", "high"]:
        """Read the current loud-noise slider level on the matching firmware path."""
        self._validate_detection_channel(channel)
        legacy = self._loud_noise_uses_legacy_threshold()
        config = self.get_sound_detection(channel=channel)
        if str(config.get("type")) != "0":
            raise PyEzvizError("Loud-noise detection must be selected first")
        if legacy:
            value = _detection_seconds(config.get("db"))
            if value <= 90:
                return "high" if value <= 55 else "medium" if value <= 75 else "low"
        else:
            rows = self._client.get_motion_detect_sensitivity(self._serial, channel).get(
                "sensitivityInfos"
            )
            matches = (
                [
                    row
                    for row in rows
                    if isinstance(row, Mapping)
                    and "7" in (str(row.get("SubType")), str(row.get("sensitivityType")))
                ]
                if isinstance(rows, list)
                else []
            )
            if len(matches) == 1:
                value = _detection_seconds(matches[0].get("Value"))
                if 1 <= value <= 100:
                    return "low" if value <= 25 else "medium" if value <= 75 else "high"
        raise PyEzvizError("Missing or invalid loud-noise sensitivity")

    def set_loud_noise_sensitivity(
        self, level: Literal["low", "medium", "high"], *, channel: int
    ) -> None:
        """Adjust loud-noise sensitivity on the advertised Android firmware path."""
        self._validate_detection_channel(channel)
        levels = {"low": (1, 90), "medium": (50, 75), "high": (100, 55)}
        if level not in levels:
            raise ValueError("Expected low, medium, or high")
        legacy = self._loud_noise_uses_legacy_threshold()
        config = self.get_sound_detection(channel=channel)
        if str(config.get("type")) != "0":
            raise PyEzvizError("Loud-noise detection must be selected first")
        sensitivity, threshold = levels[level]
        if legacy:
            if type(config.get("db")) is not int:
                raise PyEzvizError("Missing sound detection threshold")
            if config["db"] == threshold:
                return
            config["db"] = threshold
            self._write_config(channel, "sound_detect_type", config)
            return
        self._client._request_control_json(  # noqa: SLF001 - sound-specific form variant
            "PUT",
            f"/v3/devconfig/v1/sensitivity/{self._serial}/{channel}/7/{sensitivity}",
            data={"deviceSerial": self._serial, "channelNo": channel},
            message="Could not set loud-noise sensitivity",
        )

    def _spotlight_exposure_config(self) -> Mapping[str, Any]:
        data = self._client.get_spotlight_auto_exposure(self._serial).get("data")
        if not isinstance(data, Mapping) or type(data.get("enabled")) is not bool:
            raise PyEzvizError("Invalid spotlight exposure compensation payload")
        return data

    def get_spotlight_auto_exposure_enabled(self) -> bool:
        """Read the Android spotlight exposure compensation setting on Video/1."""
        return self._spotlight_exposure_config()["enabled"]

    def set_spotlight_auto_exposure_enabled(self, enabled: bool) -> None:
        """Set exposure compensation only for the advertised, writable auto mode."""
        if type(enabled) is not bool:
            raise ValueError("Expected a boolean exposure compensation state")
        _spotlight.require_exposure_writer(self._client.get_page_list(), self._serial)
        current = self._spotlight_exposure_config()
        if current["enabled"] == enabled:
            return
        if (
            current.keys() - {"enabled", "brightnessAdjustmentMode"}
            or current.get("brightnessAdjustmentMode", "auto") != "auto"
        ):
            raise PyEzvizError("Cannot replace unrecognized spotlight exposure settings")
        self._client.set_spotlight_auto_exposure(self._serial, enabled)

    def get_spotlight_brightness(self, *, channel: int) -> int:
        """Read the luminance field from the night-vision object."""
        config = self._notification_config(channel, "NightVision_Model")
        return _detection_seconds(config.get("luminance"))

    def set_spotlight_brightness(self, brightness: int, *, channel: int) -> None:
        """Adjust brightness after verifying the app's manual slider is available."""
        if type(brightness) is not int or not 20 <= brightness <= 100:
            raise ValueError("Brightness must be an integer from 20 to 100")
        self._validate_detection_channel(channel)
        battery, exposure = _spotlight.manual_slider(self._client.get_page_list(), self._serial)
        if exposure and self.get_spotlight_auto_exposure_enabled():
            raise PyEzvizError("Turn off spotlight auto exposure before adjusting brightness")
        config = self._notification_config(channel, "NightVision_Model")
        if (battery and _detection_seconds(config.get("graphicType")) == 5) or type(
            config.get("luminance")
        ) is not int:
            raise PyEzvizError("Manual spotlight luminance is unavailable")
        if config["luminance"] != brightness:
            config["luminance"] = brightness
            self._write_config(channel, "NightVision_Model", config)

    def _read_event_config(self, app_id: str, path: str) -> str:
        if not isinstance(app_id, str) or not app_id.strip():
            raise ValueError("Expected the full advertised app ID")
        result = self._client.set_iot_action(
            self._serial,
            "Video",
            "1",
            "IntelligentAPP",
            "QueryAppFunctionCfgs",
            {"value": {"conditions": {"conditionList": [{"appId": app_id, "path": path}]}}},
        ).get("data")
        rows = result.get("configLists") if isinstance(result, Mapping) else None
        matches = (
            [
                row.get("payload")
                for row in rows
                if isinstance(row, Mapping)
                and row.get("appId") == app_id
                and row.get("path") == path
            ]
            if isinstance(rows, list)
            else []
        )
        if len(matches) != 1 or not isinstance(matches[0], str):
            raise PyEzvizError("Missing or ambiguous event configuration")
        return matches[0]

    def get_event_light_enabled(self, app_id: str) -> bool:
        """Read the fill-light linkage for one advertised Video/1 app."""
        payload = self._read_event_config(app_id, LIGHT_PATH)
        if payload not in ("true", "false"):
            raise PyEzvizError("Invalid event light payload")
        return payload == "true"

    def set_event_light_enabled(self, app_id: str, enabled: bool) -> None:
        """Change one advertised event linkage, checking loaded apps on managed firmware."""
        if type(enabled) is not bool:
            raise ValueError("Expected a boolean linkage state")
        token = linkage_token(app_id)
        device = self._client.get_device_infos(self._serial)
        flags = SupportExtView.from_camera_data(device)
        if not flags.has("702", [token]):
            raise PyEzvizError("The requested event-light row is not advertised")
        managed = str(flags.get("508", 0))
        if managed == "1":
            resource_id = video_one_app_resource_id(device.get("resourceInfos"))
            require_loaded_linkage_app(
                self._client.get_intelligent_app_detail(self._serial, resource_id), app_id
            )
        elif managed not in ("0", "-1"):
            raise PyEzvizError("Unknown event-light app management capability")
        if self.get_event_light_enabled(app_id) == enabled:
            return
        set_intelligent_app_config(
            self._client,
            self._serial,
            app_id=app_id,
            resource_identifier="Video",
            local_index="1",
            path=LIGHT_PATH,
            payload=json.dumps(enabled),
        )

    def _event_recording_config(self, app_id: str) -> dict[str, Any]:
        config = decode_json(self._read_event_config(app_id, RECORDING_PATH))
        if not isinstance(config, dict) or type(config.get("enabled")) is not bool:
            raise PyEzvizError("Invalid event recording payload")
        return config

    def get_event_recording_enabled(self, app_id: str) -> bool:
        """Read recording for one Video/1 app that advertises the record property."""
        return self._event_recording_config(app_id)["enabled"]

    def set_event_recording_enabled(self, app_id: str, enabled: bool) -> None:
        """Set recording for one active Video/1 algorithm without changing the recording mode."""
        if not isinstance(app_id, str) or not app_id.strip() or type(enabled) is not bool:
            raise ValueError("Expected the full advertised app ID and a boolean recording state")
        resource_id = recording_resource(self._client.get_device_infos(self._serial))
        detail = self._client.get_intelligent_app_detail(self._serial, resource_id)
        require_recording_app(detail, app_id)
        current = self._event_recording_config(app_id)
        if current["enabled"] == enabled:
            return
        if current.keys() != {"enabled"}:
            raise PyEzvizError("Refusing to replace unknown event recording fields")
        set_intelligent_app_config(
            self._client,
            self._serial,
            app_id=app_id,
            resource_identifier="Video",
            local_index="1",
            path=RECORDING_PATH,
            payload=json.dumps({"enabled": enabled}, separators=(",", ":")),
        )

    def _scheduled_light_location_path(self, *, write: bool) -> str:
        return _scheduled_light.location_path(
            self._client.get_page_list(), self._serial, write=write
        )

    def _read_scheduled_light_location(self, path: str) -> tuple[float, float] | None:
        response = self._client._request_control_json(  # noqa: SLF001
            "GET", path, message="Could not read scheduled-light location"
        )
        return _scheduled_light.coordinates(response.get("data"))

    def _write_scheduled_light_location(self, location: tuple[float, float] | None) -> None:
        value = _scheduled_light.map_value(location)
        path = self._scheduled_light_location_path(write=True)
        if self._read_scheduled_light_location(path) == _scheduled_light.coordinates(value):
            return
        self._client._request_control_json(  # noqa: SLF001
            "PUT",
            path,
            json_body={"value": value},
            message="Could not set scheduled-light location",
        )

    def get_scheduled_light_location(self) -> tuple[float, float] | None:
        """Return (latitude, longitude) in signed degrees, or None when sunrise/sunset is off."""
        return self._read_scheduled_light_location(self._scheduled_light_location_path(write=False))

    def set_scheduled_light_location(self, *, latitude: float, longitude: float) -> None:
        """Use these explicit coordinates for sunrise/sunset lighting without editing timers."""
        self._write_scheduled_light_location((latitude, longitude))

    def clear_scheduled_light_location(self) -> None:
        """Turn off sunrise/sunset lighting without changing brightness or weekly windows."""
        self._write_scheduled_light_location(None)

    def _read_light_plan(self, *, for_write: bool) -> ScheduledLightPlan:
        response = self._client._request_control_json(  # noqa: SLF001
            "GET",
            API_ENDPOINT_TIME_PLAN_INFOS,
            params={"deviceSerial": self._serial, "channelNo": 0, "timingPlanType": 11},
            message="Could not read scheduled light plan",
        )
        return _light_windows.read_plan(response, for_write=for_write)

    def get_scheduled_light_plan(self) -> ScheduledLightPlan:
        """Read the legacy Android scheduled light plan on channel zero."""
        return self._read_light_plan(for_write=False)

    def _writable_light_plan(self, *, require_enabled: bool) -> ScheduledLightPlan:
        device = self._client.get_device_infos(self._serial)
        if str(SupportExtView.from_camera_data(device).get("384")) != "1":
            raise PyEzvizError("Scheduled light is not advertised")
        plan = self._read_light_plan(for_write=True)
        if require_enabled and not plan["enabled"]:
            raise PyEzvizError("Enable scheduled lighting before editing windows")
        return plan

    def _save_light_plan(self, enabled: bool, windows: list[ScheduledLightWindow]) -> None:
        self._client._request_control_json(  # noqa: SLF001 - legacy light-specific transport
            "PUT",
            "/v3/devconfig/v3/plan",
            params={
                "timingPlanType": 11,
                "deviceSerial": self._serial,
                "channelNo": 0,
                "enable": int(enabled),
                "timerDefenceQos": json.dumps(windows),
            },
            message="Could not set scheduled light plan",
        )

    def set_scheduled_light_enabled(self, enabled: bool) -> None:
        """Toggle an existing legacy clock plan without changing its windows."""
        if type(enabled) is not bool:
            raise ValueError("Expected a boolean scheduled light state")
        plan = self._writable_light_plan(require_enabled=False)
        if plan["enabled"] != enabled:
            self._save_light_plan(enabled, plan["windows"])

    def add_scheduled_light_window(
        self, *, weekdays: Sequence[int], start_time: str, end_time: str
    ) -> None:
        """Append a weekly window (Monday=0; prefix a next-day end with 'n')."""
        window = _light_windows.make_window(weekdays, start_time, end_time)
        windows = self._writable_light_plan(require_enabled=True)["windows"]
        windows.append(window)
        _light_windows.validate_windows(windows)
        self._save_light_plan(True, windows)

    def update_scheduled_light_window(
        self,
        expected: ScheduledLightWindow,
        *,
        weekdays: Sequence[int],
        start_time: str,
        end_time: str,
    ) -> None:
        """Replace the matching row from get_scheduled_light_plan(), preserving siblings."""
        window = _light_windows.make_window(weekdays, start_time, end_time)
        windows = self._writable_light_plan(require_enabled=True)["windows"]
        index = _light_windows.index_of(windows, expected)
        if windows[index] == window:
            return
        windows[index] = window
        _light_windows.validate_windows(windows)
        self._save_light_plan(True, windows)

    def remove_scheduled_light_window(self, expected: ScheduledLightWindow) -> None:
        """Remove an exact, freshly matched row; removing the last row turns the clock plan off."""
        windows = self._writable_light_plan(require_enabled=True)["windows"]
        del windows[_light_windows.index_of(windows, expected)]
        self._save_light_plan(bool(windows), windows)

    def _human_lingering_config(self) -> Mapping[str, Any]:
        data = self._client.get_device_feature_value(
            self._serial, "Video", "HumanDetection", "LongStayTime", local_index="1"
        ).get("data")
        if not isinstance(data, Mapping):
            raise PyEzvizError("Invalid human lingering configuration")
        return data

    def get_human_lingering_duration(self) -> int:
        """Read the human lingering threshold in seconds on the app's Video/1 route."""
        return _detection_seconds(self._human_lingering_config().get("staytime"))

    def set_human_lingering_duration(self, seconds: int) -> None:
        """Set 0 to 120 seconds after a successful live read of the Video/1 property."""
        if type(seconds) is not int or not 0 <= seconds <= 120:
            raise ValueError("seconds must be an integer between 0 and 120")
        self._require_lingering_editor()
        current = self._human_lingering_config()
        if _detection_seconds(current.get("staytime")) == seconds:
            return
        if current.keys() != {"staytime"}:
            raise PyEzvizError("Cannot replace unrecognized human lingering fields")
        self._client.set_iot_feature(
            self._serial,
            "Video",
            "1",
            "HumanDetection",
            "LongStayTime",
            {"value": {"staytime": seconds}},
        )

    def _require_lingering_editor(self, *, vehicle_app: str | None = None) -> None:
        editor = _lingering.editor_resource(
            self._client.get_page_list(), self._serial, vehicle_app=vehicle_app
        )
        detail = self._client.get_intelligent_app_detail(self._serial, editor.resource_id)
        if vehicle_app is None:
            _lingering.require_human_app(detail, decoupled=editor.decoupled)
        else:
            _lingering.require_vehicle_app(detail, vehicle_app, decoupled=editor.decoupled)
        if not editor.check_time_lapse:
            return
        data = self._client._request_control_json(  # noqa: SLF001
            "GET",
            f"{API_ENDPOINT_IOT_FEATURE}{self._serial.upper()}/Video/1/BatCustomSpecial/TimeLapseMode",
            message="Could not check time-lapse before editing lingering",
        ).get("data")
        if (
            not isinstance(data, Mapping)
            or type(data.get("enable")) is not int
            or data["enable"] != 0
        ):
            raise PyEzvizError("Cannot edit lingering while time-lapse is active or unknown")

    def _read_parking_rules(self) -> object:
        return self._client.get_device_feature_value(
            self._serial, "Video", "Parking", _lingering.PROPERTY, local_index="1"
        ).get("data")

    def get_vehicle_lingering_duration(self) -> int:
        """Read parking rule 10 in seconds, without relying on rule order."""
        data = self._read_parking_rules()
        rows = data.get("ruleInfo") if isinstance(data, Mapping) else None
        if not isinstance(rows, list):
            raise PyEzvizError("Missing parking rules")
        matches = [
            row for row in rows if isinstance(row, Mapping) and str(row.get("ruleID")) == "10"
        ]
        if len(matches) != 1:
            raise PyEzvizError("Missing or ambiguous vehicle lingering rule")
        rule = matches[0]
        if "enabled" in rule:
            if type(rule["enabled"]) is not bool:
                raise PyEzvizError("Invalid vehicle lingering enabled state")
            if not rule["enabled"]:
                # Android stores a five-second placeholder when disabling this rule.
                return 0
        return _detection_seconds(rule.get("timeThreshold"))

    def set_vehicle_lingering_duration(self, seconds: int, *, app_id: str) -> None:
        """Set a lone standard parking rule to 0 (off) or 1-15 whole minutes in seconds.

        Pass the active algorithm's full ID to verify editor availability. The
        setting itself belongs to Video/1, not to an individual algorithm.
        """
        _lingering.validate_selection(seconds, app_id)
        self._require_lingering_editor(vehicle_app=app_id)
        value = _lingering.updated_rules(self._read_parking_rules(), seconds)
        if value is not None:
            self._client.set_iot_feature(
                self._serial, "Video", "1", "Parking", _lingering.PROPERTY, {"value": value}
            )

    def get_message_notification_types(self, *, channel: int) -> dict[str, Any]:
        """Read the channel's Message_Notify object, including unedited fields."""
        return self._notification_config(channel, "Message_Notify")

    def _notification_config(self, channel: int, key: str) -> dict[str, Any]:
        self._validate_detection_channel(channel)
        result = self._client._guarded_config("GET", self._serial, channel, key)  # noqa: SLF001
        config = decode_json(result.get("valueInfo"))
        if not isinstance(config, dict):
            raise PyEzvizError(f"Missing or invalid {key} configuration")
        return config

    def _write_config(self, channel: int, key: str, config: Mapping[str, Any]) -> None:
        self._client._guarded_config(  # noqa: SLF001
            "PUT", self._serial, channel, key, value=json.dumps(config, allow_nan=False)
        )

    def set_message_notification_type(
        self, kind: Literal["pir", "humanoid"], enabled: bool, *, channel: int
    ) -> None:
        """Change only the selected notification field on a supported channel."""
        self._validate_detection_channel(channel)
        if kind not in ("pir", "humanoid") or type(enabled) is not bool:
            raise ValueError("Expected pir or humanoid and a boolean state")
        device = self._client.get_device_infos(self._serial)
        support = SupportExtView.from_camera_data(device)
        raw_types = support.get("444")
        types = {token.strip() for token in str(raw_types).split(",")}
        if str(support.get("509")) != "1" or (("6" if kind == "pir" else "3") not in types):
            raise PyEzvizError("Requested notification type is not advertised")
        if {"3", "6"} <= types:
            mode = self._notification_config(channel, "Alarm_DetectHumanCar").get("type")
            if str(mode) != ("5" if kind == "pir" else "1"):
                raise PyEzvizError(
                    "Requested notification type is not active in the detection mode"
                )
        config = self.get_message_notification_types(channel=channel)
        if str(config.get(kind)) not in ("0", "1"):
            raise PyEzvizError("Missing or invalid notification type state")
        config[kind] = int(enabled)
        self._write_config(channel, "Message_Notify", config)

    def set_battery_camera_work_mode(self, work_mode: BatteryCameraWorkMode) -> bool:
        """Change work mode for battery powered camera device.

        Raises:
            PyEzvizError, InvalidURL, HTTPError
        """
        _LOGGER.debug("Set battery camera work mode=%s for %s", work_mode.name, self._serial)
        return self._client.set_battery_camera_work_mode(self._serial, work_mode.value)
