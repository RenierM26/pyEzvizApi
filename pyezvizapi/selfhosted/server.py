"""Asyncio LBS + DAS server that lets EZVIZ devices run without the vendor cloud.

Point the device's LBS name (``litedev.<region>.ezvizlife.com``) at the host
running :class:`SelfHostedServer` (DNS override or NAT on the router). The
device then authenticates locally, is redirected to the local DAS and keeps an
encrypted MQTT session open, over which it pushes switch state and accepts
switch commands.

No key persistence is required: after a restart the server answers the
device's first DAS CONNECT with :data:`~.codec.CONNACK_REAUTHENTICATE` and its
fast re-authentication with :data:`~.codec.REFRESH_REJECT_UNKNOWN_KEY`, which
makes the device perform a fresh full authentication within seconds.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from enum import Enum
import json
import logging
import math
import os
import time
from types import MappingProxyType
from typing import Any
from xml.etree.ElementTree import ParseError

from pyezvizapi.constants import DeviceSwitchType, SoundMode

from . import _settings, codec
from ._settings import DevicePlan, MotionDetectionArea

_LOGGER = logging.getLogger(__name__)

DEFAULT_LBS_PORT = 8666
DEFAULT_DAS_PORT = 8820
DEFAULT_KEEPALIVE = 30
MAX_FRAME = 65536
# Unused LBS keys kept per device: a replayed authentication that happens to
# succeed cannot displace the key the genuine device has just negotiated.
MAX_PENDING_KEYS = 4
MAX_REFUSED_IDENTITIES = 128
HANDSHAKE_TIMEOUT = 10.0
COMMAND_TIMEOUT = 10.0

# Switch types reported by ``SWITCHENABLE`` on CS-T30 smart plugs.
SWITCH_RELAY = 14
SWITCH_STATUS_LED = 3

TOPIC_SWITCH_REPORT = (1100, 12355)
TOPIC_NET_STATUS = (1100, 12354)
TOPIC_TIME_QUERY = (1100, 12319)
TOPIC_SWITCH_RESULT = (1100, 18700)
_SWITCH_COMMAND_CS_T30 = (1100, 18699)
_SWITCH_COMMAND_CAMERA = (1001, 18699)
# Accept either observed domain without inferring a route from the switch ID.
_TRIAL_REPORT = (3100, 12355)
_TRIAL_RESULT = (3100, 18700)
_WDR_SWITCH = (3100, DeviceSwitchType.WIDE_DYNAMIC_RANGE.value)
_SWITCH_RESULTS = frozenset((domain, 18700) for domain in _settings.SWITCH_DOMAINS)
_QueryValue = int | MotionDetectionArea | None
_Reply = tuple[int, _QueryValue]  # result code and optional query value


class DeviceProfile(Enum):
    """Explicit command routing, not model detection or a list of supported devices."""

    CS_T30 = "cs_t30"
    CAMERA = "camera"
    CAMERA_SWITCH_TRIAL = "camera_switch_trial"
    CAMERA_SETTINGS_TRIAL = "camera_settings_trial"

    # Keep existing Python callers and stored profile names on the same routes.
    HUSKY = CAMERA
    HUSKY_SWITCH_TRIAL = CAMERA_SWITCH_TRIAL
    HUSKY_SETTINGS_TRIAL = CAMERA_SETTINGS_TRIAL

    @classmethod
    def _missing_(cls, value: object) -> DeviceProfile | None:
        """Accept the original serialized values without creating extra profiles."""
        match value:
            case "husky":
                return cls.CAMERA
            case "husky_switch_trial":
                return cls.CAMERA_SWITCH_TRIAL
            case "husky_settings_trial":
                return cls.CAMERA_SETTINGS_TRIAL
            case _:
                return None

    def switch_topic(self, subserial: str, switch_type: int) -> str:
        """Default topic without any per-device switch routes."""
        return _switch_route(self, subserial, switch_type, {})[0]


_TRIAL_PROFILES = (DeviceProfile.CAMERA_SWITCH_TRIAL, DeviceProfile.CAMERA_SETTINGS_TRIAL)


def _validate_switch_id(switch_type: int) -> None:
    if type(switch_type) is not int or not 1 <= switch_type <= _settings.MAX_SWITCH_ID:
        raise ValueError("Expected a positive switch ID of at most ten digits")


def _switch_route(
    profile: DeviceProfile, subserial: str, switch_type: int, routes: Mapping[int, int]
) -> tuple[str, tuple[int, int]]:
    reply = TOPIC_SWITCH_RESULT
    if profile is DeviceProfile.CS_T30:
        domain, command = _SWITCH_COMMAND_CS_T30
    else:
        if profile in _TRIAL_PROFILES:
            _validate_switch_id(switch_type)
        if profile is DeviceProfile.CAMERA_SETTINGS_TRIAL and switch_type in routes:
            # The device chooses the module by Type, not by the outbound topic.
            reply = (routes[switch_type], 18700)
        elif profile is not DeviceProfile.CAMERA_SWITCH_TRIAL and switch_type != SWITCH_STATUS_LED:
            raise ValueError("The camera profile supports only the status LED by default")
        domain, command = _SWITCH_COMMAND_CAMERA
    return f"/{subserial}/{domain}/{command}", reply


class DeviceNotConnected(ConnectionError):
    """The device has no active DAS session."""


class DeviceCommandError(RuntimeError):
    """The device answered a command with a non-zero result."""

    def __init__(self, result: int) -> None:
        self.result = result
        super().__init__(f"Device rejected command (Result={result})")


def _freeze_json(value: Any) -> Any:
    """Detach and freeze the JSON containers in a snapshot."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze_json(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json(item) for item in value)
    return value


@dataclass(frozen=True)
class DeviceState:
    """Read-only snapshot of the last reports and link state of one device."""

    subserial: str
    connected: bool = False
    switches: Mapping[int, bool] = field(default_factory=dict)
    info: Mapping[str, Any] = field(default_factory=dict)
    network: Mapping[str, str] = field(default_factory=dict)
    last_seen: float | None = None
    motion_sensitivity: int | None = None
    alarm_tone: SoundMode | None = None
    switches_by_domain: Mapping[tuple[int, int], bool] = field(default_factory=dict, repr=False)
    reported_settings: Mapping[tuple[int, str], _settings.SettingValue] = field(
        default_factory=dict, repr=False
    )
    reported_plans: Mapping[tuple[int, int], DevicePlan | None] = field(
        default_factory=dict, repr=False
    )

    def __post_init__(self) -> None:
        object.__setattr__(self, "switches", MappingProxyType(dict(self.switches)))
        object.__setattr__(self, "info", _freeze_json(self.info))
        object.__setattr__(self, "network", MappingProxyType(dict(self.network)))
        object.__setattr__(
            self, "switches_by_domain", MappingProxyType(dict(self.switches_by_domain))
        )
        object.__setattr__(self, "reported_settings", _freeze_json(self.reported_settings))
        object.__setattr__(self, "reported_plans", MappingProxyType(dict(self.reported_plans)))


@dataclass
class _DeviceState:
    """Mutable state owned by the server."""

    subserial: str
    connected: bool = False
    switches: dict[int, bool] = field(default_factory=dict)
    info: dict[str, Any] = field(default_factory=dict)
    network: dict[str, str] = field(default_factory=dict)
    last_seen: float | None = None
    motion_sensitivity: int | None = None
    alarm_tone: SoundMode | None = None
    switches_by_domain: dict[tuple[int, int], bool] = field(default_factory=dict)
    reported_settings: dict[tuple[int, str], _settings.SettingValue] = field(
        default_factory=dict, repr=False
    )
    reported_plans: dict[tuple[int, int], DevicePlan | None] = field(
        default_factory=dict, repr=False
    )

    # Track receipt separately from public values: a repeat can be fresh
    # evidence for a write without being a change for subscribers.
    wdr_switch_seen: bool = False
    fresh_picture: set[tuple[int, str]] = field(default_factory=set)

    def consume_picture_report(
        self, key: tuple[int, str], expected: _settings.SettingValue | None
    ) -> None:
        """Recheck this selector under the command lock, then consume its evidence."""
        if (
            not self.connected
            or key not in self.fresh_picture
            or not isinstance(expected, Mapping)
            or self.reported_settings.get(key) != expected
        ):
            raise ValueError("Need fresh, unchanged picture reports on this connection")
        if key == _settings.WDR_STATUS:
            switch = self.switches_by_domain.get(_WDR_SWITCH)
            if (
                not self.wdr_switch_seen
                or switch is None
                or expected != _settings.wdr_value(switch)
            ):
                raise ValueError("Need fresh matching WDR reports in mode 0 at position 0")
            self.wdr_switch_seen = False
        elif key == _settings.DAY_NIGHT_STATUS:
            if expected["mode"] != 0 or expected["sensitivity"] not in (1, 2, 3):
                raise ValueError("Day/night sensitivity requires automatic mode and a known level")
        elif key == _settings.IMAGE_STATUS and not all(
            type(v) is int and 0 <= v <= 100 for v in expected.values()
        ):
            raise ValueError("Need reported image levels from 0 to 100")
        self.fresh_picture.remove(key)

    def apply_settings_report(self, topic: tuple[int, int], body: bytes) -> bool:
        """Merge only reported values. An empty or partial report is not a reset."""
        domain, _ = topic
        if topic == _settings.SENSITIVITY_REPORT:
            level = _settings.parse_sensitivity_report(body, self.subserial)
            if level == self.motion_sensitivity:
                return False
            self.motion_sensitivity = level
        elif topic == _settings.TONE_REPORT:
            mode = _settings.parse_tone_report(body, self.subserial)
            if mode is self.alarm_tone:
                return False
            self.alarm_tone = mode
        elif topic in _settings.EXTRA_SWITCH_REPORTS:
            switches = _settings.parse_switch_report(body, self.subserial, extra_domain=domain)
            changes = {(domain, k): v for k, v in switches.items()}
            if topic == _TRIAL_REPORT:
                # The parser skips unknown entries. Require a usable 604 in
                # the latest switch report, not just a cached value.
                self.wdr_switch_seen = _WDR_SWITCH in changes
            if all(self.switches_by_domain.get(k) == v for k, v in changes.items()):
                return False
            self.switches_by_domain.update(changes)
        elif topic in _settings.PLAN_REPORTS:
            kind, plan = _settings.parse_plan(body, self.subserial, domain)
            plan_key = (domain, kind)
            if plan_key in self.reported_plans and self.reported_plans[plan_key] == plan:
                return False
            self.reported_plans[plan_key] = plan
        else:
            key, value = _settings.parse_setting(topic, body, self.subserial)
            if key in _settings.PICTURE_STATUSES:
                self.fresh_picture.add(key)
            if self.reported_settings.get(key) == value:
                return False
            self.reported_settings[key] = value
        return True


@dataclass(eq=False)
class _Connection:
    """One accepted DAS connection and the session key it proved."""

    writer: asyncio.StreamWriter
    key: bytes


@dataclass
class _Session:
    shared: bytes
    state: _DeviceState
    profile: DeviceProfile
    switch_routes: Mapping[int, int] = field(default_factory=dict)
    device_id: bytes | None = None
    master: bytes | None = None
    # Keys issued by recent LBS authentications and not yet used. Each admits
    # exactly one DAS CONNECT, which must prove it by carrying the encrypted
    # devinfo Will; replays or key-less reconnects get CONNACK 0x0B. Issuing a
    # key never touches the live connection, which keeps its own proven key.
    pending_keys: list[bytes] = field(default_factory=list)
    connection: _Connection | None = None
    sequence: int = 1000
    # Reply topic and sequence on this connection, with one legacy switch alias.
    pending: dict[tuple[tuple[int, int], int], asyncio.Future[_Reply]] = field(default_factory=dict)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def __post_init__(self) -> None:
        if not isinstance(self.switch_routes, Mapping):
            raise ValueError("Expected a mapping of switch IDs to result domains")
        routes = dict(self.switch_routes)
        if routes and self.profile is not DeviceProfile.CAMERA_SETTINGS_TRIAL:
            raise ValueError("Switch routes require the camera settings trial profile")
        for switch_type, domain in routes.items():
            _validate_switch_id(switch_type)
            if type(domain) is not int or domain not in _settings.SWITCH_DOMAINS:
                raise ValueError("Unknown camera switch result domain")
            if switch_type == SWITCH_STATUS_LED and domain != TOPIC_SWITCH_RESULT[0]:
                raise ValueError("The camera status LED uses domain 1100")
        self.switch_routes = MappingProxyType(routes)


async def _read_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    """Read one MQTT-style frame: type byte, varint length, body."""
    first = (await reader.readexactly(1))[0]
    length = 0
    for index in range(4):
        digit = (await reader.readexactly(1))[0]
        length |= (digit & 127) << (7 * index)
        if not digit & 128:
            break
    else:
        raise ValueError("Malformed remaining length")
    if length > MAX_FRAME:
        raise ValueError("Frame exceeds limit")
    return first, await reader.readexactly(length) if length else b""


def _close(writer: asyncio.StreamWriter) -> None:
    with suppress(Exception):
        writer.close()


class SelfHostedServer:
    """Serve LBS and DAS for a fixed set of devices identified by their labels.

    ``devices`` maps sub-serial (for example ``Q12345678``) to the 6-letter
    verification code printed on the device. ``das_address`` is the LAN IP the
    devices must use to reach this host. ``on_update`` is called (in the event
    loop) with the sub-serial whenever a device's :class:`DeviceState` changes.
    On the camera settings trial only, ``switch_routes`` maps each opted-in
    sub-serial to additional switch IDs and their expected result domains.
    """

    def __init__(
        self,
        devices: Mapping[str, str],
        *,
        das_address: str,
        profiles: Mapping[str, DeviceProfile] | None = None,
        switch_routes: Mapping[str, Mapping[int, int]] | None = None,
        host: str | None = None,
        lbs_port: int = DEFAULT_LBS_PORT,
        das_port: int = DEFAULT_DAS_PORT,
        keepalive: int = DEFAULT_KEEPALIVE,
        on_update: Callable[[str], None] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        profiles = profiles or {}
        if profiles.keys() - devices.keys():
            raise ValueError("Profiles require a configured device")
        switch_routes = switch_routes or {}
        if switch_routes.keys() - devices.keys():
            raise ValueError("Switch routes require a configured device")
        self._sessions = {
            serial: _Session(
                codec.share_key_for(serial, code),
                _DeviceState(serial),
                profiles.get(serial, DeviceProfile.CS_T30),
                switch_routes.get(serial, {}),
            )
            for serial, code in devices.items()
        }
        self.das_address = das_address
        self.host = host
        self.lbs_port = lbs_port
        self.das_port = das_port
        self.keepalive = keepalive
        self._on_update = on_update
        self._clock = clock
        self._servers: list[asyncio.Server] = []
        self._writers: set[asyncio.StreamWriter] = set()
        self._closing = False
        self._reported_unknown: dict[str, None] = {}

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        """Bind both listeners. Raises ``OSError`` if a port is unavailable."""
        self._closing = False
        lbs = await asyncio.start_server(self._lbs_client, self.host, self.lbs_port)
        try:
            das = await asyncio.start_server(self._das_client, self.host, self.das_port)
        except BaseException:  # includes cancellation: never leak the LBS port
            lbs.close()
            raise
        self._servers = [lbs, das]
        _LOGGER.info("EZVIZ self-hosted LBS :%s, DAS :%s", self.lbs_port, self.das_port)

    async def stop(self) -> None:
        """Close listeners and every accepted socket, including pending handshakes."""
        self._closing = True
        for server in self._servers:
            server.close()
        for writer in list(self._writers):
            _close(writer)
        for session in self._sessions.values():
            self._retire(session)
        for server in self._servers:
            with suppress(Exception):
                await server.wait_closed()
        self._servers = []

    # ----------------------------------------------------------------- public API

    def add_device(
        self,
        subserial: str,
        verification_code: str,
        *,
        profile: DeviceProfile = DeviceProfile.CS_T30,
        switch_routes: Mapping[int, int] | None = None,
    ) -> DeviceState:
        """Replace keys and optional switch ID → result domain routes for this device."""
        session = _Session(
            codec.share_key_for(subserial, verification_code),
            _DeviceState(subserial),
            profile,
            switch_routes or {},
        )
        self.remove_device(subserial)
        self._sessions[subserial] = session
        return self.state(subserial)

    def remove_device(self, subserial: str) -> None:
        """Stop serving a device and drop its connection, if any."""
        session = self._sessions.pop(subserial, None)
        if session is not None:
            self._retire(session)

    def state(self, subserial: str) -> DeviceState:
        """Return a point-in-time snapshot of a configured device."""
        state = self._sessions[subserial].state
        return DeviceState(
            subserial=state.subserial,
            connected=state.connected,
            switches=state.switches,
            info=state.info,
            network=state.network,
            last_seen=state.last_seen,
            motion_sensitivity=state.motion_sensitivity,
            alarm_tone=state.alarm_tone,
            switches_by_domain=state.switches_by_domain,
            reported_settings=state.reported_settings,
            reported_plans=state.reported_plans,
        )

    @property
    def subserials(self) -> list[str]:
        return list(self._sessions)

    async def set_switch(
        self,
        subserial: str,
        switch_type: int,
        enabled: bool,
        *,
        timeout: float = COMMAND_TIMEOUT,
    ) -> None:
        """Wait for the switch result, not a report. The deadline includes queue time."""
        session = self._sessions[subserial]
        topic, reply = _switch_route(session.profile, subserial, switch_type, session.switch_routes)
        if session.profile in _TRIAL_PROFILES and type(enabled) is not bool:
            raise ValueError("Expected a boolean switch value")
        await self._exchange(
            session,
            topic,
            reply,
            codec.switch_request(subserial, switch_type, enabled),
            timeout,
            version="1.7",
        )

    def _settings_session(self, subserial: str) -> _Session:
        session = self._sessions[subserial]
        if session.profile is not DeviceProfile.CAMERA_SETTINGS_TRIAL:
            raise ValueError("Requires the camera settings trial profile")
        return session

    async def get_motion_sensitivity(
        self, subserial: str, *, operation_code: str, timeout: float = COMMAND_TIMEOUT
    ) -> int:
        """Read channel 1, type 0 (wire scale 1-6) on the camera settings trial.

        Supply an operation code separately from the label verification code.
        The returned level does not change the last independently reported state.
        """
        session = self._settings_session(subserial)
        domain, command = _settings.SENSITIVITY_QUERY
        level = await self._exchange(
            session,
            f"/{subserial}/{domain}/{command}",
            _settings.SENSITIVITY_REPLY,
            _settings.sensitivity_request(operation_code),
            timeout,
            version="2.0",
        )
        if not isinstance(level, int):
            raise ValueError("Missing sensitivity value")
        return level

    async def set_motion_sensitivity(
        self,
        subserial: str,
        level: int,
        *,
        operation_code: str,
        timeout: float = COMMAND_TIMEOUT,
    ) -> None:
        """Request channel 1, type 0 sensitivity (integer 1-6) on the camera settings trial.

        Acknowledgment does not update reported state. Check the device before
        retrying a timed-out request: the change may already have taken effect.
        """
        session = self._settings_session(subserial)
        domain, command = _settings.SENSITIVITY_SET
        await self._exchange(
            session,
            f"/{subserial}/{domain}/{command}",
            _settings.SENSITIVITY_SET_REPLY,
            _settings.sensitivity_set_request(operation_code, level),
            timeout,
            version="2.0",
        )

    async def get_motion_detection_area(
        self, subserial: str, *, operation_code: str, timeout: float = COMMAND_TIMEOUT
    ) -> MotionDetectionArea:
        """Read the channel-1 motion grid on the camera settings trial.

        The result is returned only to the caller, not stored in DeviceState.
        """
        session = self._settings_session(subserial)
        domain, command = _settings.AREA_QUERY
        area = await self._exchange(
            session,
            f"/{subserial}/{domain}/{command}",
            _settings.AREA_REPLY,
            _settings.area_request(operation_code, subserial),
            timeout,
            version="2.0",
        )
        if not isinstance(area, MotionDetectionArea):
            raise ValueError("Missing motion grid")
        return area

    async def set_motion_detection_area(
        self,
        subserial: str,
        area: MotionDetectionArea,
        *,
        operation_code: str,
        timeout: float = COMMAND_TIMEOUT,
    ) -> None:
        """Replace the entire channel-1 grid on the camera settings trial.

        Omitted cells are deselected. Acknowledgment is not a readback; use
        get_motion_detection_area to verify the selection, including after a timeout.
        """
        session = self._settings_session(subserial)
        domain, command = _settings.AREA_SET
        await self._exchange(
            session,
            f"/{subserial}/{domain}/{command}",
            _settings.AREA_SET_REPLY,
            _settings.area_set_request(operation_code, subserial, area),
            timeout,
            version="2.0",
        )

    async def set_wide_dynamic_range(
        self,
        subserial: str,
        enabled: bool,
        *,
        operation_code: str,
        blc_disabled: bool,
        timeout: float = COMMAND_TIMEOUT,
    ) -> None:
        """Request WDR on the camera settings trial, not manual backlight compensation.

        Set blc_disabled=True only after independently verifying that backlight
        compensation is off. Mode 0 can mask an active region. Both the switch
        and inverse_mode must have been reported since connection or the last
        attempt. Acknowledgment does not confirm the new state.
        """
        session = self._settings_session(subserial)
        if blc_disabled is not True:
            raise ValueError("Confirm backlight compensation is disabled before setting WDR")
        await self._set_picture(
            session, _settings.WDR_STATUS, _settings.wdr_request(operation_code, enabled), timeout
        )

    async def set_image_parameters(
        self,
        subserial: str,
        *,
        brightness: int,
        contrast: int,
        saturation: int,
        sharpness: int,
        operation_code: str,
        timeout: float = COMMAND_TIMEOUT,
    ) -> None:
        """Replace all four image levels (0-100) on the camera settings trial.

        Requires a current image_para report. An acknowledgment is not a
        readback. Check a separate report before making another adjustment.
        """
        session = self._settings_session(subserial)
        body = _settings.image_request(
            operation_code,
            brightness=brightness,
            contrast=contrast,
            saturation=saturation,
            sharpness=sharpness,
        )
        await self._set_picture(session, _settings.IMAGE_STATUS, body, timeout)

    async def set_day_night_sensitivity(
        self,
        subserial: str,
        sensitivity: int,
        *,
        operation_code: str,
        timeout: float = COMMAND_TIMEOUT,
    ) -> None:
        """Set automatic day/night sensitivity (1-3), not motion sensitivity.

        Requires a current device_ICR_DSS report in automatic mode. Does not
        select another mode or send the reported schedule.
        """
        session = self._settings_session(subserial)
        body = _settings.day_night_request(operation_code, sensitivity)
        await self._set_picture(session, _settings.DAY_NIGHT_STATUS, body, timeout)

    async def _set_picture(
        self, session: _Session, key: tuple[int, str], body: str, timeout: float
    ) -> None:
        # All three commands share a result route; reports are selector-specific.
        domain, command = _settings.PICTURE_SET
        state = session.state
        expected = state.reported_settings.get(key)
        await self._exchange(
            session,
            f"/{state.subserial}/{domain}/{command}",
            _settings.PICTURE_REPLY,
            body,
            timeout,
            version="2.0",
            before_send=lambda: state.consume_picture_report(key, expected),
        )

    async def set_alarm_tone(
        self,
        subserial: str,
        mode: SoundMode,
        *,
        operation_code: str,
        timeout: float = COMMAND_TIMEOUT,
    ) -> None:
        """Request a persistent Soft or Silent mode, not immediate sound playback.

        Only the camera settings trial accepts this call. A result is not a state
        report; a timeout does not establish whether the device applied the change.
        """
        session = self._settings_session(subserial)
        domain, command = _settings.TONE_SET
        await self._exchange(
            session,
            f"/{subserial}/{domain}/{command}",
            _settings.TONE_REPLY,
            _settings.tone_request(operation_code, mode),
            timeout,
            version="2.0",
        )

    async def _exchange(
        self,
        session: _Session,
        topic: str,
        reply: tuple[int, int],
        body: str,
        timeout: float,
        *,
        version: str,
        before_send: Callable[[], None] | None = None,
    ) -> _QueryValue:
        subserial = session.state.subserial
        connection = session.connection
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        if not math.isfinite(deadline):
            raise ValueError("Command timeout must be finite")
        async with asyncio.timeout_at(deadline), session.lock:
            if loop.time() >= deadline:
                raise TimeoutError
            # Do not send a queued command on a replacement link.
            if (
                connection is None
                or session.connection is not connection
                or connection.writer.is_closing()
            ):
                raise DeviceNotConnected(subserial)
            # Reports can change while queued. Check them under the device lock.
            if before_send is not None:
                before_send()
            writer, key = connection.writer, connection.key
            session.sequence = session.sequence + 1 if session.sequence < 0x7FFFFFFF else 1000
            sequence = session.sequence
            future: asyncio.Future[_Reply] = loop.create_future()
            pending_key = (reply, sequence)
            session.pending[pending_key] = future
            try:
                writer.write(codec.encode_publish(topic, key, sequence, body, version=version))
                await writer.drain()
                result, value = await future
            except ConnectionError as exc:
                if isinstance(exc, DeviceNotConnected):
                    raise
                raise DeviceNotConnected(subserial) from exc
            finally:
                session.pending.pop(pending_key, None)
                if not future.done():
                    future.cancel()
                elif not future.cancelled():
                    # Retirement may fail the reply while drain is still in progress.
                    future.exception()
        if result != 0:
            raise DeviceCommandError(result)
        return value

    # ----------------------------------------------------------------- internals

    def _retire(self, session: _Session, *, publish: bool = True) -> None:
        """Drop the active DAS connection and fail its pending commands.

        Its handler then sees a closed socket and leaves the session alone.
        ``publish`` reports the disconnection (skipped when a proven connection
        replaces it at once).
        """
        connection, session.connection = session.connection, None
        if connection is None:
            return
        _close(connection.writer)
        for future in session.pending.values():
            if not future.done():
                future.set_exception(DeviceNotConnected(session.state.subserial))
        session.state.connected = False
        if publish:
            self._notify(session.state.subserial)

    @staticmethod
    def _issue_key(session: _Session, session_key: bytes) -> None:
        """Offer a new single-use key for the next DAS CONNECT; the live link stays."""
        session.pending_keys.append(session_key)
        del session.pending_keys[:-MAX_PENDING_KEYS]

    def _notify(self, subserial: str) -> None:
        if self._on_update is not None:
            try:
                self._on_update(subserial)
            except Exception:
                _LOGGER.exception("on_update callback failed")

    async def _lbs_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        self._writers.add(writer)
        try:
            if not self._closing:
                await asyncio.wait_for(self._lbs_dialog(reader, writer), HANDSHAKE_TIMEOUT)
        except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
            _LOGGER.debug("LBS %s closed", peer)
        except (ValueError, UnicodeDecodeError) as err:
            _LOGGER.warning("LBS %s protocol error: %s", peer, err)
        finally:
            self._writers.discard(writer)
            _close(writer)

    async def _lbs_dialog(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        authenticated: tuple[_Session, bytes] | None = None
        while True:
            first, payload = await _read_frame(reader)
            command = first >> 4
            if command == 1:
                authenticated = await self._full_auth(reader, writer, payload)
            elif command == 7:
                authenticated = await self._refresh(reader, writer, payload)
            elif command == 10:
                if authenticated is None:
                    raise ValueError("DAS lookup before authentication")
                session, key = authenticated
                if self._closing or self._sessions.get(session.state.subserial) is not session:
                    return
                codec.das_redirect_request(payload, key)
                writer.write(codec.das_redirect_response(key, self.das_address, self.das_port))
                await writer.drain()
                _LOGGER.debug(
                    "LBS: %s redirected to %s:%s",
                    session.state.subserial,
                    self.das_address,
                    self.das_port,
                )
                return
            else:
                raise ValueError(f"Unexpected LBS command {command}")
            if authenticated is None:
                return

    async def _full_auth(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, payload: bytes
    ) -> tuple[_Session, bytes] | None:
        request = codec.parse_full_auth_i(payload)
        session = self._sessions.get(request.subserial)
        if session is None or not request.verify(session.shared):
            self._report_refused(request.subserial, "unknown device or bad signature")
            return None
        subserial = request.subserial
        random_2 = os.urandom(1)[0]
        writer.write(codec.full_auth_ii(subserial, session.shared, request.random_1, random_2))
        await writer.drain()
        first, payload = await _read_frame(reader)
        if first >> 4 != 4:
            raise ValueError(f"Expected AUTH-III, got command {first >> 4}")
        random_3 = codec.parse_full_auth_iii(payload, subserial, session.shared, random_2)
        randoms = bytes([request.random_1, random_2, random_3, os.urandom(1)[0]])
        device_id = session.device_id or codec.new_device_id()
        session_key = codec.new_session_key()
        frame, master = codec.full_auth_iv(
            subserial, session.shared, randoms, device_id, session_key
        )
        writer.write(frame)
        await writer.drain()
        if self._closing or self._sessions.get(subserial) is not session:
            return None
        session.device_id, session.master = device_id, master
        self._issue_key(session, session_key)
        _LOGGER.info("LBS: %s full authentication complete", subserial)
        return session, session_key

    async def _refresh(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, payload: bytes
    ) -> tuple[_Session, bytes] | None:
        refresh = codec.parse_refresh_i(payload)
        session = self._sessions.get(refresh.subserial)
        if session is None:
            self._report_refused(refresh.subserial, "unknown device")
            return None
        master = session.master
        random_a = self._refresh_challenge(session, refresh)
        if random_a is None or master is None:
            _LOGGER.info("LBS: %s has unknown keys, requesting full auth", refresh.subserial)
            writer.write(codec.refresh_reject())
            await writer.drain()
            return None
        random_b = os.urandom(1)[0]
        session_key = codec.new_session_key()
        writer.write(codec.refresh_ii(master, random_a, random_b, session_key))
        await writer.drain()
        first, payload = await _read_frame(reader)
        if first >> 4 != 9:
            raise ValueError(f"Expected refresh confirmation, got {first >> 4}")
        codec.parse_refresh_iii(payload, master, random_b)
        if (
            self._closing
            or self._sessions.get(refresh.subserial) is not session
            or session.master != master
        ):
            return None
        self._issue_key(session, session_key)
        _LOGGER.info("LBS: %s fast re-authentication complete", refresh.subserial)
        return session, session_key

    def _report_refused(self, subserial: str, reason: str) -> None:
        # Other EZVIZ devices redirected by a DNS override retry every few
        # seconds; deduplicate warnings without retaining arbitrary identities.
        if subserial in self._reported_unknown:
            _LOGGER.debug("LBS: refused previously seen device (%s)", reason)
        elif len(self._reported_unknown) < MAX_REFUSED_IDENTITIES:
            self._reported_unknown[subserial] = None
            _LOGGER.warning("LBS: refused %s (%s)", subserial, reason)
        else:
            _LOGGER.debug("LBS: refused device; warning cache full (%s)", reason)

    @staticmethod
    def _refresh_challenge(session: _Session, refresh: codec.RefreshRequest) -> int | None:
        if session.master is None or session.device_id != refresh.device_id:
            return None
        try:
            plain = codec.decrypt(session.master, refresh.encrypted_random)
        except ValueError:
            return None
        return plain[0] if len(plain) == 1 else None

    async def _das_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        self._writers.add(writer)
        session: _Session | None = None
        connection: _Connection | None = None
        try:
            first, body = await asyncio.wait_for(_read_frame(reader), HANDSHAKE_TIMEOUT)
            if first >> 4 != 1:
                raise ValueError("Expected CONNECT")
            accepted = self._das_accept(codec.parse_connect(body))
            if accepted is None:
                writer.write(codec.connack(codec.CONNACK_REAUTHENTICATE))
                await writer.drain()
                return
            session, key = accepted
            # The CONNECT proved a fresh key: only now replace the old link.
            self._retire(session, publish=False)
            connection = _Connection(writer, key)
            session.connection = connection
            writer.write(codec.connack(codec.CONNACK_ACCEPTED))
            await writer.drain()
            if self._closing or session.connection is not connection:
                return
            state = session.state
            if session.profile in _TRIAL_PROFILES:
                # Never present a previous connection's reports as fresh state.
                state.switches.clear()
                state.switches_by_domain.clear()
                state.reported_settings.clear()
                state.wdr_switch_seen = False
                state.fresh_picture.clear()
                state.reported_plans.clear()
                state.motion_sensitivity = None
                state.alarm_tone = None
            state.connected = True
            state.last_seen = self._clock()
            self._notify(state.subserial)
            _LOGGER.info("DAS: %s connected from %s", state.subserial, peer)
            await self._das_loop(session, connection, reader)
        except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
            _LOGGER.debug("DAS %s closed", peer)
        except (ValueError, UnicodeDecodeError) as err:
            _LOGGER.warning("DAS %s protocol error: %s", peer, err)
        finally:
            self._writers.discard(writer)
            if session is not None and connection is not None and session.connection is connection:
                self._retire(session)
                _LOGGER.info("DAS: %s disconnected", session.state.subserial)
            elif not writer.is_closing():
                _close(writer)

    def _das_accept(self, packet: codec.ConnectPacket) -> tuple[_Session, bytes] | None:
        """Return the session and key for a CONNECT that proves an unused key."""
        session = self._sessions.get(packet.username or "")
        if (
            self._closing
            or session is None
            or session.device_id != packet.client_id
            or packet.will_payload is None
        ):
            return None
        for key in reversed(session.pending_keys):
            try:
                info = json.loads(codec.decrypt(key, packet.will_payload).rstrip(b"\0"))
            except ValueError:
                continue
            if not isinstance(info, dict):
                continue
            # One CONNECT per key, and older keys are superseded: replays fail.
            session.pending_keys.clear()
            session.state.info = info
            return session, key
        return None

    async def _das_loop(
        self,
        session: _Session,
        connection: _Connection,
        reader: asyncio.StreamReader,
    ) -> None:
        subserial = session.state.subserial
        writer, key = connection.writer, connection.key
        idle = max(self.keepalive * 2.5, 30)
        last_message_id: int | None = None
        while True:
            first, body = await asyncio.wait_for(_read_frame(reader), idle)
            if session.connection is not connection:
                return  # retired by a newer connection or key rotation
            session.state.last_seen = self._clock()
            command = first >> 4
            if command == 8:  # SUBSCRIBE
                message_id = int.from_bytes(body[:2], "big")
                writer.write(codec.suback(message_id))
                writer.write(
                    codec.encode_publish(
                        f"/{subserial}/1000/1",
                        key,
                        0,
                        json.dumps({"KeepAlive": {"Interval": self.keepalive}}),
                        version="2.0",
                    )
                )
            elif command == 3:  # PUBLISH
                publish = codec.decode_publish(first, body, key)
                _LOGGER.debug(
                    "DAS: %s <- %s seq=%s mid=%s dup=%s",
                    subserial,
                    publish.topic,
                    publish.sequence,
                    publish.message_id,
                    bool(first & 0x08),
                )
                if publish.message_id is not None:
                    if first & 0x08 or publish.message_id == last_message_id:
                        _LOGGER.warning(
                            "DAS: %s retransmitted %s (mid=%s): acknowledgement not accepted?",
                            subserial,
                            publish.topic,
                            publish.message_id,
                        )
                    last_message_id = publish.message_id
                    writer.write(codec.puback(publish.message_id))
                self._handle_publish(session, publish, writer, key)
            elif command == 12:  # PINGREQ
                writer.write(codec.pingresp())
            elif command == 14:  # DISCONNECT
                return
            else:
                _LOGGER.debug("DAS: %s ignoring packet type %#x", subserial, first)
            await writer.drain()

    def _handle_switch_publish(
        self, session: _Session, publish: codec.DevicePublish, topic: tuple[int, int]
    ) -> None:
        trial = session.profile in _TRIAL_PROFILES
        is_result = topic in _SWITCH_RESULTS
        if trial:
            if publish.topic != f"/{topic[0]}/{topic[1]}":
                return
            # Legacy switch envelopes can omit MsgType. Pin the reply role as
            # well as the module when the operator configures explicit routes.
            if "MsgType" in publish.metadata or (is_result and session.switch_routes):
                role = publish.metadata.get("MsgType")
                if type(role) is not int or role != (2 if is_result else 1):
                    return
        try:
            if is_result:
                if publish.sequence is None:
                    return
                # Only the original switch trial accepts interchangeable results.
                reply_topic = (
                    TOPIC_SWITCH_RESULT
                    if session.profile is DeviceProfile.CAMERA_SWITCH_TRIAL
                    else topic
                )
                future = session.pending.get((reply_topic, publish.sequence))
                if future is not None and not future.done():
                    reply = (
                        _settings.parse_reply(publish.body, sensitivity=False)
                        if trial
                        else (codec.parse_result(publish.body), None)
                    )
                    future.set_result(reply)
                return
            changes = (
                _settings.parse_switch_report(publish.body, session.state.subserial)
                if trial
                else codec.parse_switch_report(publish.body)
            )
        except (ParseError, ValueError, LookupError):
            if not trial:
                raise
            # An unknown trial payload proves neither success nor a state change.
            _LOGGER.debug("Unrecognized trial switch message on %s", topic)
            return
        if any(session.state.switches.get(k) != v for k, v in changes.items()):
            session.state.switches.update(changes)
            if session.profile is DeviceProfile.CAMERA_SETTINGS_TRIAL:
                session.state.switches_by_domain.update(
                    {(topic[0], k): v for k, v in changes.items()}
                )
            self._notify(session.state.subserial)

    def _handle_settings_publish(
        self, session: _Session, publish: codec.DevicePublish, topic: tuple[int, int]
    ) -> None:
        msg_type = publish.metadata.get("MsgType")
        if (
            session.profile is not DeviceProfile.CAMERA_SETTINGS_TRIAL
            or publish.topic != f"/{topic[0]}/{topic[1]}"
            or publish.sequence is None
            or type(msg_type) is not int
            or publish.metadata.get("CmdVer") != "v1.0.0"
        ):
            return
        state = session.state
        try:
            if topic in _settings.REPLIES:
                future = session.pending.get((topic, publish.sequence))
                if msg_type == 2 and future is not None and not future.done():
                    reply = (
                        _settings.parse_area_reply(publish.body)
                        if topic == _settings.AREA_REPLY
                        else _settings.parse_reply(
                            publish.body, sensitivity=topic == _settings.SENSITIVITY_REPLY
                        )
                    )
                    future.set_result(reply)
                return
            if msg_type != 1 or not state.apply_settings_report(topic, publish.body):
                return
        except (ParseError, ValueError, LookupError):
            # An unreadable picture report could supersede the last good value.
            # Keep the public snapshot, but do not authorize a write with it.
            if topic == _TRIAL_REPORT:
                state.wdr_switch_seen = False
            elif topic == (3100, 12382):
                state.fresh_picture.clear()
            # No body or operation field in diagnostics, even on malformed input.
            _LOGGER.debug("Unrecognized trial settings message on %s", topic)
            return
        self._notify(state.subserial)

    def _handle_publish(
        self,
        session: _Session,
        publish: codec.DevicePublish,
        writer: asyncio.StreamWriter,
        key: bytes,
    ) -> None:
        subserial = session.state.subserial
        topic = publish.command
        if (
            topic in (TOPIC_SWITCH_REPORT, TOPIC_SWITCH_RESULT)
            or (
                session.profile is DeviceProfile.CAMERA_SWITCH_TRIAL
                and topic in (_TRIAL_REPORT, _TRIAL_RESULT)
            )
            or (session.switch_routes and topic in _SWITCH_RESULTS)
        ):
            self._handle_switch_publish(session, publish, topic)
        elif topic is not None and (topic in _settings.REPLIES or topic in _settings.REPORTS):
            self._handle_settings_publish(session, publish, topic)
        elif topic == TOPIC_TIME_QUERY:
            writer.write(
                codec.encode_publish(
                    f"/{subserial}/1100/12320",
                    key,
                    publish.sequence or 0,
                    codec.time_sync_response(int(self._clock())),
                )
            )
        elif topic == TOPIC_NET_STATUS:
            network = codec.parse_attributes(publish.body, "Adapter")
            if network != session.state.network:
                session.state.network = network
                self._notify(subserial)
        else:
            _LOGGER.debug(
                "DAS: %s unhandled command %s (%s bytes)", subserial, topic, len(publish.body)
            )
