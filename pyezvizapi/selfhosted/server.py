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
from datetime import datetime
import json
import logging
import os
import re
import time
from xml.etree.ElementTree import ParseError

from pyezvizapi.constants import SoundMode
from pyezvizapi.devices.camera_events import CameraEvent, CameraEventType

from . import (
    _cloud_recording,
    _commands,
    _ecdh,
    _events,
    _picture_http,
    _picture_tags,
    _settings,
    codec,
)
from ._cloud_recording import RecordingObservation
from ._commands import (
    SWITCH_RELAY,
    SWITCH_STATUS_LED,
    TOPIC_SWITCH_RESULT,
    DeviceProfile,
    Topic,
)
from ._picture_http import AlarmPictureListener
from ._pictures import AlarmPicture, PictureUpload
from ._policy import DeviceCapability, DeviceCategory, DevicePolicy
from ._session import (
    MAX_PENDING_KEYS,
    Connection,
    DeviceCommandError,
    DeviceNotConnected,
    Session,
    close_writer,
)
from ._settings import DevicePlan, MotionDetectionArea
from ._state import DeviceState, MutableDeviceState
from ._upload_http import HEADER_LIMIT

__all__ = [
    "COMMAND_TIMEOUT",
    "DEFAULT_DAS_PORT",
    "DEFAULT_KEEPALIVE",
    "DEFAULT_LBS_PORT",
    "HANDSHAKE_TIMEOUT",
    "MAX_FRAME",
    "MAX_PENDING_KEYS",
    "MAX_REFUSED_IDENTITIES",
    "SWITCH_RELAY",
    "SWITCH_STATUS_LED",
    "TOPIC_NET_STATUS",
    "TOPIC_SWITCH_REPORT",
    "TOPIC_SWITCH_RESULT",
    "TOPIC_TIME_QUERY",
    "DeviceCommandError",
    "DeviceNotConnected",
    "DevicePlan",
    "DeviceProfile",
    "DeviceState",
    "MotionDetectionArea",
    "RecordingObservation",
    "SelfHostedServer",
]

_LOGGER = logging.getLogger(__name__)

DEFAULT_LBS_PORT = 8666
DEFAULT_DAS_PORT = 8820
DEFAULT_KEEPALIVE = 30
MAX_FRAME = 65536
MAX_REFUSED_IDENTITIES = 128
HANDSHAKE_TIMEOUT = 10.0
COMMAND_TIMEOUT = 10.0

TOPIC_SWITCH_REPORT = (1100, 12355)
TOPIC_NET_STATUS = (1100, 12354)
TOPIC_TIME_QUERY = (1100, 12319)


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


class SelfHostedServer:
    """Serve LBS and DAS for a fixed set of devices identified by their labels.

    ``devices`` maps sub-serial (for example ``Q12345678``) to the 6-letter
    verification code printed on the device. ``das_address`` is the LAN IP the
    devices must use to reach this host. ``on_update`` is called (in the event
    loop) with the sub-serial whenever a device's :class:`DeviceState` changes.
    ``on_event`` is a fast synchronous callback on that loop, separate from
    state changes. Select one source for automation: a provisional upload
    request and a subsequent alarm report can describe the same incident.
    ``on_connection(serial, connected)`` runs on that loop for each accepted
    DAS connection (including a replacement without an intervening disconnect)
    and when the current link retires. Keep all callbacks nonblocking.
    ``profiles`` accepts presets or an explicit device policy per serial. For
    cameras with configured switch support, ``switch_routes`` maps additional
    switch IDs to their expected result domains. Original pictures require
    an explicit listener, per-camera receive grant and separate image password.
    ``ecdh_devices`` separately opts registered, already-provisioned cameras into
    the legacy EZIoT renewal flow (tested with C1C). It never creates an identity
    or falls back to classic full authentication for those devices. This is not
    TLS: isolate the LAN and keep verification codes private.
    """

    def __init__(  # noqa: PLR0913 - keep the existing keyword-only options compatible
        self,
        devices: Mapping[str, str],
        *,
        das_address: str,
        profiles: Mapping[str, DeviceProfile | DevicePolicy] | None = None,
        switch_routes: Mapping[str, Mapping[int, int]] | None = None,
        host: str | None = None,
        lbs_port: int = DEFAULT_LBS_PORT,
        das_port: int = DEFAULT_DAS_PORT,
        keepalive: int = DEFAULT_KEEPALIVE,
        on_update: Callable[[str], None] | None = None,
        on_event: Callable[[CameraEvent], None] | None = None,
        clock: Callable[[], float] = time.time,
        alarm_pictures: AlarmPictureListener | None = None,
        image_passwords: Mapping[str, str] | None = None,
        on_connection: Callable[[str, bool], None] | None = None,
        ecdh_devices: frozenset[str] = frozenset(),
    ) -> None:
        self._ecdh_devices = frozenset(ecdh_devices)
        if self._ecdh_devices - devices.keys():
            raise ValueError("ECDH requires a configured device")
        profiles = profiles or {}
        if profiles.keys() - devices.keys():
            raise ValueError("Profiles require a configured device")
        switch_routes = switch_routes or {}
        if switch_routes.keys() - devices.keys():
            raise ValueError("Switch routes require a configured device")
        self._alarm_pictures = alarm_pictures
        image_passwords = image_passwords or {}
        if image_passwords.keys() - devices.keys():
            raise ValueError("Image passwords require a configured device")
        self._sessions = {
            serial: self._new_session(
                serial,
                code,
                profiles.get(serial, DeviceProfile.CS_T30),
                switch_routes.get(serial, {}),
                image_passwords.get(serial),
            )
            for serial, code in devices.items()
        }
        self.das_address = das_address
        self.host = host
        self.lbs_port = lbs_port
        self.das_port = das_port
        self.keepalive = keepalive
        self._on_update = on_update
        self._on_event = on_event
        self._on_connection = on_connection
        self._clock = clock
        self._servers: list[asyncio.Server] = []
        self._writers: set[asyncio.StreamWriter] = set()
        self._closing = False
        self._reported_unknown: dict[str, None] = {}

    def _new_session(
        self,
        serial: str,
        code: str,
        profile: DeviceProfile | DevicePolicy,
        routes: Mapping[int, int],
        password: str | None,
    ) -> Session:
        session = Session(
            codec.share_key_for(serial, code), MutableDeviceState(serial), profile, routes
        )
        if (
            isinstance(profile, DevicePolicy)
            and DeviceCapability.RECEIVE_ALARM_PICTURES in profile.capabilities
        ):
            if self._alarm_pictures is None or not isinstance(password, str) or not password:
                raise ValueError("Alarm pictures require a listener and an explicit image password")
            if not re.fullmatch(r"[A-Za-z0-9]{1,32}", serial):
                raise ValueError("Invalid alarm picture serial")
            session.image_password = password
        elif password is not None:
            raise ValueError("Image password requires a receive_alarm_pictures camera policy")
        return session

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        """Bind LBS, DAS and the optional picture listener. Roll back partial binds."""
        self._closing = False
        listeners = []
        try:
            if pictures := self._alarm_pictures:
                listeners.append(
                    await asyncio.start_server(
                        self._picture_client,
                        pictures.host,
                        pictures.port,
                        limit=HEADER_LIMIT,
                        ssl=pictures.ssl_context,
                        ssl_handshake_timeout=_picture_http.HEADER_TIMEOUT
                        if pictures.ssl_context
                        else None,
                    )
                )
            listeners.append(await asyncio.start_server(self._lbs_client, self.host, self.lbs_port))
            listeners.append(await asyncio.start_server(self._das_client, self.host, self.das_port))
        except BaseException:  # includes cancellation
            for listener in listeners:
                listener.close()
            raise
        self._servers = listeners
        _LOGGER.info("EZVIZ self-hosted LBS :%s, DAS :%s", self.lbs_port, self.das_port)

    async def stop(self) -> None:
        """Close listeners and every accepted socket, including pending handshakes."""
        self._closing = True
        for server in self._servers:
            server.close()
        for writer in list(self._writers):
            close_writer(writer)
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
        profile: DeviceProfile | DevicePolicy = DeviceProfile.CS_T30,
        switch_routes: Mapping[int, int] | None = None,
        image_password: str | None = None,
    ) -> DeviceState:
        """Replace this device's keys, permissions and optional switch routes."""
        session = self._new_session(
            subserial, verification_code, profile, switch_routes or {}, image_password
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
        return self._sessions[subserial].state.snapshot()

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
        command = _commands.switch_command(session.profile, switch_type, session.switch_routes)
        if (
            isinstance(session.profile, DevicePolicy)
            or _commands.uses_strict_switches(session.profile)
        ) and type(enabled) is not bool:
            raise ValueError("Expected a boolean switch value")
        await session.exchange(
            command,
            codec.switch_request(subserial, switch_type, enabled),
            timeout,
        )

    def _settings_session(self, subserial: str, capability: DeviceCapability) -> Session:
        session = self._sessions[subserial]
        if isinstance(session.profile, DevicePolicy):
            session.profile.require(capability)
        elif session.profile is not DeviceProfile.CAMERA_SETTINGS_TRIAL:
            raise ValueError("Requires the camera settings trial profile")
        return session

    def recording_observation(
        self, subserial: str, *, max_age: float, channel: int = 1
    ) -> RecordingObservation:
        """Read current-link evidence on the server loop, without sending a command.

        max_age is an exclusive limit in seconds since local receipt. Only
        explicit Cloud reports supply ON or OFF. A confirmed native upload
        can be recent even when the setting is unknown. No cloud fallback.
        """
        _cloud_recording.validate_observation(channel, max_age)
        session = self._sessions[subserial]
        if not _commands.uses_settings_reports(session.profile):
            raise ValueError("Requires a camera policy or the camera settings trial profile")
        link = session.connection
        if self._closing or link is None or not session.state.connected or link.writer.is_closing():
            return RecordingObservation(connected=False)
        return link.recording.snapshot(channel, max_age)

    async def set_cloud_recording_all_day(
        self, subserial: str, enabled: bool, *, timeout: float = COMMAND_TIMEOUT
    ) -> None:
        """Request the captured C1C channel-1 flag and all-day plan together.

        Requires an explicit SET_CLOUD_RECORDING_ALL_DAY camera policy; no preset
        grants it. This replaces a custom recording schedule, even when disabling.
        Acknowledgement is not application, upload permission or recording proof.
        Inspect independent cloud_recording reports and actual media separately.
        No automatic retry or subscription/account change is performed.
        """
        session = self._sessions[subserial]
        if not isinstance(session.profile, DevicePolicy):
            raise ValueError("Requires a set_cloud_recording_all_day camera policy")
        session.profile.require(DeviceCapability.SET_CLOUD_RECORDING_ALL_DAY)
        link = session.connection
        await session.exchange(
            _commands.CLOUD_RECORDING_SET,
            _cloud_recording.all_day_request(enabled),
            timeout,
            # Under the command lock, before transmission, not on a possibly
            # late ACK that could erase an independent post-send report.
            before_send=link.recording.invalidate if link is not None else None,
        )

    async def get_motion_sensitivity(
        self, subserial: str, *, operation_code: str, timeout: float = COMMAND_TIMEOUT
    ) -> int:
        """Read channel 1, type 0 (wire scale 1-6).

        Supply an operation code separately from the label verification code.
        The returned level does not change the last independently reported state.
        """
        session = self._settings_session(subserial, DeviceCapability.GET_MOTION_SENSITIVITY)
        level = await session.exchange(
            _commands.SENSITIVITY_QUERY,
            _settings.sensitivity_request(operation_code),
            timeout,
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
        """Request channel 1, type 0 sensitivity (integer 1-6).

        Acknowledgment does not update reported state. Check the device before
        retrying a timed-out request: the change may already have taken effect.
        """
        session = self._settings_session(subserial, DeviceCapability.SET_MOTION_SENSITIVITY)
        await session.exchange(
            _commands.SENSITIVITY_SET,
            _settings.sensitivity_set_request(operation_code, level),
            timeout,
        )

    async def get_motion_detection_area(
        self, subserial: str, *, operation_code: str, timeout: float = COMMAND_TIMEOUT
    ) -> MotionDetectionArea:
        """Read the channel-1 motion grid.

        The result is returned only to the caller, not stored in DeviceState.
        """
        session = self._settings_session(subserial, DeviceCapability.GET_MOTION_DETECTION_AREA)
        area = await session.exchange(
            _commands.AREA_QUERY,
            _settings.area_request(operation_code, subserial),
            timeout,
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
        """Replace the entire channel-1 grid.

        Omitted cells are deselected. Acknowledgment is not a readback; use
        get_motion_detection_area to verify the selection, including after a timeout.
        """
        session = self._settings_session(subserial, DeviceCapability.SET_MOTION_DETECTION_AREA)
        await session.exchange(
            _commands.AREA_SET,
            _settings.area_set_request(operation_code, subserial, area),
            timeout,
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
        """Request WDR, not manual backlight compensation.

        Set blc_disabled=True only after independently verifying that backlight
        compensation is off. Mode 0 can mask an active region. Both the switch
        and inverse_mode must have been reported since connection or the last
        attempt. Acknowledgment does not confirm the new state.
        """
        session = self._settings_session(subserial, DeviceCapability.SET_WIDE_DYNAMIC_RANGE)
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
        """Replace all four image levels (0-100).

        Requires a current image_para report. An acknowledgment is not a
        readback. Check a separate report before making another adjustment.
        """
        session = self._settings_session(subserial, DeviceCapability.SET_IMAGE_PARAMETERS)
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
        session = self._settings_session(subserial, DeviceCapability.SET_DAY_NIGHT_SENSITIVITY)
        body = _settings.day_night_request(operation_code, sensitivity)
        await self._set_picture(session, _settings.DAY_NIGHT_STATUS, body, timeout)

    async def _set_picture(
        self, session: Session, key: tuple[int, str], body: str, timeout: float
    ) -> None:
        # All three commands share a result route; reports are selector-specific.
        state = session.state
        expected = state.reported_settings.get(key)
        await session.exchange(
            _commands.PICTURE_SET,
            body,
            timeout,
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

        A result is not a state report. A timeout does not establish whether
        the device applied the change.
        """
        session = self._settings_session(subserial, DeviceCapability.SET_ALARM_TONE)
        await session.exchange(
            _commands.TONE_SET,
            _settings.tone_request(operation_code, mode),
            timeout,
        )

    # ----------------------------------------------------------------- internals

    def _retire(self, session: Session) -> None:
        if session.retire():
            self._connection_changed(session.state.subserial, False)

    def _connection_changed(self, subserial: str, connected: bool) -> None:
        if self._on_connection is not None:
            try:
                self._on_connection(subserial, connected)
            except Exception:
                _LOGGER.warning("on_connection callback failed")
        self._notify(subserial)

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
            close_writer(writer)

    async def _lbs_dialog(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        authenticated: tuple[Session, bytes] | None = None
        while True:
            first, payload = await _read_frame(reader)
            command = first >> 4
            if first == _ecdh.AUTH_I:
                authenticated = await self._ecdh_auth(reader, writer, payload)
            elif command == 1:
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
    ) -> tuple[Session, bytes] | None:
        request = codec.parse_full_auth_i(payload)
        session = self._sessions.get(request.subserial)
        if (
            session is None
            or request.subserial in self._ecdh_devices
            or not request.verify(session.shared)
        ):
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
        session.issue_key(session_key)
        _LOGGER.info("LBS: %s full authentication complete", subserial)
        return session, session_key

    async def _ecdh_auth(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, payload: bytes
    ) -> tuple[Session, bytes] | None:
        hello = _ecdh.parse_hello(payload)
        serial = hello.subserial
        session = self._sessions.get(serial)
        if session is None or serial not in self._ecdh_devices:
            self._report_refused(serial, "ECDH not configured")
            return None
        prior = session.master
        response, master = _ecdh.exchange(hello, session.shared)
        writer.write(response)
        await writer.drain()
        first, body = await _read_frame(reader)
        device_id = _ecdh.verify_update(first, body, serial, master)
        if session.device_id is not None and device_id != session.device_id:
            raise ValueError("ECDH device identity changed")
        if self._closing or self._sessions.get(serial) is not session or session.master != prior:
            return None
        key = codec.new_session_key()
        writer.write(_ecdh.renewal(serial, master, device_id, key))
        await writer.drain()
        if self._closing or self._sessions.get(serial) is not session or session.master != prior:
            return None
        session.device_id, session.master = device_id, master
        session.issue_key(key)
        return session, key

    async def _refresh(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, payload: bytes
    ) -> tuple[Session, bytes] | None:
        refresh = codec.parse_refresh_i(payload)
        session = self._sessions.get(refresh.subserial)
        if session is None:
            self._report_refused(refresh.subserial, "unknown device")
            return None
        master = session.master
        random_a = self._refresh_challenge(session, refresh)
        if random_a is None or master is None:
            _LOGGER.info("LBS: %s has unknown keys, requesting full auth", refresh.subserial)
            status = (
                _ecdh.MASTER_INVALID
                if refresh.subserial in self._ecdh_devices
                else codec.REFRESH_REJECT_UNKNOWN_KEY
            )
            writer.write(codec.refresh_reject(status))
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
        session.issue_key(session_key)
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
    def _refresh_challenge(session: Session, refresh: codec.RefreshRequest) -> int | None:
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
        session: Session | None = None
        connection: Connection | None = None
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
            connection = session.attach(writer, key)
            writer.write(codec.connack(codec.CONNACK_ACCEPTED))
            await writer.drain()
            if self._closing or session.connection is not connection:
                return
            state = session.state
            if isinstance(session.profile, DevicePolicy) or _commands.uses_strict_switches(
                session.profile
            ):
                state.reset_reports()
            state.connected = True
            state.last_seen = self._clock()
            self._connection_changed(state.subserial, True)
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
                close_writer(writer)

    def _das_accept(self, packet: codec.ConnectPacket) -> tuple[Session, bytes] | None:
        """Return the session and key for a CONNECT that proves an unused key."""
        session = self._sessions.get(packet.username or "")
        if (
            self._closing
            or session is None
            or session.device_id is None
            or packet.will_payload is None
        ):
            return None
        serial = session.state.subserial
        ecdh = serial in self._ecdh_devices
        if packet.client_id != session.device_id and not (ecdh and not packet.client_id):
            return None
        for key in reversed(session.pending_keys):
            try:
                info = json.loads(codec.decrypt(key, packet.will_payload).rstrip(b"\0"))
            except ValueError:
                continue
            if not isinstance(info, dict):
                continue
            if ecdh:
                # EZIoT sends an empty MQTT client ID; the encrypted Will carries
                # both identities instead. Check both even with a populated ID.
                if not _ecdh.matches_identity(packet.will_topic, info, serial, session.device_id):
                    continue
                del info["DeviceID"]
            # One CONNECT per key, and older keys are superseded: replays fail.
            session.pending_keys.clear()
            session.state.info = info
            return session, key
        return None

    async def _das_loop(
        self,
        session: Session,
        connection: Connection,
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
        self, session: Session, publish: codec.DevicePublish, topic: Topic
    ) -> None:
        strict = _commands.uses_strict_switches(session.profile)
        is_result = topic in _commands.SWITCH_RESULTS
        if strict:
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
                session.accept_reply(reply_topic, publish.sequence, publish.body)
                return
            changes = (
                _settings.parse_switch_report(publish.body, session.state.subserial)
                if strict
                else codec.parse_switch_report(publish.body)
            )
        except (ParseError, ValueError, LookupError):
            if not strict:
                raise
            # An unknown trial payload proves neither success nor a state change.
            _LOGGER.debug("Unrecognized trial switch message on %s", topic)
            return
        domain = topic[0] if _commands.uses_settings_reports(session.profile) else None
        if session.state.apply_switches(changes, domain=domain):
            self._notify(session.state.subserial)

    def _handle_cloud_recording_publish(
        self, session: Session, publish: codec.DevicePublish, topic: Topic
    ) -> bool:
        """Called only after the exact route, role and sequence envelope checks."""
        version = publish.metadata.get("CmdVer")
        role = publish.metadata["MsgType"]
        if topic == _cloud_recording.REPLY:
            if isinstance(version, str) and version in _cloud_recording.VERSIONS and role == 2:
                assert publish.sequence is not None
                session.accept_reply(topic, publish.sequence, publish.body)
            return True
        if (
            topic != _cloud_recording.REPORT
            or not isinstance(version, str)
            or (version not in _cloud_recording.VERSIONS and version != "v1.0.0")
        ):
            return False
        if role != 1:
            return True
        channels = _cloud_recording.parse_report(publish.body)
        if channels is None:
            return False
        if session.connection is not None and publish.sequence is not None:
            session.connection.recording.report(publish.sequence, channels)
        if session.state.cloud_recording != channels:
            # Replace, do not invent or retain omitted channel values.
            session.state.cloud_recording = channels
            self._notify(session.state.subserial)
        return True

    def _handle_settings_publish(
        self, session: Session, publish: codec.DevicePublish, topic: Topic
    ) -> None:
        msg_type = publish.metadata.get("MsgType")
        if (
            not _commands.uses_settings_reports(session.profile)
            or publish.topic != f"/{topic[0]}/{topic[1]}"
            or type(publish.sequence) is not int
            or type(msg_type) is not int
        ):
            return
        state = session.state
        try:
            version = publish.metadata.get("CmdVer")
            if self._handle_cloud_recording_publish(session, publish, topic):
                return
            if version != "v1.0.0":
                return
            if topic in _commands.SETTINGS_REPLIES:
                if msg_type == 2:
                    session.accept_reply(topic, publish.sequence, publish.body)
                return
            if msg_type != 1 or not state.apply_settings_report(topic, publish.body):
                return
        except (ParseError, ValueError, LookupError):
            state.invalidate_picture_report(topic)
            # No body or operation field in diagnostics, even on malformed input.
            _LOGGER.debug("Unrecognized trial settings message on %s", topic)
            return
        self._notify(state.subserial)

    def _claim_picture(self, ticket: bytes) -> tuple[PictureUpload, str] | None:
        if not self._closing:
            for session in self._sessions.values():
                link = session.connection
                if (
                    session.image_password
                    and link
                    and not link.writer.is_closing()
                    and link.upload
                    and link.upload.claim(ticket)
                ):
                    return link.upload, session.image_password
        return None

    async def _picture_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self._writers.add(writer)
        try:
            if self._closing or not self._alarm_pictures:
                return
            status = await _picture_http.receive(
                reader, self._alarm_pictures.hostname, self._claim_picture
            )
            writer.write(
                (
                    f"HTTP/1.1 {status.value} {status.phrase}\r\n"
                    "Content-Length: 0\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
            )
            await writer.drain()
        except OSError:
            _LOGGER.debug("Picture connection closed during upload or response")
        finally:
            self._writers.discard(writer)
            close_writer(writer)

    def _offer_picture(
        self, session: Session, link: Connection, sequence: int, event_type: CameraEventType
    ) -> None:
        config = self._alarm_pictures
        if (
            config is None
            or event_type not in config.event_types
            or (link.upload and link.upload.active)
        ):
            return
        serial = session.state.subserial
        stamp = datetime.fromtimestamp(self._clock(), config.timezone).strftime("%Y%m%d%H%M%S")
        event_id = f"{stamp}-{serial}-1-10002"
        # The wire ID only has second resolution. Never reissue it on a rapid retry.
        if session.last_picture_id == event_id:
            return
        session.last_picture_id = event_id
        # This receiver-owned reference is not a vendor person-alarm ID decoder.
        link.upload = PictureUpload(serial, event_id, event_type=event_type)
        link.writer.write(link.upload.reply(config.hostname, link.key, sequence))

    @staticmethod
    def _pending_picture_report(
        link: Connection, publish: codec.DevicePublish
    ) -> tuple[CameraEvent, dict[str, object]] | None:
        if publish.topic != _events.ALARM_REPORT or link.upload is None:
            return None
        data = _events.event_payload(publish)
        if data is None:
            return None
        event = link.upload.report_event(data)
        return (event, data) if event else None

    def _handle_event(self, session: Session, publish: codec.DevicePublish) -> None:
        connection = session.connection
        if (
            (self._on_event is None and session.image_password is None)
            or session.profile.category is not DeviceCategory.CAMERA
            or connection is None
            or connection.writer.is_closing()
            or self._closing
        ):
            return
        parsed = _events.parse_event(
            publish, session.state.subserial
        ) or self._pending_picture_report(connection, publish)
        if parsed is None:
            return
        event, data = parsed
        first = connection.first_observation(event, publish.sequence)
        if session.image_password and event.channel == 1:
            if first and event.source == "upload_request" and publish.sequence is not None:
                self._offer_picture(session, connection, publish.sequence, event.event_type)
            elif event.source == "alarm_report" and connection.upload and self._alarm_pictures:
                # Passive deduplication excludes file metadata. A corrected report
                # can still match the pending image, but only once.
                picture = connection.upload.confirm(event, data)
                if picture is not None:
                    self._deliver_picture(picture)
        if first:
            self._notify_camera_event(event)

    def _deliver_picture(self, picture: AlarmPicture) -> None:
        if self._alarm_pictures is not None:
            try:
                self._alarm_pictures.on_picture(picture)
            except Exception:
                _LOGGER.warning("on_picture callback failed")

    def _notify_camera_event(self, event: CameraEvent) -> None:
        if self._on_event is not None:
            try:
                self._on_event(event)
            except Exception:
                # A callback exception can include private event fields.
                _LOGGER.warning("on_event callback failed")

    def _handle_picture_tag(self, session: Session, publish: codec.DevicePublish) -> None:
        connection = session.connection
        if (
            session.profile.category is not DeviceCategory.CAMERA
            or session.image_password is None
            or self._alarm_pictures is None
            or connection is None
            or connection.writer.is_closing()
            or self._closing
            or connection.upload is None
        ):
            return
        picture = connection.upload.confirm_tag(publish)
        if picture is not None:
            first = connection.first_observation(picture.event, publish.sequence)
            self._deliver_picture(picture)
            if first:
                self._notify_camera_event(picture.event)

    def _handle_publish(
        self,
        session: Session,
        publish: codec.DevicePublish,
        writer: asyncio.StreamWriter,
        key: bytes,
    ) -> None:
        subserial = session.state.subserial
        if publish.topic == _picture_tags.topic(subserial):
            self._handle_picture_tag(session, publish)
            return
        if publish.topic in _events.EVENT_TOPICS:
            self._handle_event(session, publish)
            return
        topic = publish.command
        if (
            topic in (TOPIC_SWITCH_REPORT, TOPIC_SWITCH_RESULT)
            or (
                session.profile is DeviceProfile.CAMERA_SWITCH_TRIAL
                and topic in (_settings.PICTURE_SWITCH_REPORT, _commands.TRIAL_RESULT)
            )
            or (session.switch_routes and topic in _commands.SWITCH_RESULTS)
        ):
            self._handle_switch_publish(session, publish, topic)
        elif topic is not None and (
            topic in _commands.SETTINGS_REPLIES or topic in _settings.REPORTS
        ):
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
            if session.state.apply_network(network):
                self._notify(subserial)
        else:
            _LOGGER.debug(
                "DAS: %s unhandled command %s (%s bytes)", subserial, topic, len(publish.body)
            )
