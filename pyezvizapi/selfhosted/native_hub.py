"""Long-running native recorders sharing one set of LAN ports."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from ipaddress import ip_address
import math
from pathlib import Path
import ssl
from typing import Literal

from pyezvizapi.devices.camera_events import CameraEvent
from pyezvizapi.streaming._native_parts import DEFAULT_MAX_PART_BYTES, DEFAULT_MAX_SET_BYTES

from ._cloud_recording import RecordingObservation
from ._native_motion import NativeConversionFailure, NativeMotionConfig, NativeTimelineFailure
from ._native_upload import NativeSetFailure
from ._picture_http import HEADER_TIMEOUT, AlarmPictureListener
from ._policy import DeviceCapability, DevicePolicy
from ._session import Connection, DeviceCommandError, close_writer
from ._upload_http import HEADER_LIMIT
from .native_recording import NativeRecordingServer, NativeUploadStatus
from .server import DEFAULT_DAS_PORT, DEFAULT_LBS_PORT, DeviceState

__all__ = ["NativeCameraConfig", "NativeRecordingHub"]

_ENABLE_DELAY_SECONDS = 2.0

type _EnableStatus = Literal["pending", "acknowledged", "rejected", "timeout", "failed"]
type _Service = Literal["lbs", "das", "video", "picture"]


@dataclass(frozen=True, slots=True, kw_only=True, repr=False)
class NativeCameraConfig:
    """Explicit camera identity, pinned LAN source and private recorder settings.

    Set per-camera clip/error callbacks on motion. Pictures require both the
    receive capability and a separate password, plus a shared TLS listener.
    Enabling on connect also requires SET_CLOUD_RECORDING_ALL_DAY. It replaces
    the channel-1 schedule two seconds after each authenticated DAS login.
    """

    subserial: str
    verification_code: str
    peer_address: str
    policy: DevicePolicy
    motion: NativeMotionConfig
    c1c_ecdh: bool = False
    image_password: str | None = None
    max_set_bytes: int = DEFAULT_MAX_SET_BYTES
    max_part_bytes: int = DEFAULT_MAX_PART_BYTES
    enable_all_day_on_connect: bool = False

    def __post_init__(self) -> None:
        if not all(
            isinstance(s, str) and s.strip()
            for s in (self.subserial, self.verification_code, self.peer_address)
        ):
            raise ValueError("Expected an explicit native camera identity and peer")
        if not isinstance(self.motion, NativeMotionConfig):
            raise ValueError("Expected automatic recording settings for each camera")
        if type(self.enable_all_day_on_connect) is not bool or not isinstance(
            self.policy, DevicePolicy
        ):
            raise ValueError("Expected an explicit policy and a boolean recording option")
        allowed = {
            DeviceCapability.RECEIVE_NATIVE_RECORDINGS,
            DeviceCapability.RECEIVE_ALARM_PICTURES,
        }
        if self.enable_all_day_on_connect:
            self.policy.require(DeviceCapability.SET_CLOUD_RECORDING_ALL_DAY)
            allowed.add(DeviceCapability.SET_CLOUD_RECORDING_ALL_DAY)
        if not self.policy.capabilities <= allowed:
            raise ValueError("Unexpected capability for this recorder")


class _Receiver(NativeRecordingServer):
    """A single-camera protocol stack. Only the hub owns the sockets."""

    enable_all_day_on_connect = False
    _enable_task: asyncio.Task[None] | None = None
    _enable_link: Connection | None = None
    _enable_status: _EnableStatus | None = None

    def enable_status(self) -> _EnableStatus | None:
        if self._closing or self._sessions[self._serial].connection is not self._enable_link:
            return None
        return self._enable_status

    def _cancel_enable(self) -> None:
        if self._enable_task is not None:
            self._enable_task.cancel()
        self._enable_link = None
        self._enable_status = None

    def _connection_changed(self, subserial: str, connected: bool) -> None:
        # A replacement can report connected=True without a disconnect first.
        self._cancel_enable()
        link = self._sessions[subserial].connection
        if self.enable_all_day_on_connect and connected and link is not None and not self._closing:
            self._enable_link = link
            self._enable_status = "pending"
            self._enable_task = asyncio.create_task(self._enable_recording(link))
        super()._connection_changed(subserial, connected)

    async def _enable_recording(self, link: Connection) -> None:
        # Give this camera time to finish login without consuming its command
        # timeout. A replacement cancels this task and starts its own delay.
        await asyncio.sleep(_ENABLE_DELAY_SECONDS)
        if self._closing or self._sessions[self._serial].connection is not link:
            return
        result: _EnableStatus
        try:
            await self.set_cloud_recording_all_day(self._serial, True)
        except DeviceCommandError:
            result = "rejected"
        except TimeoutError:
            result = "timeout"
        except Exception:
            result = "failed"
        else:
            result = "acknowledged"
        if not self._closing and self._sessions[self._serial].connection is link:
            self._enable_status = result
            self._notify(self._serial)

    def activate(self, listener: asyncio.Server, das_port: int, slots: asyncio.Semaphore) -> None:
        assert self._motion is not None
        self._motion.start()
        self._motion.conversion_slots = slots
        self._closing = False
        self.das_port = das_port
        self._native_listener = listener

    def deactivate(self) -> None:
        # Revoke every camera synchronously before waiting for any one worker.
        self._closing = True
        self._native_listener = None
        self._cancel_enable()
        # A partially completed login cannot attach to a subsequent service run.
        self._sessions[self._serial].pending_keys.clear()
        self._revoke_native()
        # Do not keep DAS or pending logins alive behind a sealed conversion.
        self._close_connections()

    async def stop(self) -> None:
        if self._enable_task is not None:
            await asyncio.gather(self._enable_task, return_exceptions=True)
            self._enable_task = None
        await super().stop()

    def available(self) -> bool:
        return self._motion is not None and not self._motion.failed

    async def serve(
        self, service: _Service, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if service == "lbs":
            await self._lbs_client(reader, writer)
        elif service == "das":
            await self._das_client(reader, writer)
        elif service == "picture":
            await self._picture_client(reader, writer)
        else:
            await self._native_client(reader, writer)


class NativeRecordingHub:
    """Share LBS, DAS and direct HTTPS listeners across fixed, distinct LAN peers.

    Start once and keep the event loop running until stop(). Each peer has
    its own authentication, receipt matching, capture, storage and retention.
    Routing by source does not replace device authentication. No proxy or NAT
    combining peers is supported. Only explicitly opted-in cameras receive an
    all-day recording enable on each authenticated connection.
    """

    def __init__(  # noqa: PLR0913 - shared endpoints and independent optional callbacks
        self,
        cameras: Iterable[NativeCameraConfig],
        *,
        host: str,
        upload_origin: str,
        ssl_context: ssl.SSLContext,
        http_port: int = 8443,
        lbs_port: int = DEFAULT_LBS_PORT,
        das_port: int = DEFAULT_DAS_PORT,
        alarm_pictures: AlarmPictureListener | None = None,
        max_conversions: int = 1,
        on_connection: Callable[[str, bool], None] | None = None,
        on_event: Callable[[CameraEvent], None] | None = None,
        on_update: Callable[[str], None] | None = None,
    ) -> None:
        if type(max_conversions) is not int or max_conversions < 1:
            raise ValueError("Expected a positive conversion limit")
        self._host = host
        self._tls = ssl_context
        self._pictures = alarm_pictures
        if alarm_pictures is not None and (
            not isinstance(alarm_pictures, AlarmPictureListener)
            or alarm_pictures.host != host
            or alarm_pictures.ssl_context is None
            or alarm_pictures.ssl_context.minimum_version < ssl.TLSVersion.TLSv1_2
        ):
            raise ValueError("Expected direct picture TLS on the hub address")
        self._ports: dict[_Service, int] = {"lbs": lbs_port, "das": das_port, "video": http_port}
        if alarm_pictures:
            self._ports["picture"] = alarm_pictures.port
        ports = [p for p in self._ports.values() if p != 0]
        if any(type(p) is not int or not 0 <= p <= 65535 for p in self._ports.values()) or len(
            ports
        ) != len(set(ports)):
            raise ValueError("Expected distinct listener ports")
        self._cameras: dict[str, _Receiver] = {}
        self._peers: dict[str, _Receiver] = {}
        self._listeners: dict[_Service, asyncio.Server] = {}
        self._generation: object | None = None
        self._lifecycle = asyncio.Lock()
        self._stopping: asyncio.Task[None] | None = None
        self._max_conversions = max_conversions
        directories: set[Path] = set()
        pictures_used = False
        for camera in cameras:
            if not isinstance(camera, NativeCameraConfig):
                raise ValueError("Expected a native camera configuration")
            peer = ip_address(camera.peer_address)
            if peer.version != ip_address(host).version or "%" in str(peer):
                raise ValueError("Expected a routable peer on the hub address family")
            if camera.subserial in self._cameras or str(peer) in self._peers:
                raise ValueError("Expected unique camera identities and source addresses")
            directory = camera.motion.directory.resolve()
            if directory in directories:
                raise ValueError("Expected separate recording directories")
            directories.add(directory)
            receive_pictures = camera.image_password is not None
            pictures_used |= receive_pictures
            receiver = _Receiver(
                camera.subserial,
                camera.verification_code,
                peer_address=camera.peer_address,
                host=host,
                upload_origin=upload_origin,
                ssl_context=ssl_context,
                policy=camera.policy,
                c1c_ecdh=camera.c1c_ecdh,
                motion=camera.motion,
                max_set_bytes=camera.max_set_bytes,
                max_part_bytes=camera.max_part_bytes,
                alarm_pictures=alarm_pictures if receive_pictures else None,
                image_password=camera.image_password,
                on_connection=on_connection,
                on_event=on_event,
                on_update=on_update,
            )
            receiver.enable_all_day_on_connect = camera.enable_all_day_on_connect
            self._cameras[camera.subserial] = self._peers[str(peer)] = receiver
        if not self._cameras or (alarm_pictures and not pictures_used):
            raise ValueError("Every listener must have an enrolled camera")

    @property
    def subserials(self) -> list[str]:
        return list(self._cameras)

    @property
    def lbs_port(self) -> int:
        return self._port("lbs")

    @property
    def das_port(self) -> int:
        return self._port("das")

    @property
    def http_port(self) -> int:
        return self._port("video")

    @property
    def picture_port(self) -> int | None:
        return self._port("picture") if self._pictures else None

    def _port(self, service: _Service) -> int:
        listener = self._listeners.get(service)
        return int(listener.sockets[0].getsockname()[1]) if listener else self._ports[service]

    def state(self, subserial: str) -> DeviceState:
        return self._cameras[subserial].state(subserial)

    def recording_available(self, subserial: str) -> bool:
        """Whether the recorder is running and not halted by a storage error.

        Not evidence of connectivity, an enabled camera switch or recent media.
        """
        camera = self._cameras[subserial]
        return self._generation is not None and camera.available()

    def recording_enable_status(self, subserial: str) -> _EnableStatus | None:
        """Result of this link's automatic enable, not a recording-state report.

        Pending includes the two-second delay and the wait for a reply.
        None when not opted in or disconnected. Changes notify on_update.
        """
        return self._cameras[subserial].enable_status()

    def recording_observation(
        self, subserial: str, *, max_age: float, channel: int = 1
    ) -> RecordingObservation:
        return self._cameras[subserial].recording_observation(
            subserial, channel=channel, max_age=max_age
        )

    def native_upload_status(self, subserial: str) -> NativeUploadStatus:
        return self._cameras[subserial].native_upload_status()

    def native_http_size_counts(self, subserial: str) -> dict[str, int]:
        """Break down existing pre-ticket size refusals for this camera only."""
        return self._cameras[subserial].native_http_size_counts()

    def native_http_oversize_counts(self, subserial: str) -> dict[str, int]:
        """Declared form-length excess bands for this camera's too_large refusals."""
        return self._cameras[subserial].native_http_oversize_counts()

    def native_set_failure(self, subserial: str) -> NativeSetFailure | None:
        """Incomplete or discontinuous set detail for this camera's last outcome."""
        return self._cameras[subserial].native_set_failure()

    def native_timeline_failure(self, subserial: str) -> NativeTimelineFailure | None:
        """Last automatic timeline rejection for this camera, cleared on the next outcome."""
        return self._cameras[subserial].native_timeline_failure()

    def native_conversion_failure(self, subserial: str) -> NativeConversionFailure | None:
        """Conversion rejection for this camera only, cleared on its next outcome."""
        return self._cameras[subserial].native_conversion_failure()

    def native_window_refusal_counts(self, subserial: str) -> dict[str, int]:
        """Break down existing HTTP window refusals for this camera only."""
        return self._cameras[subserial].native_window_refusal_counts()

    def native_header_timeout_counts(self, subserial: str) -> dict[str, int]:
        """Break down existing HTTP header timeouts for this camera only."""
        return self._cameras[subserial].native_header_timeout_counts()

    def native_upload_failure_counts(self, subserial: str) -> dict[str, int]:
        """Break down post-ticket upload failures for this camera only."""
        return self._cameras[subserial].native_upload_failure_counts()

    def native_request_counts(self, subserial: str) -> dict[str, int]:
        """Grant decisions and pre-ticket HTTP failures for this camera only."""
        return self._cameras[subserial].native_request_counts()

    def native_failure_counts(self, subserial: str) -> dict[str, int]:
        return self._cameras[subserial].native_failure_counts()

    async def _bind(self, service: _Service, port: int, generation: object) -> asyncio.Server:
        async def route(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            # No serial, forwarded header or ticket supplied by a client can
            # select another camera. Late handshakes cannot join a restarted run.
            peer = writer.get_extra_info("peername")
            receiver = self._peers.get(peer[0]) if peer else None
            if generation is not self._generation or receiver is None:
                close_writer(writer)
                return
            await receiver.serve(service, reader, writer)

        # Automatic ports must be exclusive even before listen(). Keep asyncio's
        # usual address reuse policy for restarting on a configured port.
        reuse_address = None if port else False
        if service in ("lbs", "das"):
            return await asyncio.start_server(
                route, self._host, port, start_serving=False, reuse_address=reuse_address
            )
        tls = self._pictures.ssl_context if service == "picture" and self._pictures else self._tls
        return await asyncio.start_server(
            route,
            self._host,
            port,
            start_serving=False,
            reuse_address=reuse_address,
            ssl=tls,
            ssl_handshake_timeout=HEADER_TIMEOUT,
            ssl_shutdown_timeout=2.0,
            limit=HEADER_LIMIT,
        )

    async def start(self) -> None:
        """Acquire all listeners and directory locks, or release them all."""
        if self._stopping is not None:
            raise RuntimeError("Join the pending stop before starting the recording hub")
        async with self._lifecycle:
            if self._generation is not None:
                raise ValueError("Recording hub already started")
            generation = object()
            slots = asyncio.Semaphore(self._max_conversions)
            try:
                # Reserve every fixed port before bind(0) can claim one of them.
                for service, port in sorted(self._ports.items(), key=lambda item: item[1] == 0):
                    self._listeners[service] = await self._bind(service, port, generation)
                for receiver in self._cameras.values():
                    receiver.activate(self._listeners["video"], self.das_port, slots)
                for listener in self._listeners.values():
                    await listener.start_serving()
                self._generation = generation
            except BaseException:
                await self._shutdown()
                raise

    async def stop(self, *, timeout: float | None = None) -> None:
        """Revoke admission and join all sealed work, optionally bounding this wait.

        TimeoutError leaves the drain running with its directory locks. Keep
        the loop alive and call stop again before restarting. Waiting without
        a timeout retains the original full-drain behavior.
        """
        if timeout is not None and (
            type(timeout) not in (int, float) or timeout <= 0 or not math.isfinite(timeout)
        ):
            raise ValueError("Expected a positive finite shutdown timeout")
        loop = asyncio.get_running_loop()
        deadline = None if timeout is None else loop.time() + timeout
        if self._stopping is None:
            self._stopping = asyncio.create_task(self._stop_once())
        task = self._stopping
        try:
            # A timeout or cancellation must never unlock a directory under
            # its converter. Concurrent callers all join the same operation.
            done, _ = await asyncio.wait({task}, timeout=timeout)
        except asyncio.CancelledError:
            remaining = None if deadline is None else max(0.0, deadline - loop.time())
            await asyncio.wait({task}, timeout=remaining)
            # Keep late failures for the next joiner, not a cancelled one.
            if (
                self._stopping is task
                and task.done()
                and not task.cancelled()
                and task.exception() is None
            ):
                self._stopping = None
            raise
        if not done:
            raise TimeoutError("Recording hub shutdown still pending")
        if self._stopping is task:
            self._stopping = None
        task.result()

    async def _stop_once(self) -> None:
        async with self._lifecycle:
            if self._listeners:
                await self._shutdown()

    async def _shutdown(self) -> None:
        self._generation = None
        listeners, self._listeners = self._listeners, {}
        for listener in listeners.values():
            listener.close()
        for receiver in self._cameras.values():
            receiver.deactivate()
        cleanup = asyncio.gather(
            *(r.stop() for r in self._cameras.values()),
            *(s.wait_closed() for s in listeners.values()),
            return_exceptions=True,
        )
        try:
            results = await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            await cleanup
            raise
        for result in results:
            if isinstance(result, BaseException):
                raise result
