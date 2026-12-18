"""Opt-in, single-camera HTTPS receiver for bounded native recording sets.

No DNS configuration, camera activation, credential lookup or media decoding.
The operator supplies a trusted LAN route, TLS context and private storage.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
import ssl
import sys
import zlib

from . import codec
from ._native_upload import OBJECT, QUERY, REPORT, TTL, Refuse, UploadWindow, check, validate_origin
from ._picture_http import HEADER_LIMIT, _headers
from ._policy import DeviceCapability, DeviceCategory, DevicePolicy
from ._session import Connection, Session
from .server import DEFAULT_DAS_PORT, DEFAULT_LBS_PORT, SelfHostedServer

__all__ = ["NativeRecordingServer", "NativeUploadStatus"]


def _recording_body(answer: str) -> bytes:
    raw = answer.encode("utf-8")
    check(0 < len(raw) < 32768, "reply size")
    packed = zlib.compress(raw)
    check(0 < len(packed) < 16384, "reply size")
    return base64.b64encode(packed)


@dataclass(frozen=True, slots=True)
class NativeUploadStatus:
    """Bounded counts only, never identities, upload tickets or media content."""

    active: bool
    received_bytes: int
    uploaded_parts: int
    confirmed_parts: int
    refused_requests: int


class NativeRecordingServer(SelfHostedServer):
    """One registered camera and a direct TLS upload listener on a trusted LAN.

    Requires an explicit RECEIVE_NATIVE_RECORDINGS camera policy. Starting the
    server does not admit media: call open_native_recording on an authenticated
    connection, then finish_native_recording before the 60-second expiry.
    Each call opens at most one 16 MiB set. There is no automatic rearming.
    C1C ECDH compatibility is a separate explicit opt-in.
    """

    def __init__(  # noqa: PLR0913 - explicit keyword-only security boundaries
        self,
        subserial: str,
        verification_code: str,
        *,
        host: str,
        peer_address: str,
        upload_origin: str,
        ssl_context: ssl.SSLContext,
        policy: DevicePolicy,
        http_port: int = 8443,
        lbs_port: int = DEFAULT_LBS_PORT,
        das_port: int = DEFAULT_DAS_PORT,
        c1c_ecdh: bool = False,
        on_connection: Callable[[str, bool], None] | None = None,
    ) -> None:
        if not sys.platform.startswith("linux"):
            raise ValueError("Native recording reception currently requires Linux")
        for address in (host, peer_address):
            parsed = ip_address(address)
            if not parsed.is_private or parsed.is_unspecified or parsed.is_multicast:
                raise ValueError("Native reception requires specific trusted LAN addresses")
        if (
            not isinstance(ssl_context, ssl.SSLContext)
            or ssl_context.protocol != ssl.PROTOCOL_TLS_SERVER
            or ssl_context.minimum_version < ssl.TLSVersion.TLSv1_2
        ):
            raise ValueError("Native reception requires a TLS 1.2+ server context")
        if type(http_port) is not int or not 0 <= http_port <= 65535 or type(c1c_ecdh) is not bool:
            raise ValueError("Invalid native listener configuration")
        if not isinstance(policy, DevicePolicy) or policy.category is not DeviceCategory.CAMERA:
            raise ValueError("Native reception requires an explicit camera policy")
        policy.require(DeviceCapability.RECEIVE_NATIVE_RECORDINGS)
        # Validate the origin before binding or creating any storage.
        validate_origin(upload_origin)
        self._serial = subserial
        self._peer = ip_address(peer_address)
        self._origin = upload_origin
        self._tls = ssl_context
        self.http_port = http_port
        self._native_listener: asyncio.Server | None = None
        self._window: UploadWindow | None = None
        self._owner: Connection | None = None
        self._timer: asyncio.TimerHandle | None = None
        self._cleanup: asyncio.Task[Path | None] | None = None
        self._http_writers: set[asyncio.StreamWriter] = set()
        self._refused = 0
        super().__init__(
            {subserial: verification_code},
            host=host,
            das_address=host,
            lbs_port=lbs_port,
            das_port=das_port,
            profiles={subserial: policy},
            ecdh_devices=frozenset({subserial}) if c1c_ecdh else frozenset(),
            on_connection=on_connection,
        )

    async def start(self) -> None:
        if self._native_listener is not None:
            raise ValueError("Native listener already started")
        await super().start()
        try:
            self._native_listener = await asyncio.start_server(
                self._native_client,
                self.host,
                self.http_port,
                ssl=self._tls,
                ssl_handshake_timeout=4.0,
                limit=HEADER_LIMIT,
            )
            self.http_port = self._native_listener.sockets[0].getsockname()[1]
        except BaseException:
            await super().stop()
            raise

    def _source(self, writer: asyncio.StreamWriter) -> bool:
        peer = writer.get_extra_info("peername")
        return bool(peer and ip_address(peer[0]) == self._peer)

    async def _lbs_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if not self._source(writer):
            writer.close()
            return
        await super()._lbs_client(reader, writer)

    async def _das_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if not self._source(writer):
            writer.close()
            return
        await super()._das_client(reader, writer)

    def _connection_changed(self, subserial: str, connected: bool) -> None:
        if subserial == self._serial:
            self._revoke_native()
        super()._connection_changed(subserial, connected)

    def _active(self) -> UploadWindow:
        window = self._window
        session = self._sessions.get(self._serial)
        check(window is not None and session is not None, "no native window")
        if window is None or session is None:
            raise Refuse("no native window")
        check(
            not self._closing
            and self._owner is not None
            and session.connection is self._owner
            and session.state.connected,
            "native connection changed",
        )
        check(
            isinstance(session.profile, DevicePolicy)
            and DeviceCapability.RECEIVE_NATIVE_RECORDINGS in session.profile.capabilities,
            "native reception not granted",
        )
        window.active()
        return window

    def open_native_recording(self, parent: Path) -> None:
        """Explicitly open one 60-second window on the current authenticated link.

        parent must be an existing owner-only directory. At most seven slots per
        reply, four grants, twenty slots and 16 MiB can be admitted. No camera
        command is sent. The supported receive profile is five-second inline IMKH.
        """
        if self._window is not None or (self._cleanup is not None and not self._cleanup.done()):
            raise ValueError("A native window is already active or closing")
        if self._cleanup is not None:
            self._cleanup.result()
            self._cleanup = None
        session = self._sessions.get(self._serial)
        if (
            self._closing
            or self._native_listener is None
            or session is None
            or not session.state.connected
            or session.connection is None
            or session.device_id is None
        ):
            raise ValueError("Native reception requires a running authenticated connection")
        if not isinstance(session.profile, DevicePolicy):
            raise ValueError("Native reception requires an explicit camera policy")
        session.profile.require(DeviceCapability.RECEIVE_NATIVE_RECORDINGS)
        self._window = UploadWindow(
            parent,
            self._serial,
            session.device_id,
            self._origin,
        )
        self._owner = session.connection
        self._refused = 0
        self._timer = asyncio.get_running_loop().call_later(TTL, self._revoke_native)

    def native_upload_status(self) -> NativeUploadStatus:
        window = self._window
        if window is None:
            return NativeUploadStatus(False, 0, 0, 0, self._refused)
        return NativeUploadStatus(
            not window.closed and window.clock() < window.deadline,
            window.committed,
            sum(slot.meta is not None for slot in window.slots.values()),
            sum(slot.matched for slot in window.slots.values()),
            self._refused,
        )

    def _detach_native(self) -> UploadWindow | None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        window, self._window = self._window, None
        self._owner = None
        for writer in tuple(self._http_writers):
            writer.close()
        return window

    @staticmethod
    def _observe_cleanup(task: asyncio.Task[Path | None]) -> None:
        # Consume background exceptions; finish/stop still awaits and raises them.
        if not task.cancelled():
            task.exception()

    def _revoke_native(self) -> None:
        window = self._detach_native()
        if window is not None:
            window.revoke()
            self._cleanup = asyncio.create_task(window.close())
            self._cleanup.add_done_callback(self._observe_cleanup)

    async def finish_native_recording(self, *, retain: bool = False) -> Path | None:
        """Close admission; retain only an intact, fully confirmed contiguous set.

        Call before expiry. Returns a new owner-private directory, never overwrites
        an existing set and never converts media. A partial set is discarded.
        Once closing starts, cancellation waits for atomic retention/discard to
        finish; it cannot interrupt filesystem cleanup.
        """
        if type(retain) is not bool:
            raise ValueError("Expected a boolean retention choice")
        if retain:
            self._active()
        window = self._detach_native()
        if window is not None:
            self._cleanup = asyncio.create_task(window.close(retain=retain))
            self._cleanup.add_done_callback(self._observe_cleanup)
        task = self._cleanup
        if task is None:
            return None
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            await task
            raise
        finally:
            if task.done() and self._cleanup is task:
                self._cleanup = None

    async def stop(self) -> None:
        listener, self._native_listener = self._native_listener, None
        if listener is not None:
            listener.close()
            await listener.wait_closed()
        try:
            await self.finish_native_recording()
        finally:
            await super().stop()

    def _handle_publish(
        self,
        session: Session,
        publish: codec.DevicePublish,
        writer: asyncio.StreamWriter,
        key: bytes,
    ) -> None:
        if publish.topic not in (QUERY, REPORT):
            super()._handle_publish(session, publish, writer, key)
            return
        try:
            window = self._active()
            check(
                session.state.subserial == self._serial
                and session.connection is self._owner
                and self._owner is not None
                and self._owner.writer is writer,
                "native connection changed",
            )
            answer = window.handle(publish)
            if answer is not None:
                if publish.sequence is None:
                    raise Refuse("missing sequence")
                writer.write(
                    codec.encode_publish(
                        f"/{self._serial}/3000/20752",
                        key,
                        publish.sequence,
                        _recording_body(answer),
                        version="2.0",
                    )
                )
        except Refuse:
            self._refused += 1

    async def _native_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if (
            not self._source(writer)
            or not writer.get_extra_info("ssl_object")
            or len(self._http_writers) >= 2
            or self._closing
        ):
            writer.close()
            return
        self._http_writers.add(writer)
        self._writers.add(writer)
        try:
            # Firmware may reuse an HTTPS connection. Never allow unbounded keepalive.
            for request_number in range(24):
                try:
                    window = self._active()
                    async with asyncio.timeout(6):
                        head = await reader.readuntil(b"\r\n\r\n")
                        boundary, size = _headers(head, window.authority)
                        allowed = {window.authority.lower().encode("ascii")}
                        if ":" not in window.authority:
                            allowed.add(window.authority.lower().encode("ascii") + b":443")
                        host = next(
                            line.partition(b":")[2].strip().lower()
                            for line in head.split(b"\r\n")
                            if line.lower().startswith(b"host:")
                        )
                        check(host in allowed and size <= OBJECT + 8192, "HTTP size or host")
                        prefix = (
                            b"--"
                            + boundary
                            + b'\r\nContent-Disposition: form-data; name="ticket"\r\n\r\n'
                        )
                        check(size > len(prefix) + 29, "HTTP form")
                        field = await reader.readexactly(len(prefix) + 29)
                        check(field.startswith(prefix) and field.endswith(b"\r\n"), "HTTP form")
                        window.lookup(field[len(prefix) : -2].decode("ascii"))
                        rest = await reader.readexactly(size - len(field))
                        check(window is self._active(), "native connection changed")
                        await window.ingest(field + rest, boundary)
                        check(window is self._active(), "native connection changed")
                except (
                    ValueError,
                    TimeoutError,
                    asyncio.IncompleteReadError,
                    asyncio.LimitOverrunError,
                    OSError,
                    StopIteration,
                ):
                    self._refused += 1
                    if not writer.is_closing():
                        writer.write(
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        await writer.drain()
                    break
                closing = request_number == 23
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: "
                    + (b"close" if closing else b"keep-alive")
                    + b"\r\n\r\n"
                )
                await writer.drain()
                if closing:
                    break
        except (ConnectionError, TimeoutError):
            # A peer may leave while its empty HTTP response is being sent.
            # Drop this transport only; finally closes and untracks the writer.
            pass
        finally:
            self._http_writers.discard(writer)
            self._writers.discard(writer)
            writer.close()
            with suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), 1)
