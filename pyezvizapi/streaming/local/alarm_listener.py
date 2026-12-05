"""Async, passive receiver for verified Air husky channel-one motion uploads."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from contextlib import suppress
import socket

from .alarm_receiver import _ipv4, husky_channel_one_motion_records, husky_upload_matches_serial

# Never retain unbounded data, connections or tasks, even on a trusted LAN.
_MAX_UPLOAD = 515
_MAX_CONNECTIONS = 4
_READ_SECONDS = 2.0


class HuskyMotionListener:
    """One camera per listener. Invoke a synchronous callback on its event loop.

    Delivers activity, not unique incidents, counts or a camera motion-end event.
    IP/serial checks are filters, not authentication. Never sends a reply.
    """

    def __init__(
        self,
        *,
        bind_host: str,
        port: int,
        expected_peer: str,
        expected_serial: str,
        on_motion: Callable[[], None],
    ) -> None:
        self._host = str(_ipv4(bind_host))
        self._peer = str(_ipv4(expected_peer))
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("port must be an integer from 0 to 65535")
        husky_upload_matches_serial(b"", expected_serial)  # fail before opening a socket
        self._port = port
        self._serial = expected_serial
        self._motion = on_motion
        self._server: asyncio.Server | None = None
        self._clients: dict[asyncio.Task[None], asyncio.StreamWriter] = {}

    async def start(self) -> None:
        """Bind a specific local IPv4 address. Serialize lifecycle calls."""
        if self._server is not None:
            raise RuntimeError("listener already started")
        self._server = await asyncio.start_server(
            self._accept,
            self._host,
            self._port,
            family=socket.AF_INET,
            backlog=4,
            limit=_MAX_UPLOAD + 1,
            start_serving=False,
        )
        try:
            await self._server.start_serving()
        except BaseException:
            await self.close()
            raise

    @property
    def address(self) -> tuple[str, int]:
        """Currently bound address, including an OS-selected port."""
        if self._server is None:
            raise RuntimeError("listener is not running")
        host, port = self._server.sockets[0].getsockname()
        return host, port

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        if (
            not peer
            or peer[0] != self._peer
            or self._server is None
            or len(self._clients) >= _MAX_CONNECTIONS
        ):
            writer.close()
            return
        task = asyncio.create_task(self._receive(reader, writer))
        self._clients[task] = writer
        task.add_done_callback(self._done)

    def _done(self, task: asyncio.Task[None]) -> None:
        self._clients.pop(task, None)
        if not task.cancelled() and (error := task.exception()) is not None:
            task.get_loop().call_exception_handler(
                {"message": "LAN motion listener callback failed", "exception": error}
            )

    async def _receive(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = bytearray()
        try:
            # Cameras may wait for an acknowledgment rather than send a FIN.
            # On timeout/reset only an exact complete known upload qualifies.
            with suppress(TimeoutError, ConnectionResetError):
                async with asyncio.timeout(_READ_SECONDS):
                    while len(data) <= _MAX_UPLOAD:
                        chunk = await reader.read(_MAX_UPLOAD + 1 - len(data))
                        if not chunk:
                            break
                        data.extend(chunk)
            payload = bytes(data)
            if (
                self._server is not None
                and husky_upload_matches_serial(payload, self._serial)
                and husky_channel_one_motion_records(payload) is not None
            ):
                self._motion()
        except OSError:
            return
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()

    async def close(self) -> None:
        """Stop accepting, cancel pending readers and release the TCP port."""
        server, self._server = self._server, None
        if server is None:
            return
        server.close()
        clients = self._clients.copy()
        for task, writer in clients.items():
            writer.close()
            task.cancel()
        if clients:
            await asyncio.gather(*clients, return_exceptions=True)
        await server.wait_closed()
