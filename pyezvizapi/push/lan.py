"""Async, passive receiver for verified Air husky channel-one motion uploads."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
import socket
from types import TracebackType
from typing import Literal, Self

from pyezvizapi.streaming.local.alarm_receiver import (
    _ipv4,
    husky_channel_one_motion_records,
    husky_upload_matches_serial,
)

# Never retain unbounded data, connections or tasks, even on a trusted LAN.
_MAX_UPLOAD = 515
_MAX_CONNECTIONS = 4
_READ_SECONDS = 2.0


@dataclass(frozen=True, slots=True)
class LanAlarmEvent:
    """One verified upload observation, not a unique incident or a state transition."""

    device_serial: str = field(repr=False)
    channel: int
    kind: Literal["motion"]
    record_count: int


def decode_lan_alarm(payload: bytes, *, expected_serial: str) -> LanAlarmEvent | None:
    """Decode one complete TCP upload. Return None for unknown or mismatched input."""
    if not husky_upload_matches_serial(payload, expected_serial):
        return None
    count = husky_channel_one_motion_records(payload)
    if count is None:
        return None
    return LanAlarmEvent(
        device_serial=expected_serial, channel=1, kind="motion", record_count=count
    )


class LanAlarmListener:
    """Listen for known cameras on one port; notify on the owning event loop.

    cameras maps source IPv4 to its expected nine-character serial. Neither is
    authentication. on_event must be a fast synchronous callback. No cloud or
    HA runtime is needed. Creating/starting this object never configures cameras.
    """

    def __init__(
        self,
        *,
        bind_host: str,
        port: int,
        cameras: Mapping[str, str],
        on_event: Callable[[LanAlarmEvent], None],
    ) -> None:
        self._host = str(_ipv4(bind_host))
        if not cameras:
            raise ValueError("at least one expected camera is required")
        self._cameras = {str(_ipv4(host)): serial for host, serial in cameras.items()}
        for serial in self._cameras.values():
            husky_upload_matches_serial(b"", serial)  # validate before opening sockets
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("port must be an integer from 0 to 65535")
        self._port = port
        self._on_event = on_event
        self._lifecycle = asyncio.Lock()
        self._server: asyncio.Server | None = None
        self._clients: dict[asyncio.Task[None], asyncio.StreamWriter] = {}

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(
        self,
        _type: type[BaseException] | None,
        _value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        await self.close()

    async def start(self) -> None:
        """Bind a specific local IPv4 address. Concurrent lifecycle calls are serialized."""
        async with self._lifecycle:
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
                await self._close()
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
            or peer[0] not in self._cameras
            or self._server is None
            or len(self._clients) >= _MAX_CONNECTIONS
        ):
            writer.close()
            return
        task = asyncio.create_task(self._receive(reader, writer, self._cameras[peer[0]]))
        self._clients[task] = writer
        task.add_done_callback(self._done)

    def _done(self, task: asyncio.Task[None]) -> None:
        self._clients.pop(task, None)
        if not task.cancelled() and (error := task.exception()) is not None:
            task.get_loop().call_exception_handler(
                {"message": "LAN motion listener callback failed", "exception": error}
            )

    async def _receive(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, serial: str
    ) -> None:
        data = bytearray()
        try:
            # Cameras may wait for an acknowledgment rather than send a FIN.
            # On timeout/reset only an exact complete known upload qualifies.
            with suppress(OSError):
                async with asyncio.timeout(_READ_SECONDS):
                    while len(data) <= _MAX_UPLOAD:
                        chunk = await reader.read(_MAX_UPLOAD + 1 - len(data))
                        if not chunk:
                            break
                        data.extend(chunk)
            if self._server is not None and (
                event := decode_lan_alarm(bytes(data), expected_serial=serial)
            ):
                self._on_event(event)
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()

    async def close(self) -> None:
        """Stop accepting, cancel pending readers and release the TCP port."""
        async with self._lifecycle:
            await self._close()

    async def _close(self) -> None:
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
