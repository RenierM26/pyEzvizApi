"""Opt in to fresh local stills on provisional motion events.

See docs/selfhosted.md for setup. The self-hosted server itself stays passive.
The application supplies an authenticated LAN client and an async consumer.
"""

from __future__ import annotations

import asyncio
import math
from time import monotonic
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from pyezvizapi import HcNetSdkPurePythonClient
    from pyezvizapi.selfhosted import CameraEvent


class MotionStill:
    """Request a fresh JPEG for an early motion hint, never for a later report.

    Install one instance on the self-hosted server loop. Use a dedicated client.
    The async consumer receives bytes, worker-start delay and time to bytes (ms).
    No camera identifiers, media or error details are logged.
    """

    def __init__(
        self,
        camera: HcNetSdkPurePythonClient,
        consume: Callable[[bytes, float, float], Awaitable[None]],
        *,
        channel: int = 1,
        max_wait_ms: float = 250.0,
    ) -> None:
        if not camera.endpoint.serial or not camera.endpoint.serial.strip():
            raise ValueError("Expected camera serial is required")
        if type(channel) is not int or not 1 <= channel <= 255:
            raise ValueError("Invalid channel")
        if not math.isfinite(max_wait_ms) or max_wait_ms <= 0:
            raise ValueError("Invalid worker-start budget")
        self._serial = camera.endpoint.serial
        self._camera = camera
        self._consume = consume
        self._channel = channel
        self._max_wait_ms = max_wait_ms
        self._closed = False
        self._task: asyncio.Task[None] | None = None
        self.busy = self.expired = self.failed = self.delivered = 0

    def on_event(self, event: CameraEvent) -> None:
        """Called on the server loop. Never perform blocking I/O here."""
        if (
            self._closed
            or event.serial != self._serial
            or event.channel != self._channel
            or event.source not in ("upload_request", "picture_request")
            or event.event_type != "motion"
        ):
            return
        if self._task is not None and not self._task.done():
            self.busy += 1
            return
        self._task = asyncio.create_task(self._run(monotonic()))

    def _capture(self, start: float) -> tuple[bytes, float, float] | None:
        wait = 1000 * (monotonic() - start)
        if wait > self._max_wait_ms:
            return None
        data = self._camera.capture_jpeg(channel=self._channel)
        return data, wait, 1000 * (monotonic() - start)

    async def _run(self, start: float) -> None:
        try:
            result = await asyncio.to_thread(self._capture, start)
            if result is None:
                self.expired += 1
                return
            await self._consume(*result)
            self.delivered += 1
        except Exception:
            # An optional still must not interrupt the server. Do not log private data.
            self.failed += 1

    async def close(self) -> None:
        """Stop intake and drain the bounded LAN call and application consumer."""
        self._closed = True
        if self._task is not None:
            await asyncio.shield(self._task)
