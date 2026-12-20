"""One device session, its active DAS link and serialized command exchanges."""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
import math

from pyezvizapi.devices.camera_events import CameraEvent

from . import codec
from ._cloud_recording import RecordingEvidence
from ._commands import (
    Command,
    Profile,
    QueryValue,
    Reply,
    Topic,
    validated_switch_routes,
)
from ._pictures import PictureUpload
from ._state import MutableDeviceState

# Unused LBS keys kept per device: a replayed authentication that happens to
# succeed cannot displace the key the genuine device has just negotiated.
MAX_PENDING_KEYS = 4


def close_writer(writer: asyncio.StreamWriter) -> None:
    with suppress(Exception):
        writer.close()


class DeviceNotConnected(ConnectionError):
    """The device has no active DAS session."""


class DeviceCommandError(RuntimeError):
    """The device answered a command with a non-zero result."""

    def __init__(self, result: int) -> None:
        self.result = result
        super().__init__(f"Device rejected command (Result={result})")


@dataclass(slots=True)
class _Pending:
    command: Command
    sequence: int
    future: asyncio.Future[Reply]


@dataclass(eq=False)
class Connection:
    """One accepted DAS connection and the session key it proved."""

    writer: asyncio.StreamWriter
    key: bytes
    # The device lock covers the entire exchange, so a link has at most one waiter.
    pending: _Pending | None = None
    upload: PictureUpload | None = field(default=None, repr=False)
    recording: RecordingEvidence = field(default_factory=RecordingEvidence, init=False, repr=False)
    _recent_events: deque[tuple[CameraEvent, int | None]] = field(
        default_factory=lambda: deque(maxlen=32), init=False, repr=False
    )

    def first_observation(self, event: CameraEvent, sequence: int | None) -> bool:
        """Suppress repeats on this link only. Requests have no alarm reference."""
        key = (event, sequence if event.provisional else None)
        if key in self._recent_events:
            return False
        self._recent_events.append(key)
        return True


@dataclass
class Session:
    shared: bytes
    state: MutableDeviceState
    profile: Profile
    switch_routes: Mapping[int, int] = field(default_factory=dict)
    image_password: str | None = field(default=None, repr=False, kw_only=True)
    last_picture_id: str | None = field(default=None, init=False, repr=False)
    device_id: bytes | None = None
    master: bytes | None = None
    # Keys issued by recent LBS authentications and not yet used. Each admits
    # exactly one DAS CONNECT, which must prove it by carrying the encrypted
    # devinfo Will; replays or key-less reconnects get CONNACK 0x0B. Issuing a
    # key never touches the live connection, which keeps its own proven key.
    pending_keys: list[bytes] = field(default_factory=list)
    connection: Connection | None = None
    sequence: int = 1000
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def __post_init__(self) -> None:
        self.switch_routes = validated_switch_routes(self.profile, self.switch_routes)

    def issue_key(self, session_key: bytes) -> None:
        """Offer a new single-use key for the next DAS CONNECT; the live link stays."""
        self.pending_keys.append(session_key)
        del self.pending_keys[:-MAX_PENDING_KEYS]

    def attach(self, writer: asyncio.StreamWriter, key: bytes) -> Connection:
        """Replace a proven connection without publishing an intermediate disconnect."""
        self.retire()
        self.connection = Connection(writer, key)
        return self.connection

    def retire(self) -> bool:
        """Detach the link and fail its waiter. Its reader must leave a new link alone."""
        connection, self.connection = self.connection, None
        if connection is None:
            return False
        if connection.upload is not None:
            connection.upload.close()
        close_writer(connection.writer)
        pending = connection.pending
        if pending is not None and not pending.future.done():
            pending.future.set_exception(DeviceNotConnected(self.state.subserial))
        self.state.connected = False
        return True

    def accept_reply(self, topic: Topic, sequence: int, body: bytes) -> None:
        """Only parse a matching reply. A malformed one must leave the waiter pending."""
        pending = self.connection.pending if self.connection else None
        if (
            pending is not None
            and pending.sequence == sequence
            and pending.command.reply == topic
            and not pending.future.done()
        ):
            pending.future.set_result(pending.command.parse_reply(body))

    async def exchange(
        self,
        command: Command,
        body: str,
        timeout: float,
        *,
        before_send: Callable[[], None] | None = None,
    ) -> QueryValue:
        subserial = self.state.subserial
        connection = self.connection
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        if not math.isfinite(deadline):
            raise ValueError("Command timeout must be finite")
        async with asyncio.timeout_at(deadline), self.lock:
            if loop.time() >= deadline:
                raise TimeoutError
            # Do not send a queued command on a replacement link.
            if (
                connection is None
                or self.connection is not connection
                or connection.writer.is_closing()
            ):
                raise DeviceNotConnected(subserial)
            # Reports can change while queued. Check them under the device lock.
            if before_send is not None:
                before_send()
            writer, key = connection.writer, connection.key
            self.sequence = self.sequence + 1 if self.sequence < 0x7FFFFFFF else 1000
            sequence = self.sequence
            future: asyncio.Future[Reply] = loop.create_future()
            connection.pending = _Pending(command, sequence, future)
            try:
                writer.write(
                    codec.encode_publish(
                        command.topic(subserial), key, sequence, body, version=command.version
                    )
                )
                await writer.drain()
                result, value = await future
            except ConnectionError as exc:
                if isinstance(exc, DeviceNotConnected):
                    raise
                raise DeviceNotConnected(subserial) from exc
            finally:
                connection.pending = None
                if not future.done():
                    future.cancel()
                elif not future.cancelled():
                    # Retirement may fail the reply while drain is still in progress.
                    future.exception()
        if result != 0:
            raise DeviceCommandError(result)
        return value
