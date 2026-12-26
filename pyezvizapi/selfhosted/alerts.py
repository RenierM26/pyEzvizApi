"""Opt-in, single-camera DAS alarm delivery with a private local SQLite outbox."""

from __future__ import annotations

import asyncio
from collections import Counter
from collections.abc import Awaitable, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import sqlite3
import stat
import time
from typing import Any, Self

from pyezvizapi.devices.camera_events import CameraEvent, CameraEventType, event_channel

_LOG = logging.getLogger(__name__)
_DB = "alerts.sqlite3"


@dataclass(frozen=True, slots=True)
class Alarm:
    """Use key for recipient deduplication. The timestamp is camera-local wall time."""

    key: str = field(repr=False)
    channel: int
    event_type: CameraEventType
    timestamp: datetime


@contextmanager
def _locked_directory(directory: Path) -> Iterator[None]:
    """Keep the directory locked until after the SQLite connection closes."""
    if os.name != "posix" or not directory.is_absolute() or directory.resolve() != directory:
        raise ValueError("Expected an absolute private POSIX directory")
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        _prepare_directory(directory, fd)
        yield
    finally:
        os.close(fd)


def _prepare_directory(directory: Path, fd: int) -> None:
    import fcntl  # noqa: PLC0415 - optional POSIX feature

    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise PermissionError("Expected an owner-only alarm directory")
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    names = os.listdir(fd)
    for name in names:
        entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not (
            name in {_DB, _DB + "-journal"}
            and stat.S_ISREG(entry.st_mode)
            and entry.st_nlink == 1
            and entry.st_uid == os.geteuid()
            and stat.S_IMODE(entry.st_mode) == 0o600
        ):
            raise PermissionError("Unexpected alarm directory entry")
    if not os.path.samestat(directory.lstat(), info):
        raise PermissionError("Alarm directory changed")
    if _DB not in names and names:
        raise PermissionError("Missing alarm database")
    if not names:
        os.close(os.open(_DB, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=fd))
        os.fsync(fd)


def _open(stack: ExitStack, directory: Path, serial: str) -> sqlite3.Connection:
    """Run exclusively on the storage worker. Require trusted private parents."""
    stack.enter_context(_locked_directory(directory))
    db = sqlite3.connect(directory / _DB, timeout=1)
    stack.callback(db.close)
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA secure_delete=ON")
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS camera (identity TEXT NOT NULL)")
        identity = hashlib.sha256(serial.encode()).hexdigest()
        db.execute(
            "INSERT INTO camera SELECT ? WHERE NOT EXISTS (SELECT 1 FROM camera)", (identity,)
        )
        if db.execute("SELECT identity FROM camera").fetchall() != [(identity,)]:
            raise ValueError("Alarm outbox belongs to another camera")
        db.execute("CREATE TABLE IF NOT EXISTS alarms (id TEXT PRIMARY KEY, data TEXT, due REAL)")
        # Monotonic clock values from another process are not deadlines.
        db.execute("UPDATE alarms SET due=0 WHERE data IS NOT NULL")
    return db


class AlarmOutbox:
    """Pass on_event to one camera while this async context is open.

    The fast callback queues a write, not an acknowledgement. Wait for flush()
    and check counts() to distinguish durable admission from receipt by the sink.
    A sink must be asynchronous, cancellation-safe and idempotent by Alarm.key.
    """

    def __init__(
        self,
        directory: Path,
        serial: str,
        deliver: Callable[[Alarm], Awaitable[bool]],
        *,
        capacity: int = 1024,
        timeout: float = 5.0,
        retry_seconds: float = 5.0,
    ) -> None:
        if type(capacity) is not int or not 1 <= capacity <= 10000:
            raise ValueError("Invalid alarm capacity")
        if not isinstance(serial, str) or not serial or not callable(deliver):
            raise ValueError("Expected a camera and an alarm sink")
        if not all(
            type(t) in (int, float) and math.isfinite(t) and 0 < t <= 3600
            for t in (timeout, retry_seconds)
        ):
            raise ValueError("Invalid delivery timing")
        self._directory, self._serial, self._deliver = directory, serial, deliver
        self._capacity, self._timeout, self._retry = capacity, timeout, retry_seconds
        self._stack = ExitStack()
        self._wake = asyncio.Event()
        self._counts: Counter[str] = Counter()
        self._writes: set[asyncio.Future[str]] = set()
        self._active = False
        self._used = False

    def counts(self) -> dict[str, int]:
        """Cumulative local outcomes, not counts of physical incidents."""
        return dict(self._counts)

    def _warn(self, code: str) -> None:
        self._counts[code] += 1
        count = self._counts[code]
        if not count & (count - 1):
            _LOG.warning("Alarm delivery: %s (%d)", code, count)

    def _submit[T](self, fn: Callable[..., T], *args: Any) -> asyncio.Future[T]:
        return asyncio.get_running_loop().run_in_executor(self._storage, fn, *args)

    async def __aenter__(self) -> Self:
        if self._used:
            raise RuntimeError("Create a new outbox for each run")
        self._used = True
        self._storage = ThreadPoolExecutor(max_workers=1)
        try:
            self._db = await self._submit(_open, self._stack, self._directory, self._serial)
        except BaseException:
            await self._close()
            raise
        self._active = True
        self._sender = asyncio.create_task(self._run())
        return self

    async def _close(self) -> None:
        try:
            # Close after all queued writes on the same SQLite worker.
            close = self._submit(self._stack.close)
        finally:
            self._storage.shutdown(wait=False)
        # Cancellation must not remove a queued close and strand the directory lock.
        try:
            await asyncio.shield(close)
        except asyncio.CancelledError:
            await asyncio.shield(close)
            raise

    async def __aexit__(self, *exc: object) -> None:
        self._active = False
        self._sender.cancel()
        try:
            await asyncio.gather(self._sender, return_exceptions=True)
            await self.flush()
        finally:
            await self._close()

    async def flush(self) -> None:
        """Finish previously submitted writes; this does not wait for delivery."""
        if self._writes:
            await asyncio.shield(asyncio.gather(*self._writes, return_exceptions=True))

    def on_event(self, event: CameraEvent) -> None:
        """Nonblocking receiver-loop callback. Never promote a hint to an alarm."""
        if not self._active or event.serial != self._serial:
            self._warn("not_admitted")
            return
        if event.provisional:
            self._counts[event.source] += 1
            return
        if (
            event.source != "alarm_report"
            or not event.alarm_ref
            or event.timestamp is None
            or event.event_type not in ("person", "motion")
            or event_channel(event.channel) is None
        ):
            self._warn("unsupported")
            return
        if len(self._writes) >= self._capacity:
            self._warn("queue_full")
            return
        payload = json.dumps([event.channel, event.event_type, event.timestamp.isoformat()])
        identity = json.dumps([event.serial, event.alarm_ref, payload])
        key = hashlib.sha256(identity.encode()).hexdigest()
        pending = self._submit(self._insert, key, payload)
        self._writes.add(pending)
        pending.add_done_callback(self._written)

    def _insert(self, key: str, payload: str) -> str:
        db = self._db
        with db:
            if db.execute("SELECT 1 FROM alarms WHERE id=?", (key,)).fetchone():
                return "duplicate"
            if (
                db.execute("SELECT COUNT(*) FROM alarms WHERE data IS NOT NULL").fetchone()[0]
                >= self._capacity
            ):
                return "store_full"
            db.execute("INSERT INTO alarms VALUES (?,?,?)", (key, payload, time.monotonic()))
        return "committed"

    def _written(self, pending: asyncio.Future[str]) -> None:
        self._writes.remove(pending)
        try:
            result = pending.result()
        except Exception:
            self._warn("write_failed")
            return
        if result == "store_full":
            self._warn(result)
        else:
            self._counts[result] += 1
            self._wake.set()

    def _next(self) -> tuple[Alarm, float] | None:
        row = self._db.execute(
            "SELECT id,data,due FROM alarms WHERE data IS NOT NULL ORDER BY due,rowid LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        key, data, due = row
        channel, kind, stamp = json.loads(data)
        return Alarm(key, channel, kind, datetime.fromisoformat(stamp)), due

    def _finish(self, key: str, ack: bool) -> None:
        with self._db as db:
            if ack:
                db.execute("UPDATE alarms SET data=NULL, due=NULL WHERE id=?", (key,))
                db.execute(
                    "DELETE FROM alarms WHERE id IN (SELECT id FROM alarms WHERE data IS NULL "
                    "ORDER BY rowid DESC LIMIT -1 OFFSET ?)",
                    (self._capacity,),
                )
            else:
                # Put a failed item behind other ready alarms, not at the head.
                db.execute(
                    "UPDATE alarms SET due=? WHERE id=?", (time.monotonic() + self._retry, key)
                )

    async def _send(self, alarm: Alarm) -> None:
        try:
            async with asyncio.timeout(self._timeout):
                # A sink may cancel its own task; it must not cancel our sender.
                ack = await asyncio.ensure_future(self._deliver(alarm)) is True
        except asyncio.CancelledError:
            task = asyncio.current_task()
            if task is None or task.cancelling():
                raise
            ack = False  # The sink cancelled its own independent operation.
        except Exception:
            # Sink exceptions may include credentials or private data.
            ack = False
        if not ack:
            self._warn("unconfirmed")
        await self._submit(self._finish, alarm.key, ack)
        if ack:
            self._counts["acknowledged"] += 1

    async def _run(self) -> None:
        while self._active:
            self._wake.clear()
            try:
                item = await self._submit(self._next)
                if item is None:
                    await self._wake.wait()
                elif (delay := item[1] - time.monotonic()) > 0:
                    try:
                        await asyncio.wait_for(self._wake.wait(), delay)
                    except TimeoutError:
                        continue
                else:
                    await self._send(item[0])
            except Exception:
                self._warn("storage_failure")
                await asyncio.sleep(self._retry)
