"""Bound the supervisor's wait without orphaning either sealed conversion."""

from __future__ import annotations

import asyncio
import sys
import threading

import pytest

from pyezvizapi.selfhosted import _native_motion as motion
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import test_native_hub as pair
from .test_native_hub import cameras as cameras  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


@pytest.mark.parametrize("timeout", [0, -1, True, float("inf"), float("nan"), "1"])
def test_bad_timeout_does_not_revoke(cameras, contexts, timeout):
    hub = pair.hub_for(contexts[1], cameras)

    async def run():
        await hub.start()
        try:
            with pytest.raises(ValueError, match="timeout"):
                await hub.stop(timeout=timeout)
            assert all(hub.recording_available(s) for s in hub.subserials)
        finally:
            await hub.stop()

    asyncio.run(run())


async def _seal_pair(hub, tls, a, b, movie, entered):
    pa, pb = await asyncio.gather(
        pair.offer(a, pair.SERIAL, movie), pair.offer(b, pair.SECOND, movie)
    )
    await asyncio.gather(
        pair.transfer(hub, tls, a, pair.HOST, pa), pair.transfer(hub, tls, b, pair.PEER, pb)
    )
    while not entered.is_set():
        await asyncio.sleep(0.005)
    await asyncio.gather(pair.wire.barrier(a), pair.wire.barrier(b))


@pytest.mark.parametrize("cancel", [False, True])
def test_network_closes_before_drain_and_retry_joins_original(
    cameras, contexts, movie, monkeypatch, cancel
):
    tls, server = contexts
    enrolled, queues = pair.collect(cameras)
    hub = pair.hub_for(server, enrolled)
    store = motion._NativeStore  # noqa: SLF001 -- pause the real worker under its lock
    original = store.convert
    entered = threading.Event()
    release = threading.Event()
    calls: list[str] = []

    def stall(self, *args):
        calls.append(self.directory.name)
        entered.set()
        if not release.wait(8):
            raise RuntimeError("test worker was never released")
        return original(self, *args)

    monkeypatch.setattr(store, "convert", stall)

    async def run():
        async with pair.running(hub) as (a, b):
            try:
                await _seal_pair(hub, tls, a, b, movie, entered)
                while not all(list(c.motion.directory.glob("*/manifest.json")) for c in cameras):
                    await asyncio.sleep(0.005)
                ports = [hub.lbs_port, hub.das_port, hub.http_port]
                stopping = asyncio.create_task(hub.stop(timeout=0.25))
                async with asyncio.timeout(2):
                    assert not await a.reader.read()
                    assert not await b.reader.read()
                assert not any(
                    hub.state(s).connected or hub.recording_available(s) for s in hub.subserials
                )
                if cancel:
                    stopping.cancel()
                with pytest.raises(asyncio.CancelledError if cancel else TimeoutError):
                    await asyncio.wait_for(stopping, 2)
                for port in ports:
                    with pytest.raises(ConnectionRefusedError):
                        await asyncio.open_connection(pair.HOST, port)
                with pytest.raises(RuntimeError, match="stop"):
                    await asyncio.wait_for(hub.start(), 1)
                # A fresh owner cannot take either the converting or queued directory.
                for camera in cameras:
                    with pytest.raises(BlockingIOError), store(camera.motion.directory, 1):
                        pytest.fail("recording directory unlocked early")
                assert len(calls) == 1 and all(q.empty() for q in queues)
                with pytest.raises(TimeoutError):
                    await hub.stop(timeout=0.01)
            finally:
                release.set()
            await asyncio.gather(hub.stop(timeout=5), hub.stop())
            assert sorted(calls) == ["a", "b"] and all(q.qsize() == 1 for q in queues)
            assert all(not any(p.is_dir() for p in c.motion.directory.iterdir()) for c in cameras)
        await hub.start()
        await hub.stop()

    asyncio.run(run())


def test_timed_out_stop_preserves_late_error_for_next_waiter(cameras, contexts, monkeypatch):
    hub = pair.hub_for(contexts[1], cameras)
    receiver = hub._cameras[pair.SERIAL]  # noqa: SLF001 -- inject a late cleanup failure
    close = receiver.stop
    released = asyncio.Event()
    ended = asyncio.Event()

    async def fail_on_close():
        await released.wait()
        await close()
        ended.set()
        raise OSError("late storage failure")

    monkeypatch.setattr(receiver, "stop", fail_on_close)

    async def run():
        await hub.start()
        try:
            with pytest.raises(TimeoutError):
                await hub.stop(timeout=0.02)
        finally:
            released.set()
        await ended.wait()
        with pytest.raises(OSError, match="late storage failure"):
            await hub.stop(timeout=1)
        # The error is observed exactly once, not silently dropped on timeout.
        await hub.stop()

    asyncio.run(asyncio.wait_for(run(), 4))


def test_repeated_cancellation_cannot_cancel_the_shared_shutdown(cameras, contexts, monkeypatch):
    hub = pair.hub_for(contexts[1], cameras)
    receiver = hub._cameras[pair.SERIAL]  # noqa: SLF001 -- control the cleanup boundary
    close = receiver.stop
    entered, released, finished = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def stall():
        entered.set()
        await released.wait()
        await close()
        finished.set()

    monkeypatch.setattr(receiver, "stop", stall)

    async def run():
        await hub.start()
        first = asyncio.create_task(hub.stop())
        await entered.wait()
        other = asyncio.create_task(hub.stop(timeout=2))
        try:
            first.cancel()
            await asyncio.sleep(0)
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            assert not other.done() and not finished.is_set()
        finally:
            released.set()
        await other
        assert finished.is_set()

    asyncio.run(asyncio.wait_for(run(), 4))


def test_cancelled_join_does_not_hide_storage_error(cameras, contexts, monkeypatch):
    hub = pair.hub_for(contexts[1], cameras)
    receiver = hub._cameras[pair.SERIAL]  # noqa: SLF001 -- storage failure after cancellation
    close = receiver.stop
    entered, released = asyncio.Event(), asyncio.Event()

    async def fail_late():
        entered.set()
        await released.wait()
        await close()
        raise OSError("storage failed during cancel")

    monkeypatch.setattr(receiver, "stop", fail_late)

    async def run():
        await hub.start()
        cancelled = asyncio.create_task(hub.stop())
        await entered.wait()
        cancelled.cancel()
        await asyncio.sleep(0)
        released.set()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        with pytest.raises(OSError, match="storage failed during cancel"):
            await hub.stop()

    asyncio.run(asyncio.wait_for(run(), 4))
