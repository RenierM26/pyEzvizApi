"""A refused upload window, a stalled socket and an incomplete set are different."""

# ruff: noqa: SLF001 -- hold conversion and drive deterministic deadline boundaries.
from __future__ import annotations

import asyncio
from dataclasses import replace
import sys
import threading
import time

import pytest

from pyezvizapi.selfhosted import _native_motion as motion, native_recording as receiver
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire, test_native_hub as h
from .test_native_hub import cameras as cameras  # noqa: PLC0414
from .test_native_motion import drained
from .test_native_motion_drain import connection, cutoff

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


_CLOSE = b"Connection: close"


async def refused(server, client):
    # The window check precedes any request bytes.
    async with connection(server, client) as (reader, _):
        response = await reader.readuntil(b"\r\n\r\n")
        assert response.startswith(b"HTTP/1.1 400 ") and _CLOSE in response
        assert not await reader.read(1)


def test_window_access_distinguishes_no_grant_expiry_and_disconnect(tmp_path, contexts):
    client, tls = contexts
    tmp_path.chmod(0o700)

    async def run():
        server = wire.server_for(tls)
        peer = await wire.camera_for(server)
        try:
            await refused(server, client)
            server.open_native_recording(tmp_path)
            window = server._window
            window.deadline = window.clock()
            await refused(server, client)
            await server.finish_native_recording()
            await peer.close()
            while server.state(h.SERIAL).connected:
                await asyncio.sleep(0.005)
            await refused(server, client)
        finally:
            await peer.close()
            await server.stop()
        assert server.native_failure_counts() == {"http": 3}
        assert server.native_request_counts() == {"http_window": 3}
        assert not server.native_header_timeout_counts()
        assert server.native_window_refusal_counts() == {
            "no_window": 1,
            "inactive": 1,
            "no_link": 1,
        }

    asyncio.run(asyncio.wait_for(run(), 10))


def test_busy_receiver_rearms_only_after_conversion(cameras, contexts, movie, monkeypatch):
    client, tls = contexts
    entered, release = threading.Event(), threading.Event()
    convert = motion._verified_mp4

    def held(*args):
        entered.set()
        assert release.wait(8)
        return convert(*args)

    monkeypatch.setattr(motion, "_verified_mp4", held)

    async def run():
        enrolled, (clips, _) = h.collect(cameras)
        hub = h.hub_for(tls, enrolled)
        async with h.running(hub) as (peer, _):
            try:
                parts = await h.offer(peer, h.SERIAL, movie)
                await h.transfer(hub, client, peer, h.HOST, parts)
                assert await asyncio.to_thread(entered.wait, 4)
                assert hub.recording_available(h.SERIAL)
                assert not hub.native_upload_status(h.SERIAL).active
                now = int(time.time() * 1000)
                query = wire.request(requestTime=now)
                await wire.send(peer, wire.native.QUERY, query, sequence=10)
                await wire.barrier(peer)
                await refused(hub, client)
                assert hub.native_failure_counts(h.SERIAL) == {"query": 1, "http": 1}
                assert hub.native_window_refusal_counts(h.SERIAL) == {"finalizing": 1}
            finally:
                release.set()
            assert (await clips.get()).info.parts == 2
            await refused(hub, client)
            # A request refused during conversion was never a grant.
            await wire.offer(hub, peer, now=now, sequence=10)
            assert hub.native_request_counts(h.SERIAL) == {"grant_new": 2, "http_window": 2}
            assert hub.native_failure_counts(h.SERIAL) == {"query": 1, "http": 2}
            hub.native_window_refusal_counts(h.SERIAL).clear()
            assert not hub.native_window_refusal_counts(h.SECOND)
        assert hub.native_window_refusal_counts(h.SERIAL) == {"finalizing": 1, "no_window": 1}

    asyncio.run(run())


def test_repeated_grant_and_empty_connection_do_not_require_a_closed_window(
    cameras, contexts, movie
):
    client, tls = contexts

    async def run():
        enrolled, (clips, _) = h.collect(cameras)
        enrolled[0] = replace(enrolled[0], motion=replace(enrolled[0].motion, idle_seconds=0.5))
        hub = h.hub_for(tls, enrolled)
        async with h.running(hub) as (peer, _):
            server = hub._cameras[h.SERIAL]
            now = int(time.time() * 1000)
            if now // 5000 % 720 == 719:
                now -= 5000
            grant, bucket = await wire.offer(hub, peer, now=now)

            async def part(i):
                meta = wire.metadata(server._window, bucket + i, movie[i])
                ticket = grant["uploadVideoUrlInfos"][i]["fields"]["ticket"]
                packet = wire.http(wire.form(ticket, meta, movie[i]))
                await h.transfer(hub, client, peer, h.HOST, [(packet, wire.report(meta), i + 2)])

            await part(0)
            capture = server._motion.capture
            clocks = capture.first, capture.last, capture.window.deadline
            await wire.send(peer, wire.native.QUERY, wire.request(requestTime=now), sequence=12)
            await wire.barrier(peer)
            async with connection(hub, client):
                pass
            while not hub.native_request_counts(h.SERIAL).get("http_empty"):
                await asyncio.sleep(0.005)
            assert (capture.first, capture.last, capture.window.deadline) == clocks
            await part(1)
            assert (await clips.get()).info.parts == 2
            assert hub.native_request_counts(h.SERIAL) == {
                "grant_new": 1,
                "repeat_current": 1,
                "http_empty": 1,
            }
            assert not hub.native_window_refusal_counts(h.SERIAL)
            assert not hub.native_header_timeout_counts(h.SERIAL)

    asyncio.run(run())


@pytest.mark.parametrize("missing", [False, True])
def test_idle_https_after_success_does_not_decide_capture_outcome(
    cameras, contexts, movie, monkeypatch, missing
):
    client, tls = contexts
    monkeypatch.setattr(receiver, "_IDLE_SECONDS", 0.35)

    async def run():
        enrolled, (clips, _) = h.collect(cameras)
        errors: list[str] = []
        enrolled[0] = replace(
            enrolled[0], motion=replace(enrolled[0].motion, idle_seconds=10, on_error=errors.append)
        )
        hub = h.hub_for(tls, enrolled)
        async with h.running(hub) as (peer, _):
            server = hub._cameras[h.SERIAL]
            parts = await h.offer(peer, h.SERIAL, movie)
            async with connection(hub, client) as (reader, writer):
                for packet, report, seq in parts:
                    writer.write(packet)
                    await writer.drain()
                    assert (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200 ")
                    if not missing or seq != parts[-1][2]:
                        await wire.send(peer, wire.native.REPORT, report, sequence=seq)
                await wire.barrier(peer)
                assert (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 400 ")
            assert hub.native_header_timeout_counts(h.SERIAL) == {"reuse_empty": 1}
            assert hub.native_failure_counts(h.SERIAL) == {"http": 1}
            assert not hub.native_window_refusal_counts(h.SERIAL)
            status = hub.native_upload_status(h.SERIAL)
            assert status.uploaded_parts == 2 and status.confirmed_parts == (1 if missing else 2)
            cutoff(server._motion.capture, 59 if missing else 55)
            await drained(server)
            if missing:
                assert errors == ["incomplete"] and clips.empty()
                assert hub.native_failure_counts(h.SERIAL) == {"http": 1, "incomplete": 1}
                assert not list(enrolled[0].motion.directory.glob("*.mp4"))
            else:
                assert not errors and (await clips.get()).info.parts == 2
                assert hub.native_failure_counts(h.SERIAL) == {"http": 1}

    asyncio.run(run())


def test_window_refusal_saturates(contexts):
    _, tls = contexts
    server = wire.server_for(tls)
    server._window_refusals["no_link"] = 2**31 - 1
    server._record_window_refusal()
    assert server.native_window_refusal_counts() == {"no_link": 2**31 - 1}
