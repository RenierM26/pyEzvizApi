"""Why a camera's automatic set failed before decoding, without keeping its media."""

# ruff: noqa: SLF001 -- drive real timer callbacks and inspect cleanup.
from __future__ import annotations

import asyncio
from dataclasses import FrozenInstanceError, replace
import sys

import pytest

from pyezvizapi import selfhosted
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire, test_native_hub as h, test_native_motion as motion
from .test_native_hub import cameras as cameras  # noqa: PLC0414
from .test_native_motion import folder as folder  # noqa: PLC0414
from .test_native_motion_drain import connection, cutoff

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


@pytest.mark.parametrize(
    ("code", "part"),
    [("first_slot", 1), ("slot_gap", 2), ("start_label", 2), ("end_label", 1)],
)
@pytest.mark.parametrize("retain", [False, True])
def test_first_continuity_failure_by_received_part(cameras, contexts, movie, code, part, retain):
    client, tls = contexts

    async def run():
        hub: selfhosted.NativeRecordingHub
        observed = []
        enrolled, (clips, other) = h.collect(cameras)
        enrolled[0] = replace(
            enrolled[0],
            motion=replace(
                enrolled[0].motion,
                retain_media=retain,
                idle_seconds=1,
                on_error=lambda reason: observed.append((reason, hub.native_set_failure(h.SERIAL))),
            ),
        )
        hub = h.hub_for(tls, enrolled)
        async with h.running(hub) as (a, b):
            server = hub._cameras[h.SERIAL]
            assert hub.native_set_failure(h.SERIAL) is None
            grant, first = await wire.offer(hub, a)
            offsets = {"first_slot": (1, 2), "slot_gap": (0, 2)}.get(code, (0, 1))
            # Arrival order must not be used as the part position.
            for i in (1, 0):
                blob, k = movie[i], offsets[i]
                meta = wire.metadata(server._window, first + k, blob)
                if code == "start_label" and i == 1:
                    meta["begintime"] += 1000
                if code == "end_label" and i == 0:
                    meta["endtime"] -= 1000
                token = grant["uploadVideoUrlInfos"][k]["fields"]["ticket"]
                packet = wire.http(wire.form(token, meta, blob))
                await h.transfer(hub, client, a, h.HOST, [(packet, wire.report(meta), 2 + i)])
            assert server._motion is not None and server._motion.capture is not None
            cutoff(server._motion.capture)
            await motion.drained(server)
            assert clips.empty() and hub.native_failure_counts(h.SERIAL) == {"continuity": 1}
            detail = selfhosted.NativeSetFailure(code, 7, 2, 2, 0, 0, part)
            assert observed == [("rejected", detail)]
            assert hub.native_set_failure(h.SERIAL) == detail
            assert hub.native_set_failure(h.SECOND) is None
            assert not hub.native_timeline_failure(h.SERIAL)
            assert not hub.native_conversion_failure(h.SERIAL)
            with pytest.raises(FrozenInstanceError):
                setattr(detail, "part", 9)  # noqa: B010
            assert not list(enrolled[0].motion.directory.rglob("*.mp4"))
            await h.transfer(hub, client, b, h.PEER, await h.offer(b, h.SECOND, movie))
            assert (await other.get()).info.parts == 2
            assert hub.native_set_failure(h.SERIAL) == detail
            await h.transfer(hub, client, a, h.HOST, await h.offer(a, h.SERIAL, movie, seq=50))
            assert server._motion is not None and server._motion.capture is not None
            cutoff(server._motion.capture)
            assert (await clips.get()).info.parts == 2
            assert hub.native_set_failure(h.SERIAL) is None

    asyncio.run(run())


@pytest.mark.parametrize(
    ("case", "code", "counts"),
    [
        ("none", "insufficient_parts", (0, 0, 0, 0)),
        ("single", "insufficient_parts", (1, 1, 0, 0)),
        ("receipt", "drain_expired", (2, 1, 0, 0)),
        ("body", "drain_expired", (1, 1, 1, 0)),
        ("abort", "upload_failed", (1, 1, 1, 0)),
        ("late", "drain_expired", (2, 2, 0, 0)),
    ],
)
def test_snapshot_precedes_teardown(folder, contexts, movie, case, code, counts):
    client, tls = contexts

    async def run():
        errors = []
        server: selfhosted.NativeRecordingServer
        clips: list[selfhosted.NativeMotionClip] = []
        settings = motion.config(
            folder,
            trigger="native_request",
            idle_seconds=2,
            on_error=lambda reason: errors.append((reason, server.native_set_failure())),
            on_clip=clips.append,
        )
        async with motion.running(tls, settings) as (server, peer):
            files = set(folder.iterdir())
            pair = await h.offer(peer, h.SERIAL, movie)
            assert server._motion is not None
            capture = server._motion.capture
            assert capture is not None
            if case != "none":
                await h.transfer(server, client, peer, h.HOST, pair[:1])
            body = pair[1][0]
            if case in ("body", "abort"):
                async with connection(server, client) as (_, writer):
                    writer.write(body[:-8])
                    await writer.drain()
                    while not capture.window.incoming:
                        await asyncio.sleep(0.005)
                    if case == "body":
                        cutoff(capture)
                        assert not errors
                        cutoff(capture, 59)
            elif case == "receipt":
                assert (await wire.post(server, client, body)).startswith(b"HTTP/1.1 200 ")
                cutoff(capture)
                assert not errors
                cutoff(capture, 59)
            elif case == "late":
                await h.transfer(server, client, peer, h.HOST, pair[1:])
                cutoff(capture, 59)
            else:
                cutoff(capture)
            await motion.drained(server)
            while server._http_writers:
                await asyncio.sleep(0.005)
            assert not clips and server.native_failure_counts()["incomplete"] == 1
            assert errors == [("incomplete", selfhosted.NativeSetFailure(code, 7, *counts))]
            assert server.native_set_failure() == errors[0][1]
            assert not capture.window.slots and not capture.window.incoming
            assert set(folder.iterdir()) == files
            # A later, unrelated failure must not inherit an old snapshot.
            server._motion.error("stopped")
            assert errors[-1] == ("stopped", None)

    asyncio.run(asyncio.wait_for(run(), 8))


def test_size_refusals_before_ticket_are_not_failed_uploads(cameras, contexts, movie):
    client, tls = contexts

    async def run():
        enrolled, (clips, _) = h.collect(cameras)
        hub = h.hub_for(tls, enrolled)
        async with h.running(hub) as (peer, _):
            pair = await h.offer(peer, h.SERIAL, movie)
            for packet in (
                wire.http(b"x"),
                wire.http(b"x" * 256).replace(b"Length: 256", b"Length: 9999999"),
                wire.http(b"x" * 256).replace(b"Length: 256", b"Length: invalid"),
            ):
                assert (await wire.post(hub, client, packet)).startswith(b"HTTP/1.1 400 ")
            assert hub.native_failure_counts(h.SERIAL) == {"http": 3}
            assert hub.native_request_counts(h.SERIAL) == {
                "grant_new": 1,
                "http_size": 2,
                "http_multipart": 1,
            }
            hub.native_http_size_counts(h.SERIAL).clear()
            assert hub.native_http_size_counts(h.SERIAL) == {"too_large": 1, "too_short": 1}
            assert not hub.native_http_size_counts(h.SECOND)
            assert not hub.native_upload_failure_counts(h.SERIAL)
            await h.transfer(hub, client, peer, h.HOST, pair)
            assert (await clips.get()).info.parts == 2
            assert hub.native_set_failure(h.SERIAL) is None

    asyncio.run(run())


def test_pending_storage_snapshot_survives_release(folder, contexts, movie):
    client, tls = contexts

    async def run():
        errors = []
        server: selfhosted.NativeRecordingServer
        clips: list[selfhosted.NativeMotionClip] = []
        settings = motion.config(
            folder,
            trigger="native_request",
            on_error=lambda reason: errors.append((reason, server.native_set_failure())),
            on_clip=clips.append,
        )
        async with motion.running(tls, settings) as (server, peer):
            initial = set(folder.iterdir())
            pair = await h.offer(peer, h.SERIAL, movie)
            await h.transfer(server, client, peer, h.HOST, pair[:1])
            assert server._motion is not None
            capture = server._motion.capture
            assert capture is not None
            window = capture.window
            async with connection(server, client) as (_, writer):
                async with window.io:
                    writer.write(pair[1][0])
                    await writer.drain()
                    while not window.reserved:
                        await asyncio.sleep(0.005)
                    cutoff(capture)
                    assert not errors and window.reserved == len(movie[1])
                    cutoff(capture, 59)
                await motion.drained(server)
            assert not clips and not window.reserved
            assert errors == [
                (
                    "incomplete",
                    selfhosted.NativeSetFailure("drain_expired", 7, 1, 1, 1, len(movie[1])),
                )
            ]
            assert set(folder.iterdir()) == initial

    asyncio.run(asyncio.wait_for(run(), 8))


def test_manual_size_counters_saturate_without_automatic_detail(folder, contexts):
    client, tls = contexts

    async def run():
        server = wire.server_for(tls)
        peer = await wire.camera_for(server)
        try:
            server.open_native_recording(folder)
            server._http_sizes["too_large"] = 2**31 - 1
            packet = wire.http(b"x" * 256).replace(b"Length: 256", b"Length: 9999999")
            assert (await wire.post(server, client, packet)).startswith(b"HTTP/1.1 400 ")
            assert server.native_http_size_counts() == {"too_large": 2**31 - 1}
            assert server.native_set_failure() is None
        finally:
            await peer.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 8))
