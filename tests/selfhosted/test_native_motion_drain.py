"""A bounded final upload is not permission to start another one."""

# ruff: noqa: SLF001 -- drive the real capture timer at deterministic boundaries.
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, suppress
import json
import sys
import time

import pytest

from pyezvizapi.selfhosted import NativeMotionClip
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire, test_h80x_person_native as person
from ._camera import PICTURE_REQUEST, _send
from .test_h80x_person_events import PERSON_PICTURE
from .test_native_motion import drained, running

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


def cutoff(capture, seconds=55):
    # Advance the capture, not the transport's ticket or request deadlines.
    now = asyncio.get_running_loop().time()
    capture.first, capture.last = now - seconds, now
    capture.cancel()
    capture._due(capture.first + 55)


@asynccontextmanager
async def connection(server, client):
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", server.http_port, ssl=client, server_hostname="relay.fixture.invalid"
    )
    try:
        yield reader, writer
    finally:
        writer.close()
        with suppress(OSError):
            await writer.wait_closed()


async def check_closed(server, peer, reader, writer, now, unused, expiry):
    window = server._window
    # Neither new grants nor unused slots (even on keep-alive) can join the drain.
    await wire.send(peer, wire.native.QUERY, wire.request(requestTime=now + 10000), sequence=4)
    await wire.barrier(peer)
    assert 4 not in window.sequences
    writer.write(unused)
    await writer.drain()
    assert (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 400 ")
    assert window.deadline == expiry and server.native_upload_status().uploaded_parts == 2


async def receive(server, peer, client, movie, mode):
    now = int(time.time() * 1000)
    if now // 5000 % 720 > 710:
        now -= 50000  # Keep the late grant within the same hour.
    await _send(peer, PICTURE_REQUEST, 80, json.dumps(PERSON_PICTURE), 1)
    grant, bucket = await wire.offer(server, peer, now=now)
    window = server._window
    capture = server._motion.capture
    expiry = window.deadline

    def packet(i, blob):
        fields = wire.metadata(window, bucket + i, blob)
        token = grant["uploadVideoUrlInfos"][i]["fields"]["ticket"]
        return wire.http(wire.form(token, fields, blob)), wire.report(fields)

    first, report = packet(0, movie[0])
    assert (await wire.post(server, client, first)).startswith(b"HTTP/1.1 200 ")
    await wire.send(peer, wire.native.REPORT, report, sequence=2)
    await wire.barrier(peer)
    final, receipt = packet(1, movie[1])
    async with connection(server, client) as (reader, writer):
        writer.write(final[:-32])
        await writer.drain()
        while not window.incoming:
            await asyncio.sleep(0.005)
        if mode in ("body", "stalled", "disconnect", "stop"):
            cutoff(capture)
            assert server._window is window and window.incoming == 1
            if mode == "stalled":
                cutoff(capture, 59)
                return
            if mode == "stop":
                await server.stop()
                return
            if mode == "disconnect":
                await peer.close()
                return
        writer.write(final[-32:])
        await writer.drain()
        assert (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200 ")
        if mode != "body":
            cutoff(capture)
        assert server._window is window and not capture.ready()
        assert server.native_upload_status().confirmed_parts == 1
        await check_closed(server, peer, reader, writer, now, packet(2, movie[0])[0], expiry)
        if mode == "missing":
            cutoff(capture, 59)
            return
        if mode == "late":
            # A callback queued behind a late receipt must not let it through.
            capture.first = asyncio.get_running_loop().time() - 59
        await wire.send(peer, wire.native.REPORT, receipt, sequence=3)
        await wire.barrier(peer)
        if mode == "late":
            assert not capture.ready()
            cutoff(capture, 59)


@pytest.mark.parametrize(
    "mode", ["body", "receipt", "missing", "late", "stalled", "disconnect", "stop"]
)
def test_only_admitted_person_uploads_and_matching_receipts_can_drain(
    tmp_path, contexts, movie, mode
):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []

    async def run():
        settings = person.config(
            tmp_path,
            event_types=frozenset({"person"}),
            on_clip=clips.append,
            on_error=errors.append,
        )
        async with running(tls, settings) as (server, peer):
            await receive(server, peer, client, movie, mode)
            await drained(server)
            assert not any(p.is_dir() for p in settings.directory.iterdir())
            if mode not in ("body", "receipt"):
                assert not clips and not list(settings.directory.glob("*.mp4"))
                if mode in ("missing", "late", "stalled"):
                    assert errors == ["incomplete"]
                return
            assert not errors and len(clips) == 1
            assert server.native_failure_counts() == {"query": 1, "ticket": 1}
            assert clips[0].event_type == "person" and clips[0].end_reason == "limit"
            assert clips[0].info.parts == 2 and clips[0].info.video_points == 40
            # Re-arm on the same authenticated link, with fresh evidence and no command.
            await _send(peer, PICTURE_REQUEST, 81, json.dumps(PERSON_PICTURE), 1)
            await person.upload(server, peer, client, movie, sequence=10)
            await drained(server)
            assert not errors and len(clips) == 2 and clips[1].end_reason == "idle"
            assert clips[1].path != clips[0].path

    asyncio.run(asyncio.wait_for(run(), 12))


def test_ticket_must_be_validated_before_cutoff_even_if_timer_is_delayed(tmp_path, contexts, movie):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []

    async def run():
        settings = person.config(
            tmp_path, trigger="native_request", on_clip=clips.append, on_error=errors.append
        )
        async with running(tls, settings) as (server, peer):
            grant, bucket = await wire.offer(server, peer)
            window = server._window
            capture = server._motion.capture
            token = grant["uploadVideoUrlInfos"][0]["fields"]["ticket"]
            data = wire.http(wire.form(token, wire.metadata(window, bucket, movie[0]), movie[0]))
            async with connection(server, client) as (reader, writer):
                cut = data.index(token.encode()) + 5
                writer.write(data[:cut])
                await writer.drain()
                while not server._http_writers:
                    await asyncio.sleep(0.005)
                assert not window.incoming
                capture.cancel()
                capture.first = asyncio.get_running_loop().time() - 55
                writer.write(data[cut:])
                await writer.drain()
                assert (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 400 ")
                assert not window.incoming and not window.committed
                assert server.native_failure_counts() == {"ticket": 1}
                cutoff(capture)
                assert not server.native_upload_status().active
                await drained(server)
                assert not clips and errors == ["incomplete"]

    asyncio.run(asyncio.wait_for(run(), 10))
