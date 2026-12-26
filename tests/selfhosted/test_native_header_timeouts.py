"""Observe native HTTPS header waits, not request contents. Loopback peers only."""

# ruff: noqa: SLF001 -- exercise bounded diagnostics and unsupported reader state.
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, suppress
from dataclasses import replace
import sys

import pytest

from pyezvizapi.selfhosted import native_recording as receiver
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire, test_native_hub as h
from .test_native_hub import cameras as cameras  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


_BAD_REQUEST = b"HTTP/1.1 400 "
_CLOSE = b"Connection: close"
_KEEP_ALIVE = b"Connection: keep-alive"


@asynccontextmanager
async def _stream(server, client, address=h.HOST):
    reader, writer = await asyncio.open_connection(
        h.HOST,
        server.http_port,
        ssl=client,
        server_hostname="relay.fixture.invalid",
        local_addr=(address, 0),
    )
    try:
        yield reader, writer
    finally:
        writer.close()
        with suppress(OSError):
            await writer.wait_closed()


async def _send(reader, writer, data, expected):
    writer.write(data)
    await writer.drain()
    reply = await reader.readuntil(b"\r\n\r\n")
    assert reply.startswith(expected)
    if expected == _BAD_REQUEST:
        assert _CLOSE in reply
        assert not await reader.read(1)
    else:
        assert _KEEP_ALIVE in reply


@pytest.mark.parametrize(
    ("reused", "pending", "expected"),
    [
        (False, b"", "first_empty"),
        (False, b"P", "first_buffered"),
        (True, b"", "reuse_empty"),
        (True, b"POST / HTTP/1.1\r\nHost: private.invalid\r\n", "reuse_buffered"),
    ],
)
def test_timeout_detail_keeps_original_http_refusal(
    tmp_path, contexts, monkeypatch, reused, pending, expected
):
    client, tls = contexts
    tmp_path.chmod(0o700)
    monkeypatch.setattr(receiver, "_IDLE_SECONDS", 0.25)

    async def run():
        server = wire.server_for(tls)
        peer = await wire.camera_for(server)
        try:
            server.open_native_recording(tmp_path)
            grant, bucket = await wire.offer(server, peer)
            async with _stream(server, client) as (reader, writer):
                if reused:
                    slot = grant["uploadVideoUrlInfos"][0]
                    meta = wire.metadata(server._window, bucket)
                    body = wire.form(slot["fields"]["ticket"], meta)
                    await _send(reader, writer, wire.http(body), b"HTTP/1.1 200 ")
                    await wire.send(peer, wire.native.REPORT, wire.report(meta), sequence=2)
                    await wire.barrier(peer)
                await _send(reader, writer, pending, _BAD_REQUEST)
            status = server.native_upload_status()
            assert status.confirmed_parts == status.uploaded_parts == int(reused)
            assert server.native_failure_counts() == {"http": 1}
            assert server.native_request_counts() == {"grant_new": 1, "http_timeout": 1}
            assert server.native_header_timeout_counts() == {expected: 1}
            server.native_header_timeout_counts().clear()
        finally:
            await peer.close()
            await server.stop()
        assert server.native_header_timeout_counts() == {expected: 1}

    asyncio.run(asyncio.wait_for(run(), 10))


def test_eof_bad_header_and_ticket_timeout_are_not_header_timeouts(tmp_path, contexts, monkeypatch):
    client, tls = contexts
    tmp_path.chmod(0o700)
    monkeypatch.setattr(receiver, "_IDLE_SECONDS", 0.25)

    async def run():
        server = wire.server_for(tls)
        peer = await wire.camera_for(server)
        try:
            server.open_native_recording(tmp_path)
            async with _stream(server, client) as (_, writer):
                writer.write(b"POST /")
                await writer.drain()
            while not server.native_request_counts():
                await asyncio.sleep(0.01)
            bad = wire.http(wire.BLOB, host=b"other.invalid")
            reply = await wire.post(server, client, bad)
            assert reply.startswith(_BAD_REQUEST)
            async with _stream(server, client) as (reader, writer):
                header = wire.http(b"x" * 256).split(b"\r\n\r\n", 1)[0]
                await _send(reader, writer, header + b"\r\n\r\n", _BAD_REQUEST)
            assert server.native_failure_counts() == {"http": 2, "ticket": 1}
            assert server.native_request_counts() == {"http_partial": 1, "http_host": 1}
            assert not server.native_header_timeout_counts()
        finally:
            await peer.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 10))


def test_paired_idle_and_stalled_headers_do_not_prevent_playback(
    cameras, contexts, movie, monkeypatch
):
    client, tls = contexts
    monkeypatch.setattr(receiver, "_IDLE_SECONDS", 0.35)

    async def run():
        enrolled, queues = h.collect(cameras)
        hub = h.hub_for(
            tls, [replace(c, motion=replace(c.motion, idle_seconds=1)) for c in enrolled]
        )

        async def upload(peer, camera, queue, side_connection):
            serial = camera.subserial
            parts = await h.offer(peer, serial, movie)
            async with _stream(hub, client, camera.peer_address) as (reader, writer):
                if side_connection:
                    writer.write(b"POST ")
                    await writer.drain()
                    await h.transfer(hub, client, peer, camera.peer_address, parts)
                else:
                    for packet, report, seq in parts:
                        await _send(reader, writer, packet, b"HTTP/1.1 200 ")
                        await wire.send(peer, wire.native.REPORT, report, sequence=seq)
                    await wire.barrier(peer)
                await _send(reader, writer, b"", _BAD_REQUEST)
            clip = await queue.get()
            assert clip.info.parts == 2 and clip.info.video_points == 40
            assert clip.info.audio_blocks == 55 and clip.path.is_file()
            assert hub.native_request_counts(serial) == {"grant_new": 1, "http_timeout": 1}
            assert hub.native_failure_counts(serial) == {"http": 1}
            assert hub.state(serial).connected

        async with h.running(hub) as (a, b):
            await asyncio.gather(
                upload(a, enrolled[0], queues[0], False), upload(b, enrolled[1], queues[1], True)
            )
            hub.native_header_timeout_counts(h.SERIAL).clear()
        assert hub.native_header_timeout_counts(h.SERIAL) == {"reuse_empty": 1}
        assert hub.native_header_timeout_counts(h.SECOND) == {"first_buffered": 1}

    asyncio.run(run())


def test_clean_close_after_upload_does_not_count_as_timeout(tmp_path, contexts):
    client, tls = contexts
    tmp_path.chmod(0o700)

    async def run():
        server = wire.server_for(tls)
        peer = await wire.camera_for(server)
        try:
            server.open_native_recording(tmp_path)
            grant, bucket = await wire.offer(server, peer)
            slot = grant["uploadVideoUrlInfos"][0]
            meta = wire.metadata(server._window, bucket)
            body = wire.form(slot["fields"]["ticket"], meta)
            async with _stream(server, client) as (reader, writer):
                await _send(reader, writer, wire.http(body), b"HTTP/1.1 200 ")
            while server._http_writers:
                await asyncio.sleep(0.01)
            assert server.native_request_counts() == {"grant_new": 1}
            assert not server.native_failure_counts()
            assert not server.native_header_timeout_counts()
        finally:
            await peer.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 10))


def test_unknown_reader_state_and_saturation(contexts, monkeypatch):
    class OtherReader(asyncio.StreamReader):
        pass

    async def run():
        _, tls = contexts
        server = wire.server_for(tls)
        progress = receiver._RequestProgress()
        reader = asyncio.StreamReader()
        assert progress.header_timeout(reader, reused=False) == "unknown"
        progress.http_step = "http_read"
        assert progress.header_timeout(OtherReader(), reused=True) == "unknown"
        with monkeypatch.context() as patch:
            patch.setattr(reader, "_buffer", object(), raising=False)
            assert progress.header_timeout(reader, reused=False) == "unknown"
        reader.set_exception(ConnectionResetError("not a diagnostic label"))
        server._record_header_timeout(progress, reader, reused=True)
        assert server.native_header_timeout_counts() == {"unknown": 1}
        maximum = 2**31 - 1
        server._header_timeouts["unknown"] = maximum
        server._record_header_timeout(progress, reader, reused=False)
        assert server.native_header_timeout_counts() == {"unknown": maximum}

    asyncio.run(run())
