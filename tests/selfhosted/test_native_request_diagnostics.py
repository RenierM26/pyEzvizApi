"""Loopback diagnostics for grant retries and failures before a ticket is read."""

# ruff: noqa: SLF001 -- read internal admission clocks and exercise counter saturation.
from __future__ import annotations

import asyncio
from contextlib import suppress
from dataclasses import replace
import sys
import time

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


@pytest.mark.parametrize(
    ("packet", "code"),
    [
        (wire.http(b"x" * 256).replace(b"POST / ", b"POST /other "), "http_request"),
        (wire.http(b"x" * 256, extra=b"Host: secret.invalid\r\n"), "http_header"),
        (wire.http(b"x" * 256, host=b"secret.invalid"), "http_host"),
        (wire.http(b"x" * 256, extra=b"Expect: 100-continue\r\n"), "http_unsupported"),
        (wire.http(b"x" * 256).replace(b"multipart/", b"other/"), "http_multipart"),
        (wire.http(b"x" * 256).replace(b"Length: 256", b"Length: 9999999"), "http_size"),
        (wire.http(b"x"), "http_size"),
        (b"POST / HTTP/1.1\r\nX: " + b"x" * 8193 + b"\r\n\r\n", "http_header_limit"),
    ],
)
def test_header_refusals_never_use_peer_values(tmp_path, contexts, packet, code):
    client, tls = contexts
    tmp_path.chmod(0o700)

    async def run():
        server = wire.server_for(tls)
        peer = await wire.camera_for(server)
        try:
            server.open_native_recording(tmp_path)
            assert (await wire.post(server, client, packet)).startswith(b"HTTP/1.1 400 ")
            assert server.native_upload_status().received_bytes == 0
            assert server.native_failure_counts() == {"http": 1}
            assert server.native_request_counts() == {code: 1}
        finally:
            await peer.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 10))


async def _connection(server, client):
    return await asyncio.open_connection(
        h.HOST, server.http_port, ssl=client, server_hostname="relay.fixture.invalid"
    )


@pytest.mark.parametrize(("head", "code"), [(b"", "http_empty"), (b"POST ", "http_partial")])
def test_first_connection_eof_is_not_clean_keepalive(tmp_path, contexts, head, code):
    client, tls = contexts
    tmp_path.chmod(0o700)

    async def run():
        server = wire.server_for(tls)
        peer = await wire.camera_for(server)
        try:
            server.open_native_recording(tmp_path)
            _, writer = await _connection(server, client)
            writer.write(head)
            await writer.drain()
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()
            while not server.native_failure_counts():
                await asyncio.sleep(0.01)
            assert server.native_request_counts() == {code: 1}
            assert server.native_failure_counts() == {"http": 1}
        finally:
            await peer.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 10))


def test_no_window_and_stalled_header_remain_separate(tmp_path, contexts, monkeypatch):
    client, tls = contexts
    tmp_path.chmod(0o700)
    monkeypatch.setattr(receiver, "_IDLE_SECONDS", 0.2)

    async def run():
        server = wire.server_for(tls)
        peer = await wire.camera_for(server)
        try:
            refused = await wire.post(server, client, wire.http(wire.BLOB))
            assert refused.startswith(b"HTTP/1.1 400 ")
            server.open_native_recording(tmp_path)
            reader, writer = await _connection(server, client)
            try:
                writer.write(b"POST ")
                await writer.drain()
                assert (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 400 ")
            finally:
                writer.close()
                await writer.wait_closed()
            # Once ticket processing begins, do not double count it as HTTP.
            refused = await wire.post(server, client, wire.http(b"x" * 256))
            assert refused.startswith(b"HTTP/1.1 400 ")
            assert server.native_failure_counts() == {"http": 2, "ticket": 1}
            assert server.native_request_counts() == {"http_window": 1, "http_timeout": 1}
        finally:
            await peer.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 10))


def test_replays_are_not_new_grants_or_consumed_tickets(cameras, contexts, movie):
    client, tls = contexts

    async def run():
        enrolled, (qa, qb) = h.collect(cameras)
        enrolled[0] = replace(enrolled[0], motion=replace(enrolled[0].motion, idle_seconds=0.5))
        hub = h.hub_for(tls, enrolled)
        async with h.running(hub) as (peer, _):
            now = int(time.time() * 1000)
            if now // 5000 % 720 > 713:
                now -= 35000
            grant, bucket = await wire.offer(hub, peer, now=now)
            server = hub._cameras[h.SERIAL]
            capture = server._motion.capture
            tickets = grant["uploadVideoUrlInfos"]

            async def part(index):
                meta = wire.metadata(server._window, bucket + index, movie[index])
                token = tickets[index]["fields"]["ticket"]
                packet = wire.http(wire.form(token, meta, movie[index]))
                await h.transfer(
                    hub, client, peer, h.HOST, [(packet, wire.report(meta), index + 2)]
                )

            await part(0)
            before = capture.first, capture.last, capture._limit
            assert await wire.offer(hub, peer, now=now) == (grant, bucket)
            for seq in (10, 11):
                await wire.send(
                    peer, wire.native.QUERY, wire.request(requestTime=now), sequence=seq
                )
            await wire.barrier(peer)
            bad = wire.http(b"x" * 256, host=b"other.fixture.invalid")
            assert (await wire.post(hub, client, bad)).startswith(b"HTTP/1.1 400 ")
            assert (capture.first, capture.last, capture._limit) == before
            assert hub.native_upload_status(h.SERIAL).confirmed_parts == 1
            assert hub.native_failure_counts(h.SERIAL) == {"repeat_grant": 2, "http": 1}
            expected = {"grant_new": 1, "grant_replay": 1, "repeat_current": 2, "http_host": 1}
            assert hub.native_request_counts(h.SERIAL) == expected
            await part(1)
            assert (await qa.get()).info.parts == 2
            await wire.send(peer, wire.native.QUERY, wire.request(requestTime=now), sequence=12)
            await wire.barrier(peer)
            assert not hub.native_upload_status(h.SERIAL).active
            assert hub.native_failure_counts(h.SERIAL) == {"repeat_grant": 3, "http": 1}
            expected["repeat_previous"] = 1
            hub.native_request_counts(h.SERIAL).clear()
            assert hub.native_request_counts(h.SERIAL) == expected
            assert not hub.native_request_counts(h.SECOND) and qb.empty()
        assert hub.native_request_counts(h.SERIAL) == expected

    asyncio.run(run())


def test_request_details_are_bounded_and_fixed(contexts):
    _, tls = contexts
    server = wire.server_for(tls)
    server._record_request("not a detail")
    server._requests["grant_new"] = 2**31 - 1
    server._record_request("grant_new")
    assert server.native_request_counts() == {"grant_new": 2**31 - 1}


def test_interleaved_partial_header_and_complete_refusal(tmp_path, contexts):
    client, tls = contexts
    tmp_path.chmod(0o700)

    async def run():
        server = wire.server_for(tls)
        peer = await wire.camera_for(server)
        try:
            server.open_native_recording(tmp_path)
            _, writer = await _connection(server, client)
            try:
                writer.write(b"POST / HTTP/1.1\r\n")
                await writer.drain()
                reply = await wire.post(
                    server, client, wire.http(b"x" * 256, host=b"secret.invalid")
                )
                assert reply.startswith(b"HTTP/1.1 400 ")
                assert server.native_request_counts() == {"http_host": 1}
            finally:
                writer.close()
                with suppress(OSError):
                    await writer.wait_closed()
            while server.native_failure_counts().get("http", 0) < 2:
                await asyncio.sleep(0.01)
            assert server.native_request_counts() == {"http_host": 1, "http_partial": 1}
            assert server.native_failure_counts() == {"http": 2}
        finally:
            await peer.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 10))


def test_transport_error_is_not_an_empty_request():
    progress = receiver._RequestProgress(http_step="http_read")
    assert progress.http_failure(ConnectionResetError("private")) == "http_read"
