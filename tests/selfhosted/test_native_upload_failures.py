"""An admitted part can fail even if no matching camera event arrives."""

# ruff: noqa: SLF001 -- isolate specific deadlines and verify counter saturation.
from __future__ import annotations

import asyncio
from contextlib import suppress
from dataclasses import replace
import json
import sys

import pytest

from pyezvizapi.selfhosted import _native_upload as upload, native_recording as receiver
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire, test_native_hub as h, test_native_motion as motion
from .test_h80x_person_events import PERSON_PICTURE
from .test_native_hub import cameras as cameras  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


async def _socket(client, host):
    return await asyncio.open_connection(
        h.HOST, host.http_port, ssl=client, server_hostname="relay.fixture.invalid"
    )


async def _exercise(client, server, window, packet, reason):
    reader, writer = await _socket(client, server)
    try:
        if reason.startswith("body_") or reason.endswith("_timeout") or reason == "window_changed":
            writer.write(packet[:-10])
        else:
            writer.write(packet)
        await writer.drain()
        if reason in ("body_eof", "window_changed"):
            while not window.incoming:
                await asyncio.sleep(0.001)
            if reason == "body_eof":
                writer.close()
            else:
                window.deadline = window.clock() - 1
                writer.write(packet[-10:])
                await writer.drain()
        if reason != "body_eof":
            assert (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 400 ")
        while not server.native_failure_counts():
            await asyncio.sleep(0.001)
    finally:
        writer.close()
        with suppress(OSError):
            await writer.wait_closed()


@pytest.mark.parametrize(
    "reason",
    [
        "body_eof",
        "body_idle",
        "request_timeout",
        "window_timeout",
        "window_changed",
        "multipart",
        "metadata",
        "inline_header",
        "set_limit",
        "storage",
    ],
)
def test_upload_detail_for_existing_failure(reason, contexts, tmp_path, monkeypatch):
    """Keep the operation counts and HTTP outcomes; emit no request values."""
    client, tls = contexts
    folder = tmp_path / "capture"
    folder.mkdir(mode=0o700)
    monkeypatch.setattr(receiver, "_IDLE_SECONDS", 0.3 if reason == "body_idle" else 5)
    monkeypatch.setattr(receiver, "_REQUEST_SECONDS", 0.4 if reason == "request_timeout" else 6)

    def write_error(*args, **kwargs):
        raise OSError("private storage failure")

    async def run():
        server = wire.server_for(tls)
        peer = await wire.camera_for(server)
        try:
            server.open_native_recording(folder)
            reply, bucket = await wire.offer(server, peer)
            window = server._window
            ticket = reply["uploadVideoUrlInfos"][0]["fields"]["ticket"]
            blob = b"X" * len(wire.BLOB) if reason == "inline_header" else wire.BLOB
            meta = wire.metadata(window, bucket, blob)
            if reason == "metadata":
                meta["tzoffset"] += 1
            if reason == "set_limit":
                window.max_set_bytes = len(blob) - 1
            if reason == "storage":
                monkeypatch.setattr(upload, "exclusive", write_error)
            packet = wire.http(wire.form(ticket, meta, blob))
            if reason == "multipart":
                packet = packet[:-6] + b"broken"
            if reason == "window_timeout":
                window.deadline = window.clock() + 0.4
            await _exercise(client, server, window, packet, reason)
            assert not window.committed and not window.incoming
            assert server.native_failure_counts() == {"upload": 1}
            assert server.native_header_timeout_counts() == {}
            assert server.native_request_counts() == {"grant_new": 1}
            totals = server.native_upload_failure_counts()
            assert totals == {reason: 1}
            totals.clear()
            assert server.native_upload_failure_counts() == {reason: 1}
        finally:
            await peer.close()
            await server.stop()
        assert not list(folder.iterdir())

    asyncio.run(asyncio.wait_for(run(), 8))


def test_earlier_confirmed_part_and_no_hint_do_not_hide_loss(cameras, contexts, movie, monkeypatch):
    client, tls = contexts
    monkeypatch.setattr(receiver, "_IDLE_SECONDS", 0.35)

    async def run():
        errors: list[str] = []
        cs, (left, right) = h.collect(cameras)
        cs[0] = replace(
            cs[0],
            motion=replace(cs[0].motion, trigger="motion", match_seconds=4, on_error=errors.append),
        )
        hub = h.hub_for(tls, cs)
        async with h.running(hub) as (a, b):
            first, second = await h.offer(a, h.SERIAL, movie)
            await h.transfer(hub, client, a, h.HOST, [first])
            assert hub.native_upload_status(h.SERIAL).confirmed_parts == 1
            reader, writer = await _socket(client, hub)
            try:
                writer.write(second[0][:-32])
                await writer.drain()
                await h.transfer(hub, client, b, h.PEER, await h.offer(b, h.SECOND, movie))
                assert not await reader.read()
            finally:
                writer.close()
                with suppress(OSError):
                    await writer.wait_closed()
            assert (await right.get()).info.parts == 2
            assert errors == ["incomplete"] and left.empty()
            assert not list(cs[0].motion.directory.rglob("*.mp4"))
            assert hub.native_failure_counts(h.SERIAL) == {"upload": 1, "incomplete": 1}
            assert hub.native_upload_failure_counts(h.SERIAL) == {"body_idle": 1}
            assert not hub.native_upload_failure_counts(h.SECOND)
            assert not hub.native_failure_counts(h.SECOND)
            await h._send(a, motion.PICTURE_REQUEST, 21, json.dumps(motion.PICTURE_DATA), 1)
            await wire.barrier(a)
            await h.transfer(hub, client, a, h.HOST, await h.offer(a, h.SERIAL, movie, seq=30))
            assert (await left.get()).info.parts == 2
            assert hub.native_upload_failure_counts(h.SERIAL) == {"body_idle": 1}
            assert errors == ["incomplete"]

    asyncio.run(run())


def test_ticket_and_replay_refusals_are_not_body_failures(tmp_path, contexts):
    client, tls = contexts
    tmp_path.chmod(0o700)

    async def run():
        server = wire.server_for(tls)
        peer = await wire.camera_for(server)
        try:
            server.open_native_recording(tmp_path)
            reply, bucket = await wire.offer(server, peer)
            meta = wire.metadata(server._window, bucket)
            ticket = reply["uploadVideoUrlInfos"][0]["fields"]["ticket"]
            other = "A" if ticket[0] != "A" else "B"
            for token, status in ((other + ticket[1:], b"400"), (ticket, b"200"), (ticket, b"400")):
                response = await wire.post(server, client, wire.http(wire.form(token, meta)))
                assert response.startswith(b"HTTP/1.1 " + status)
            assert server.native_failure_counts() == {"ticket": 1, "reused_ticket": 1}
            assert not server.native_upload_failure_counts()
        finally:
            await peer.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 6))


@pytest.mark.parametrize("reason", ["ticket_recheck", "body_read", "storage"])
def test_operation_not_exception_text_controls_counts(reason, tmp_path, contexts, monkeypatch):
    client, tls = contexts
    tmp_path.chmod(0o700)

    async def run():
        server = wire.server_for(tls)
        peer = await wire.camera_for(server)
        try:
            server.open_native_recording(tmp_path)
            reply, bucket = await wire.offer(server, peer)
            window = server._window
            ticket = reply["uploadVideoUrlInfos"][0]["fields"]["ticket"]
            packet = wire.http(wire.form(ticket, wire.metadata(window, bucket)))
            server._upload_failures[reason] = 2**31 - 2
            original = upload.UploadWindow.lookup
            for _ in range(2):
                attempts = 0

                def fail_recheck(self, token):
                    nonlocal attempts
                    attempts += 1
                    if attempts == 2:
                        raise upload.Refuse("unavailable: unknown")
                    return original(self, token)

                async def unreadable(self, size):
                    raise TimeoutError("private read failure")

                def storage_error(*args, **kwargs):
                    raise TimeoutError("private disk timeout")

                with monkeypatch.context() as patch:
                    if reason == "ticket_recheck":
                        patch.setattr(upload.UploadWindow, "lookup", fail_recheck)
                    elif reason == "body_read":
                        patch.setattr(asyncio.StreamReader, "read", unreadable)
                    else:
                        patch.setattr(upload, "exclusive", storage_error)
                    assert (await wire.post(server, client, packet)).startswith(b"HTTP/1.1 400 ")
                assert server.native_upload_failure_counts() == {reason: 2**31 - 1}
            assert server.native_failure_counts() == {"upload": 2}
            assert not window.committed and not window.incoming
        finally:
            await peer.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 8))


@pytest.mark.parametrize("ordinary_motion", [False, True])
def test_no_person_event_does_not_count_as_failed_transfer(
    tmp_path, contexts, movie, ordinary_motion
):
    client, tls = contexts
    tmp_path.chmod(0o700)

    async def run():
        clips: asyncio.Queue = asyncio.Queue()
        errors: list[str] = []
        settings = motion.config(
            tmp_path,
            match_seconds=1,
            event_types=frozenset({"person"}),
            on_clip=clips.put_nowait,
            on_error=errors.append,
        )
        async with motion.running(tls, settings) as (server, peer):
            parts = await h.offer(peer, h.SERIAL, movie)
            if ordinary_motion:
                await h._send(peer, motion.PICTURE_REQUEST, 21, json.dumps(motion.PICTURE_DATA), 1)
                await wire.barrier(peer)
            count = 2 if ordinary_motion else 1
            await h.transfer(server, client, peer, h.HOST, parts[:count])
            assert server.native_upload_status().confirmed_parts == count
            assert server._motion.capture.source is None
            await motion.drained(server)
            assert not errors and clips.empty()
            assert not server.native_failure_counts() and not server.native_upload_failure_counts()
            assert not list(tmp_path.rglob("*.mp4"))
            assert server.state(h.SERIAL).connected
            await h._send(peer, motion.PICTURE_REQUEST, 25, json.dumps(PERSON_PICTURE), 1)
            await wire.barrier(peer)
            await h.transfer(
                server, client, peer, h.HOST, await h.offer(peer, h.SERIAL, movie, seq=30)
            )
            assert (await clips.get()).event_type == "person"
            assert not errors and not server.native_failure_counts()

    asyncio.run(asyncio.wait_for(run(), 10))
