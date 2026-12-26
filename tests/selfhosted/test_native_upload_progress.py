"""An authenticated camera may progress for longer than a single idle interval."""

# ruff: noqa: SLF001 -- inspect the test window before it is closed
from __future__ import annotations

import asyncio
from contextlib import suppress
import json
import sys
import time

import pytest

from pyezvizapi.selfhosted import native_recording as receiver
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire, test_h80x_person_native as video
from ._camera import PICTURE_REQUEST, _send
from .test_h80x_person_events import PERSON_PICTURE

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


async def _feed(writer, packet, token, mode):
    if mode == "header":
        writer.write(packet[:8])
    elif mode == "ticket":
        writer.write(packet[: packet.index(token.encode()) + 2])
    else:
        writer.write(packet[:-64])
    await writer.drain()
    if mode == "progress":
        # In production the second upload on a reused TLS socket may
        # take over six seconds, with no remotely comparable idle gap.
        await asyncio.sleep(3.3)
        writer.write(packet[-64:-32])
        await writer.drain()
        await asyncio.sleep(3.3)
        if not writer.is_closing():
            writer.write(packet[-32:])
    if mode == "trickle":
        for i in range(10):
            await asyncio.sleep(0.08)
            if writer.is_closing():
                break
            writer.write(packet[-64 + i : -63 + i])


async def exercise(parent, client, tls, mode):
    parent = parent / "capture"
    parent.mkdir(mode=0o700)
    server = wire.server_for(tls)
    camera = await wire.camera_for(server)
    try:
        server.open_native_recording(parent)
        reply, bucket = await wire.offer(server, camera)
        window = server._window
        assert window is not None
        token = reply["uploadVideoUrlInfos"][0]["fields"]["ticket"]
        packet = wire.http(wire.form(token, wire.metadata(window, bucket)))
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", server.http_port, ssl=client, server_hostname="relay.fixture.invalid"
        )
        try:
            if mode == "expiry":
                window.deadline = window.clock() + 0.25
            await _feed(writer, packet, token, mode)
            reply = await reader.readuntil(b"\r\n\r\n")
            if mode == "progress":
                assert reply.startswith(b"HTTP/1.1 200 ")
                assert window.committed == len(wire.BLOB)
                assert not server.native_failure_counts()
                return
            assert reply.startswith(b"HTTP/1.1 400 ")
            stage = {"header": "http", "ticket": "ticket"}.get(mode, "upload")
            assert server.native_failure_counts() == {stage: 1}
            assert not window.incoming and not window.committed
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()
    finally:
        await camera.close()
        await server.stop()
        assert not list(parent.iterdir())


def test_continuous_transfer_can_outlast_six_seconds(tmp_path, contexts):
    tmp_path.chmod(0o700)
    client, tls = contexts
    asyncio.run(asyncio.wait_for(exercise(tmp_path, client, tls, "progress"), 15))


@pytest.mark.parametrize("mode", ["header", "ticket", "idle", "expiry", "trickle"])
def test_native_reads_remain_bounded(tmp_path, contexts, mode, monkeypatch):
    # Isolate the deadline under test: the other deadline is intentionally
    # longer than the entire test, so expiry by the wrong mechanism fails.
    monkeypatch.setattr(receiver, "_IDLE_SECONDS", 8 if mode in ("expiry", "trickle") else 0.4)
    monkeypatch.setattr(receiver, "_REQUEST_SECONDS", 0.5 if mode == "trickle" else 8)
    tmp_path.chmod(0o700)
    client, tls = contexts
    asyncio.run(asyncio.wait_for(exercise(tmp_path, client, tls, mode), 4))


def test_person_windows_rearm_and_do_not_share_tickets_across_reconnect(tmp_path, contexts, movie):
    client, tls = contexts

    async def run():
        clips: asyncio.Queue = asyncio.Queue()
        settings = video.config(
            tmp_path, event_types=frozenset({"person"}), on_clip=clips.put_nowait
        )
        server = wire.server_for(tls, motion=settings)
        camera = await wire.camera_for(server)
        try:
            start = int(time.time() * 1000)
            if start // 5000 % 720 > 708:
                start -= 60000
            previous = None
            outputs = set()
            for index in range(3):
                if index == 2:
                    await camera.close()
                    camera = wire.FakePlug(server.lbs_port)
                    await wire.authenticate(camera)
                    assert await wire.connect(camera) == 0
                seq = 10 * index + 1
                reply, bucket = await wire.offer(
                    server,
                    camera,
                    now=start + index * 10000,
                    sequence=seq,
                    requestMode=0,
                    feature=0,
                    storageMode=1,
                    sliceNum=10,
                )
                assert server._motion.capture.source is None
                if previous is not None:
                    assert (await wire.post(server, client, previous)).startswith(b"HTTP/1.1 400 ")
                    assert not server._window.committed
                await _send(camera, PICTURE_REQUEST, 80 + index, json.dumps(PERSON_PICTURE), 1)
                for offset, blob in enumerate(movie):
                    meta = wire.metadata(
                        server._window, bucket + offset, blob, storagemode=1, crypt=3
                    )
                    ticket = reply["uploadVideoUrlInfos"][offset]["fields"]["ticket"]
                    previous = wire.http(wire.form(ticket, meta, blob))
                    assert (await wire.post(server, client, previous)).startswith(b"HTTP/1.1 200 ")
                    await wire.send(
                        camera,
                        wire.native.REPORT,
                        wire.report(meta, requestMode=0),
                        sequence=seq + offset + 1,
                    )
                clip = await clips.get()
                assert clip.event_type == "person" and clip.source == "picture_request"
                assert clip.info.parts == 2 and clip.path.is_file()
                outputs.add(clip.path)
                assert clips.empty() and not server.native_upload_status().active
            assert len(outputs) == 3 and server.native_failure_counts() == {"ticket": 2}
        finally:
            await camera.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 20))
