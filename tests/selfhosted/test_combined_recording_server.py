"""Generated JPEG and native A/V on one authenticated connection; no hardware."""

# ruff: noqa: SLF001 -- lifecycle and grant ownership are explicit safety assertions.
from __future__ import annotations

import asyncio
from datetime import timedelta, timezone
import ssl
import sys

import pytest

from pyezvizapi.selfhosted import (
    AlarmPicture,
    AlarmPictureListener,
    DeviceCapability as Cap,
    DeviceCategory,
    DevicePolicy,
    NativeMotionClip,
)
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import (
    _native_peer as wire,
    test_h80x_person_native as video,
    test_h80x_person_pictures as person,
)
from ._ecdh_peer import authenticate, connect
from ._peer import SERIAL, FakePlug
from .test_h80x_full_person_pictures import extra
from .test_h80x_picture_tags import receipt, send_tag

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


def combined(tls, pictures, **changes):
    listener = AlarmPictureListener(
        hostname=person.photo.HOST,
        port=0,
        ssl_context=tls,
        on_picture=pictures.append,
        timezone=timezone(timedelta(hours=2)),
        event_types=frozenset({"person"}),
    )
    options = {
        "policy": DevicePolicy(
            DeviceCategory.CAMERA, {Cap.RECEIVE_NATIVE_RECORDINGS, Cap.RECEIVE_ALARM_PICTURES}
        ),
        "alarm_pictures": listener,
        "image_password": person.photo.PASSWORD,
        **changes,
    }
    server = wire.server_for(tls, **options)
    server._clock = lambda: 1_700_000_000.0
    return server


async def camera_for(server):
    await server.start()
    _picture, lbs, das = server._servers
    server.lbs_port = lbs.sockets[0].getsockname()[1]
    server.das_port = das.sockets[0].getsockname()[1]
    peer = FakePlug(server.lbs_port)
    await authenticate(peer)
    assert await connect(peer) == 0
    return peer


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
@pytest.mark.parametrize(
    "video_first", [False, True, None], ids=["picture-first", "video-first", "interleaved"]
)
def test_confirmed_picture_and_verified_clip_share_one_link(
    tmp_path, contexts, movie, version, video_first
):
    client, tls = contexts
    client.minimum_version = client.maximum_version = version
    tls.minimum_version = tls.maximum_version = version
    pictures: list[AlarmPicture] = []

    async def run():
        clips: asyncio.Queue[NativeMotionClip] = asyncio.Queue()
        connections: list[bool] = []
        config = video.config(tmp_path, on_clip=clips.put_nowait, event_types=frozenset({"person"}))
        server = combined(
            tls,
            pictures,
            motion=config,
            on_connection=lambda _serial, active: connections.append(active),
        )
        peer = await camera_for(server)
        try:
            owner = server._sessions[SERIAL].connection
            assert owner is not None
            port = server._servers[0].sockets[0].getsockname()[1]
            token, reference, file_id = await person.offer(peer)
            assert not pictures
            if video_first is None:
                _, response = await asyncio.gather(
                    video.upload(server, peer, client, movie),
                    person.post(port, client, token, reference, file_id, **extra(reference)),
                )
            else:
                if video_first:
                    await video.upload(server, peer, client, movie)
                response = await person.post(
                    port, client, token, reference, file_id, **extra(reference)
                )
            assert response.startswith(b"HTTP/1.1 200 ")
            assert not pictures
            await send_tag(peer, receipt(reference))
            assert len(pictures) == 1 and pictures[0].jpeg == person.photo.JPEG
            await send_tag(peer, receipt(reference))
            assert len(pictures) == 1
            if video_first is False:
                await video.upload(server, peer, client, movie)
            clip = await clips.get()
            assert clip.event_type == pictures[0].event.event_type == "person"
            assert clip.info.parts == 2 and clip.info.verified_size == (160, 128)
            assert clip.path.stat().st_size == clip.info.mp4_bytes > 0
            assert server._sessions[SERIAL].connection is owner
            assert connections == [True]
            assert not server.state(SERIAL).cloud_recording
            assert server.native_failure_counts() == {}
        finally:
            await peer.close()
            await server.stop()
        assert connections == [True, False]

    asyncio.run(asyncio.wait_for(run(), 15))


@pytest.mark.parametrize(
    "case", ["missing_listener", "missing_password", "ungranted", "ungranted_password", "type"]
)
def test_combined_pictures_require_the_complete_explicit_configuration(contexts, case):
    _, tls = contexts
    changes: dict[str, object] = {}
    if case == "missing_listener":
        changes["alarm_pictures"] = None
    elif case == "missing_password":
        changes["image_password"] = None
    elif case == "ungranted":
        changes["policy"] = wire.RECEIVE
    elif case == "ungranted_password":
        changes.update(policy=wire.RECEIVE, alarm_pictures=None)
    else:
        changes["alarm_pictures"] = object()
    with pytest.raises(ValueError):
        combined(tls, [], **changes)


def test_picture_rejection_does_not_discard_native_capture(tmp_path, contexts, movie):
    client, tls = contexts
    pictures: list[AlarmPicture] = []

    async def run():
        clips: asyncio.Queue[NativeMotionClip] = asyncio.Queue()
        config = video.config(tmp_path, on_clip=clips.put_nowait, event_types=frozenset({"person"}))
        # The independent native key is correct; the image credential is not.
        server = combined(tls, pictures, image_password="wrong-image", motion=config)
        peer = await camera_for(server)
        try:
            port = server._servers[0].sockets[0].getsockname()[1]
            token, reference, file_id = await person.offer(peer)
            assert (
                await person.post(port, client, token, reference, file_id, **extra(reference))
            ).startswith(b"HTTP/1.1 409 ")
            await send_tag(peer, receipt(reference))
            assert not pictures
            await video.upload(server, peer, client, movie)
            assert (await clips.get()).info.verified_size == (160, 128)
            assert not pictures
        finally:
            await peer.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 15))


@pytest.mark.parametrize("action", ["disconnect", "replacement", "stop"])
def test_link_retirement_revokes_both_pending_uploads(tmp_path, contexts, action):
    client, tls = contexts
    pictures: list[AlarmPicture] = []

    async def run():
        server = combined(tls, pictures)
        peer = await camera_for(server)
        try:
            owner = server._sessions[SERIAL].connection
            assert owner is not None
            port = server._servers[0].sockets[0].getsockname()[1]
            token, reference, file_id = await person.offer(peer)
            assert (
                await person.post(port, client, token, reference, file_id, **extra(reference))
            ).startswith(b"HTTP/1.1 200 ")
            parent = tmp_path / "private"
            parent.mkdir(mode=0o700)
            server.open_native_recording(parent)
            await wire.offer(server, peer)
            window = server._window
            assert window is not None and window.slots and owner.upload
            old_ticket = next(iter(window.slots.values())).ticket
            if action == "replacement":
                await authenticate(peer)
                assert await connect(peer) == 0
                await send_tag(peer, receipt(reference))
                assert (
                    await person.post(port, client, token, reference, file_id, **extra(reference))
                ).startswith(b"HTTP/1.1 403 ")
            elif action == "disconnect":
                assert peer.writer and peer.reader
                peer.writer.write(b"\xe0\x00")
                await peer.writer.drain()
                assert not await peer.reader.read(1)
            else:
                await server.stop()
            await server.finish_native_recording()
            assert not owner.upload.active
            assert not server.native_upload_status().active
            assert not pictures and not list(parent.iterdir())
            with pytest.raises(wire.native.Refuse):
                window.lookup(old_ticket)
        finally:
            await peer.close()
            await server.stop()
        assert not server._servers and server._native_listener is None

    asyncio.run(asyncio.wait_for(run(), 12))


@pytest.mark.parametrize("failure", [1, 2, 3, 4])
def test_combined_partial_start_closes_every_open_listener(contexts, monkeypatch, failure):
    _, tls = contexts

    async def run():
        original = asyncio.start_server
        opened = []
        attempts = 0

        async def start(*args, **kwargs):
            nonlocal attempts
            attempts += 1
            if attempts == failure:
                raise OSError("synthetic bind failure")
            listener = await original(*args, **kwargs)
            opened.append(listener)
            return listener

        monkeypatch.setattr(asyncio, "start_server", start)
        server = combined(tls, [])
        try:
            with pytest.raises(OSError, match="synthetic"):
                await server.start()
            assert not server._servers and server._native_listener is None
            assert all(not listener.is_serving() for listener in opened)
        finally:
            await server.stop()

    asyncio.run(run())
