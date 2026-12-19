"""Person-matched native MP4s from invented requests and generated A/V only."""

# ruff: noqa: SLF001
from __future__ import annotations

import asyncio
import json
import sys
import time

import pytest

from pyezvizapi.selfhosted import NativeMotionClip, NativeMotionConfig, _native_upload as native
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    _KEY,
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire
from ._camera import PICTURE_REQUEST, _send
from ._peer import SERIAL
from .test_camera_events import REQUEST
from .test_h80x_person_events import PERSON_PICTURE, PERSON_UPLOAD
from .test_native_motion import running

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


async def upload(server, peer, client, movie, *, sequence=1, now=None):
    reply, bucket = await wire.offer(
        server,
        peer,
        sequence=sequence,
        now=now,
        requestMode=0,
        feature=0,
        storageMode=1,
        sliceNum=10,
    )
    for i, blob in enumerate(movie):
        meta = wire.metadata(server._window, bucket + i, blob, storagemode=1, crypt=3)
        token = reply["uploadVideoUrlInfos"][i]["fields"]["ticket"]
        assert (
            await wire.post(server, client, wire.http(wire.form(token, meta, blob)))
        ).startswith(b"HTTP/1.1 200 ")
        await wire.send(
            peer, native.REPORT, wire.report(meta, requestMode=0), sequence=sequence + i + 1
        )
    await wire.barrier(peer)


def config(tmp_path, **changes):
    folder = tmp_path / "private"
    folder.mkdir(mode=0o700)
    return NativeMotionConfig(
        directory=folder, media_key=_KEY, idle_seconds=0.05, match_seconds=1, **changes
    )


@pytest.mark.parametrize("early", [False, True])
@pytest.mark.parametrize("picture", [False, True])
def test_person_recording_requires_opt_in_and_keeps_the_event_type(
    tmp_path, contexts, movie, early, picture
):
    client, tls = contexts

    async def run():
        clips: asyncio.Queue[NativeMotionClip] = asyncio.Queue()
        settings = config(tmp_path, event_types=frozenset({"person"}), on_clip=clips.put_nowait)
        async with running(tls, settings) as (server, peer):

            async def person():
                await _send(
                    peer,
                    PICTURE_REQUEST if picture else REQUEST,
                    80,
                    json.dumps(PERSON_PICTURE if picture else PERSON_UPLOAD),
                    1,
                )

            if early:
                await person()
            await upload(server, peer, client, movie)
            if not early:
                await person()
            clip = await clips.get()
            assert clip.event_type == "person"
            assert clip.source == ("picture_request" if picture else "upload_request")
            assert clip.info.verified_size == (160, 128) and clip.info.parts == 2
            assert clip.info.mp4_bytes == clip.path.stat().st_size > 0
            assert server.native_failure_counts() == {}
            assert not server.state(SERIAL).cloud_recording

    asyncio.run(asyncio.wait_for(run(), 12))


@pytest.mark.parametrize("types", [frozenset({"motion"}), frozenset()])
def test_person_never_satisfies_an_unselected_motion_capture(tmp_path, contexts, movie, types):
    client, tls = contexts
    clips: list[NativeMotionClip] = []

    async def run():
        settings = config(tmp_path, event_types=types, on_clip=clips.append)
        async with running(tls, settings) as (server, peer):
            await _send(peer, REQUEST, 80, json.dumps(PERSON_UPLOAD), 1)
            await upload(server, peer, client, movie)
            capture = server._motion.capture
            assert capture and capture.source is None and capture.event_type is None
            capture.cancel()
            capture._due(asyncio.get_running_loop().time())
            while server.native_upload_status().active:
                await asyncio.sleep(0.005)
            assert not clips and not list(settings.directory.glob("*.mp4"))

    asyncio.run(asyncio.wait_for(run(), 12))


def test_distinct_person_events_rearm_without_any_enable(tmp_path, contexts, movie):
    client, tls = contexts

    async def run():
        clips: asyncio.Queue[NativeMotionClip] = asyncio.Queue()
        settings = config(tmp_path, event_types=frozenset({"person"}), on_clip=clips.put_nowait)
        async with running(tls, settings) as (server, peer):
            now = round(time.time() * 1000)
            if now // 5000 % 720 > 710:
                now -= 60000
            paths = []
            for i in range(2):
                await _send(peer, REQUEST, 80 + i, json.dumps(PERSON_UPLOAD), 1)
                await upload(server, peer, client, movie, sequence=1 + i * 10, now=now + i * 5000)
                clip = await clips.get()
                assert clip.event_type == "person" and clip.source == "upload_request"
                paths.append(clip.path)
                assert not server.native_upload_status().active and server._motion.hint is None
            assert paths[0] != paths[1] and all(p.is_file() for p in paths)
            assert server.native_failure_counts() == {}

    asyncio.run(asyncio.wait_for(run(), 12))


def test_request_only_capture_does_not_invent_a_person_match(tmp_path, contexts, movie):
    client, tls = contexts

    async def run():
        clips: asyncio.Queue[NativeMotionClip] = asyncio.Queue()
        settings = config(
            tmp_path,
            trigger="native_request",
            event_types=frozenset({"person"}),
            on_clip=clips.put_nowait,
        )
        async with running(tls, settings) as (server, peer):
            await upload(server, peer, client, movie)
            clip = await clips.get()
            assert clip.event_type is None and clip.source == "native_request"

    asyncio.run(asyncio.wait_for(run(), 12))


@pytest.mark.parametrize(
    "bad", [None, "person", ["person"], {"person"}, frozenset({"other"}), frozenset({True})]
)
def test_native_event_selection_rejects_mutable_or_unknown_values(tmp_path, bad):
    with pytest.raises(ValueError, match="event types"):
        config(tmp_path, event_types=bad)
