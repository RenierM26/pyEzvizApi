"""Generated camera, credentials and media only; all sockets stay on loopback."""

# ruff: noqa: SLF001
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import re
import sys
import threading
import time

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.selfhosted import (
    CameraEvent,
    DeviceCapability as Cap,
    DeviceCategory,
    DevicePolicy,
    NativeMotionClip,
    NativeMotionConfig,
    _native_motion as motion,
    _native_upload as native,
)
from pyezvizapi.streaming import native_recording as worker
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    _KEY,
    _movie,
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire
from ._camera import PICTURE_DATA, PICTURE_REQUEST, _send
from ._ecdh_peer import authenticate, connect
from ._native_peer import barrier, form, http, metadata, report, request, send
from ._peer import SERIAL
from .test_camera_events import ALARM, EARLY, EVENT, HINT, REPORT, REQUEST

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


@pytest.fixture
def folder(tmp_path):
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    return directory


def config(folder, **changes):
    settings = dict(directory=folder, media_key=_KEY, idle_seconds=0.05, match_seconds=1)
    settings.update(changes)
    return NativeMotionConfig(**settings)


@asynccontextmanager
async def running(tls, settings, **options):
    server = wire.server_for(tls, motion=settings, **options)
    peer = await wire.camera_for(server)
    try:
        yield server, peer
    finally:
        await peer.close()
        await server.stop()


async def upload(server, peer, client, movie, *, confirm=True):
    reply, bucket = await wire.offer(server, peer)
    for index, part in enumerate(movie):
        slot = reply["uploadVideoUrlInfos"][index]
        window = server._window
        assert window
        meta = metadata(window, bucket + index, part)
        body = form(slot["fields"]["ticket"], meta, part)
        assert (await wire.post(server, client, http(body))).startswith(b"HTTP/1.1 200 ")
        if confirm or index + 1 < len(movie):
            await send(peer, native.REPORT, report(meta), sequence=index + 2)
    await barrier(peer)


async def enable(server, peer):
    await _send(peer, "/1002/10", 80, wire.cloud_report(0, 0), 1, "V2.0.0")
    task = asyncio.create_task(server.set_cloud_recording_all_day(SERIAL, True))
    seq = await wire.recording_command(peer, 1)
    await _send(peer, "/1002/20289", seq, '{"result":0}', 2, "V2.0.0")
    await task
    assert server.state(SERIAL).cloud_recording == {0: False, 1: False}
    await _send(peer, "/1002/10", 81, wire.cloud_report(1, 1), 1, "V2.0.0")
    assert server.state(SERIAL).cloud_recording == {0: True, 1: True}


@pytest.mark.parametrize("picture", [False, True])
@pytest.mark.parametrize("early", [True, False])
def test_one_session_command_motion_and_verified_clip(folder, contexts, movie, early, picture):
    client, tls = contexts
    policy = DevicePolicy(
        DeviceCategory.CAMERA, {Cap.SET_CLOUD_RECORDING_ALL_DAY, Cap.RECEIVE_NATIVE_RECORDINGS}
    )
    events: list[CameraEvent] = []
    updates: list[str] = []
    errors: list[str] = []

    async def run():
        done: asyncio.Queue[NativeMotionClip] = asyncio.Queue()
        settings = config(folder, on_clip=done.put_nowait, on_error=errors.append)
        async with running(
            tls, settings, policy=policy, on_event=events.append, on_update=updates.append
        ) as (server, peer):
            await enable(server, peer)
            assert updates.count(SERIAL) >= 3
            assert not server.native_upload_status().active
            if early:
                await _send(
                    peer,
                    PICTURE_REQUEST if picture else REQUEST,
                    82,
                    json.dumps(PICTURE_DATA if picture else EARLY),
                    1,
                )
                assert not server.native_upload_status().active
            await upload(server, peer, client, movie)
            if not early:
                await _send(
                    peer,
                    PICTURE_REQUEST if picture else REPORT,
                    83,
                    json.dumps(PICTURE_DATA if picture else ALARM),
                    1,
                )
            clip = await done.get()
            assert events == (
                [CameraEvent(SERIAL, 1, "motion", "picture_request")]
                if picture
                else [HINT if early else EVENT]
            )
            assert server.native_failure_counts() == {}
            assert clip.end_reason == "idle"
            assert clip.source == events[0].source
            assert clip.info.verified_size == (160, 128)
            assert (clip.info.video_points, clip.info.audio_blocks) == (40, 55)
            assert clip.info.audio_gaps_seconds == (0.32,)
            assert clip.path.stat().st_size == clip.info.mp4_bytes > 0
            assert clip.path.stat().st_mode & 0o777 == 0o600
            assert clip.requested_at.strftime("%Y%m%dT%H%M%SZ") in clip.path.name
            assert not server.native_upload_status().active
            assert not errors and not any(p.is_dir() for p in folder.iterdir())
            assert str(folder) not in repr(clip) and SERIAL not in clip.path.name
            with pytest.raises(ValueError, match="Automatic"):
                server.open_native_recording(folder)
            with pytest.raises(ValueError, match="Automatic"):
                await server.finish_native_recording(retain=True)

    asyncio.run(asyncio.wait_for(run(), 12))


@pytest.mark.parametrize("picture", [False, True])
@pytest.mark.parametrize("orders", [(True, True), (True, False), (False, True), (False, False)])
def test_distinct_motion_events_rearm_without_commands(
    folder, contexts, movie, monkeypatch, picture, orders
):
    client, tls = contexts
    events: list[CameraEvent] = []
    errors: list[str] = []
    queries: list[dict] = []
    make = wire.request

    def remember(**fields):
        queries.append(make(**fields))
        return queries[-1]

    monkeypatch.setattr(wire, "request", remember)
    topic = PICTURE_REQUEST if picture else REQUEST
    payload = json.dumps(PICTURE_DATA if picture else EARLY)

    async def scenario():
        done: asyncio.Queue[NativeMotionClip] = asyncio.Queue()
        settings = config(folder, on_clip=done.put_nowait, on_error=errors.append)
        async with running(tls, settings, on_event=events.append) as (server, peer):
            with pytest.raises(ValueError, match="set_cloud_recording"):
                await server.set_cloud_recording_all_day(SERIAL, True)
            clips: list[NativeMotionClip] = []
            for number, early in enumerate(orders):
                if number:
                    # Same sequence and body cannot supply another motion hint.
                    await _send(peer, topic, 82, payload, 1)
                    assert len(events) == 1 and server._motion.hint is None
                    # A report is independent of commands and motion observations.
                    await _send(peer, "/1002/10", 90, wire.cloud_report(0, 1), 1, "V2.0.0")
                    assert server.state(SERIAL).cloud_recording == {0: False, 1: True}
                if early:
                    await _send(peer, topic, 82 + number, payload, 1)
                if number:
                    # A refused old grant must not consume the new valid hint.
                    for sequence in (1, 33):
                        await send(peer, native.QUERY, queries[0], sequence=sequence)
                        await barrier(peer)
                        assert not server.native_upload_status().active
                    assert server.native_failure_counts() == {"repeat_grant": 2}
                await upload(server, peer, client, movie)
                if not early:
                    await _send(peer, topic, 82 + number, payload, 1)
                clip = await done.get()
                await drained(server)
                clips.append(clip)
                expected = "picture_request" if picture else "upload_request"
                assert clip.source == expected and clip.end_reason == "idle"
                assert clip.info.verified_size == (160, 128)
                assert (clip.info.video_points, clip.info.audio_blocks) == (40, 55)
                assert clip.info.audio_gaps_seconds == (0.32,)
                assert len(events) == number + 1 and done.empty()
                assert server.state(SERIAL).cloud_recording == (
                    {0: False, 1: True} if number else {}
                )
                assert server._motion.hint is None and not server.native_upload_status().active
            assert not errors and clips[0].path != clips[1].path
            assert all(clip.path.is_file() for clip in clips)
            assert not any(path.is_dir() for path in folder.iterdir())

    asyncio.run(asyncio.wait_for(scenario(), 15))


@pytest.mark.parametrize("picture", [False, True])
@pytest.mark.parametrize("case", ["unmatched", "unconfirmed"])
def test_motion_rearms_after_discard_without_reusing_hint(folder, contexts, movie, picture, case):
    client, tls = contexts
    events: list[CameraEvent] = []
    errors: list[str] = []
    topic = PICTURE_REQUEST if picture else REQUEST
    payload = json.dumps(PICTURE_DATA if picture else EARLY)

    async def scenario():
        done: asyncio.Queue[NativeMotionClip] = asyncio.Queue()
        settings = config(folder, on_clip=done.put_nowait, on_error=errors.append, match_seconds=10)
        async with running(tls, settings, on_event=events.append) as (server, peer):
            if case == "unconfirmed":
                await _send(peer, topic, 82, payload, 1)
            await upload(server, peer, client, movie, confirm=case != "unconfirmed")
            capture = server._motion.capture
            assert capture is not None and not capture.ready()
            capture.cancel()
            # Exercise the discard decision without racing a shortened limit.
            capture._due(asyncio.get_running_loop().time())
            await drained(server)
            assert done.empty() and not list(folder.glob("*.mp4"))
            assert errors == (["incomplete"] if case == "unconfirmed" else [])
            if case == "unconfirmed":
                await _send(peer, topic, 82, payload, 1)
                assert len(events) == 1
            assert server._motion.hint is None and not server._motion.failed
            await _send(peer, topic, 83, payload, 1)
            await upload(server, peer, client, movie)
            clip = await done.get()
            await drained(server)
            assert clip.source == ("picture_request" if picture else "upload_request")
            assert clip.end_reason == "idle"
            assert (clip.info.video_points, clip.info.audio_blocks) == (40, 55)
            assert clip.path.is_file() and done.empty()
            assert not server.state(SERIAL).cloud_recording
            assert not any(path.is_dir() for path in folder.iterdir())
            assert errors == (["incomplete"] if case == "unconfirmed" else [])

    asyncio.run(asyncio.wait_for(scenario(), 15))


def test_native_request_only_rearms_and_prunes_only_own_clips(folder, contexts, movie):
    client, tls = contexts
    unrelated = folder / "other.mp4"
    first_payload, second_payload = b"not owned", b"LAN recording"
    unrelated.write_bytes(first_payload)
    lan = folder / ("ezviz-" + "0" * 32 + "-" + "0" * 16 + "-" + "0" * 32 + ".mp4")
    lan.write_bytes(second_payload)

    async def run():
        done: asyncio.Queue[NativeMotionClip] = asyncio.Queue()
        settings = config(folder, trigger="native_request", keep=1, on_clip=done.put_nowait)
        async with running(tls, settings) as (server, peer):
            with pytest.raises(ValueError, match="set_cloud_recording"):
                await server.set_cloud_recording_all_day(SERIAL, True)
            await upload(server, peer, client, movie)
            first = await done.get()
            assert first.source == "native_request"
            os.utime(first.path, (2_000_000_000, 2_000_000_000))
            await upload(server, peer, client, movie)
            second = await done.get()
            assert second.path.exists() and not first.path.exists()
            assert first.path.name < second.path.name
        async with running(tls, settings) as (server, peer):
            # Neither a link to another file nor a link to a clip is managed.
            fake = re.sub(r"[0-9a-f]{32}\.mp4$", "0" * 32 + ".mp4", second.path.name)
            (folder / fake).symlink_to(unrelated)
            await upload(server, peer, client, movie)
            third = await done.get()
            assert third.path.exists() and not second.path.exists()
            assert (folder / fake).is_symlink()
            assert not any(p.is_dir() for p in folder.iterdir())
        assert unrelated.read_bytes() == first_payload and lan.read_bytes() == second_payload

    asyncio.run(asyncio.wait_for(run(), 15))


def test_two_grants_finish_at_limit_without_waiting_for_idle(folder, contexts, media_support):
    """An unused ticket is not a missing confirmation. Keep the verified segment."""
    client, tls = contexts
    movie = _movie(part_count=12)
    done: list[NativeMotionClip] = []
    errors: list[str] = []

    async def run():
        settings = config(
            folder,
            trigger="native_request",
            idle_seconds=10,
            on_clip=done.append,
            on_error=errors.append,
        )
        async with running(tls, settings) as (server, peer):
            first = int(time.time()) // 5
            if first % 720 > 707:
                first -= 13  # Do not cross an hour in either grant.
            for seq, offset, start, end in [(1, 0, 0, 7), (20, 6, 7, 12)]:
                # The second request overlaps one confirmed slot.
                reply, _ = await wire.offer(server, peer, now=(first + offset) * 5000, sequence=seq)
                for i, blob in enumerate(movie[start:end]):
                    slot = reply["uploadVideoUrlInfos"][i]
                    bucket = first + start + i
                    assert slot["index"] == bucket % 720
                    meta = metadata(server._window, bucket, blob)
                    data = form(slot["fields"]["ticket"], meta, blob)
                    assert (await wire.post(server, client, http(data))).startswith(
                        b"HTTP/1.1 200 "
                    )
                    await send(peer, native.REPORT, report(meta), sequence=seq + i + 1)
                await barrier(peer)
            status = server.native_upload_status()
            assert status.uploaded_parts == status.confirmed_parts == 12
            assert len(server._window.slots) == 14  # 13 data slots plus one header.
            capture = server._motion.capture
            now = asyncio.get_running_loop().time()
            # Simulate activity five seconds before the 55-second hard boundary.
            capture.first, capture.last = now - 55, now - 5
            capture.schedule()
            await drained(server)
            assert not errors and len(done) == 1
            clip = done[0]
            assert clip.end_reason == "limit" and clip.source == "native_request"
            assert (clip.info.parts, clip.info.video_points, clip.info.audio_blocks) == (
                12,
                540,
                834,
            )
            assert clip.info.verified_size == (160, 128)
            assert clip.path.stat().st_size == clip.info.mp4_bytes > 0
            assert not any(path.is_dir() for path in folder.iterdir())
            assert server.native_upload_status().refused_requests == 0

    asyncio.run(asyncio.wait_for(run(), 15))


async def drained(server):
    while server.native_upload_status().active or (server._cleanup and not server._cleanup.done()):
        await asyncio.sleep(0.005)


@pytest.mark.parametrize("case", ["unconfirmed", "incoming", "reserved", "gap", "no_motion"])
def test_limit_does_not_rescue_ineligible_sets(folder, contexts, movie, case):
    client, tls = contexts
    done: list[NativeMotionClip] = []
    errors: list[str] = []

    async def run():
        settings = config(
            folder,
            trigger="motion" if case == "no_motion" else "native_request",
            retain_media=case != "gap",
            on_clip=done.append,
            on_error=errors.append,
            idle_seconds=10,
            match_seconds=30,
        )
        async with running(tls, settings) as (server, peer):
            await upload(server, peer, client, movie, confirm=case != "unconfirmed")
            capture = server._motion.capture
            window = capture.window
            if case in ("incoming", "reserved"):
                setattr(window, case, 1)
            if case == "gap":
                first = next(slot for slot in window.slots.values() if slot.meta)
                first.meta["endtime"] -= 1000
            now = asyncio.get_running_loop().time()
            capture.first, capture.last = now - 55, now - 5
            capture.schedule()
            if case in ("incoming", "reserved"):
                # Resolve the outstanding I/O after the decision but before
                # the background cleanup task runs. A busy set stays ineligible.
                deadline = capture.timer.when()
                capture.cancel()
                capture._due(deadline)
                setattr(window, case, 0)
            await drained(server)
            assert not done and not any(p.is_dir() or p.suffix == ".mp4" for p in folder.iterdir())
            if case == "no_motion":
                assert not errors and server.native_failure_counts() == {}
            else:
                assert errors == (["rejected"] if case == "gap" else ["incomplete"])
                stage = "continuity" if case == "gap" else "incomplete"
                assert server.native_failure_counts() == {stage: 1}

    asyncio.run(asyncio.wait_for(run(), 10))


@pytest.mark.parametrize("picture", [False, True])
@pytest.mark.parametrize("case", ["absent", "other_channel", "old", "replacement", "used"])
def test_motion_must_be_recent_on_same_link(folder, contexts, movie, case, picture):
    client, tls = contexts
    done: list[NativeMotionClip] = []
    errors: list[str] = []

    async def run():
        settings = config(folder, on_clip=done.append, on_error=errors.append, match_seconds=0.4)
        async with running(tls, settings) as (server, peer):
            if case != "absent":
                data = PICTURE_DATA if picture else EARLY
                await _send(
                    peer,
                    PICTURE_REQUEST if picture else REQUEST,
                    17,
                    json.dumps(data | {"channel": 2} if case == "other_channel" else data),
                    1,
                )
            if case == "old":
                server._motion.hint = (
                    asyncio.get_running_loop().time() - 2,
                    "picture_request" if picture else "upload_request",
                )
            if case == "replacement":
                await authenticate(peer)
                assert await connect(peer) == 0
            if case == "used":
                await upload(server, peer, client, movie)
                await drained(server)
                assert len(done) == 1
                done.clear()
                # Duplicate provisional event cannot qualify the next set.
                await _send(
                    peer,
                    PICTURE_REQUEST if picture else REQUEST,
                    17,
                    json.dumps(PICTURE_DATA if picture else EARLY),
                    1,
                )
            before = set(folder.iterdir())
            await upload(server, peer, client, movie)
            await drained(server)
            assert set(folder.iterdir()) == before and not done and not errors

    asyncio.run(asyncio.wait_for(run(), 12))


@pytest.mark.parametrize("picture", [False, True])
@pytest.mark.parametrize(
    "case", ["one_part", "missing_confirm", "gap", "busy", "stop", "disconnect", "replacement"]
)
def test_partial_sets_never_publish(folder, contexts, movie, case, monkeypatch, picture):
    client, tls = contexts
    done: list[NativeMotionClip] = []
    errors: list[str] = []

    async def run():
        settings = config(
            folder,
            on_clip=done.append,
            on_error=errors.append,
            trigger="motion" if picture else "native_request",
            idle_seconds=0.2,
        )
        monkeypatch.setattr(motion, "_LIMIT", 0.5)
        async with running(tls, settings) as (server, peer):
            if picture:
                await _send(peer, PICTURE_REQUEST, 17, json.dumps(PICTURE_DATA), 1)
            await upload(
                server,
                peer,
                client,
                movie[:1] if case == "one_part" else movie,
                confirm=case != "missing_confirm",
            )
            window = server._window
            assert window
            if case == "gap":
                first = next(slot for slot in window.slots.values() if slot.meta)
                first.meta["endtime"] -= 1000
            elif case == "busy":
                window.incoming = 1
            elif case == "disconnect":
                await peer.close()
            elif case == "replacement":
                await authenticate(peer)
                assert await connect(peer) == 0
            elif case == "stop":
                await server.stop()
            await drained(server)
            if case in ("one_part", "missing_confirm", "busy"):
                assert errors == ["incomplete"]
            elif case == "gap":
                assert errors == ["rejected"]
            assert not done and not any(p.is_dir() or p.suffix == ".mp4" for p in folder.iterdir())

    asyncio.run(asyncio.wait_for(run(), 10))


@pytest.mark.parametrize(
    ("stage", "operation"),
    [
        ("seal", "_prepare"),
        ("manifest", "read_parts"),
        ("timeline", "timeline"),
        ("decrypt", "clear_stream"),
        ("remux", "remux"),
        ("decode", "verify"),
    ],
)
def test_fixed_failure_stage_is_visible_inside_callback(
    folder, contexts, movie, monkeypatch, caplog, stage, operation
):
    client, tls = contexts
    done: list[NativeMotionClip] = []
    errors: list[tuple[str, dict[str, int]]] = []

    def fail(*_args):
        error = native.Refuse if stage == "seal" else PyEzvizError
        raise error("private failure details")

    target = (
        native.UploadWindow if stage == "seal" else worker if stage == "manifest" else worker.av
    )
    monkeypatch.setattr(target, operation, fail)

    async def run():
        def on_error(reason):
            errors.append((reason, server.native_failure_counts()))

        settings = config(folder, trigger="native_request", on_clip=done.append, on_error=on_error)
        async with running(tls, settings) as (server, peer):
            await upload(server, peer, client, movie)
            await drained(server)
        assert errors == [("rejected", {stage: 1})]
        assert not done and not any(p.is_dir() or p.suffix == ".mp4" for p in folder.iterdir())
        assert "private failure details" not in caplog.text

    asyncio.run(asyncio.wait_for(run(), 10))


def test_repeated_grant_is_not_a_ticket_or_media_failure(folder, contexts, media_support):
    _, tls = contexts

    async def run():
        settings = config(folder, trigger="native_request")
        async with running(tls, settings) as (server, peer):
            now = int(time.time() * 1000)
            await wire.offer(server, peer, now=now)
            await send(peer, native.QUERY, request(requestTime=now), sequence=2)
            await barrier(peer)
            assert server.native_failure_counts() == {"repeat_grant": 1}
            assert server.native_upload_status().refused_requests == 1
            assert server.native_upload_status().active

    asyncio.run(asyncio.wait_for(run(), 10))


def test_wrong_key_does_not_publish_or_prune(folder, contexts, movie, caplog):
    client, tls = contexts
    done: list[NativeMotionClip] = []
    errors: list[str] = []

    async def run():
        settings = config(folder, trigger="native_request", keep=1, on_clip=done.append)
        async with running(tls, settings) as (server, peer):
            await upload(server, peer, client, movie)
            await drained(server)
            assert len(done) == 1
        before = set(folder.iterdir())

        def failure(reason):
            errors.append(reason)
            raise ValueError("private callback details")

        bad = config(
            folder,
            media_key="wrong synthetic input",
            trigger="native_request",
            keep=1,
            on_clip=done.append,
            on_error=failure,
        )
        assert "synthetic" not in repr(bad) and str(folder) not in repr(bad)
        async with running(tls, bad) as (server, peer):
            await upload(server, peer, client, movie)
            await drained(server)
        assert errors == ["rejected"] and len(done) == 1 and set(folder.iterdir()) == before
        assert (
            "private callback details" not in caplog.text and "wrong synthetic" not in caplog.text
        )

    asyncio.run(asyncio.wait_for(run(), 12))


@pytest.mark.parametrize("wrong", [True, False])
def test_diagnostic_survives_conversion_and_can_be_replayed(folder, contexts, movie, wrong):
    client, tls = contexts
    destination = folder / "diagnostic-media"
    errors: list[str] = []
    done: list[NativeMotionClip] = []
    settings = config(
        folder,
        retain_media=True,
        keep=1,
        trigger="native_request",
        media_key="wrong synthetic input" if wrong else _KEY,
        on_clip=done.append,
        on_error=errors.append,
    )

    async def run():
        async with running(tls, settings) as (server, peer):
            await upload(server, peer, client, movie)
            await drained(server)
            assert errors == (["rejected"] if wrong else [])
            assert len(done) == int(not wrong)
            assert destination.stat().st_mode & 0o777 == 0o700
            before = {p.name: p.stat().st_ino for p in destination.iterdir()}
            assert set(before) == {
                "part-000000000000.bin",
                "part-000000000001.bin",
                "manifest.json",
            }
            assert all(p.stat().st_mode & 0o777 == 0o600 for p in destination.iterdir())
            assert [p.read_bytes() for p in sorted(destination.glob("*.bin"))] == movie
            raw = (destination / "manifest.json").read_text()
            assert SERIAL not in raw and "ticket" not in raw and "wrong synthetic" not in raw
            assert json.loads(raw)["status"] == "matched-objects"
            assert not list(folder.glob(".pending-*"))
            if not wrong:
                await upload(server, peer, client, movie)
                await drained(server)
                assert len(done) == 2 and len(list(folder.glob("*.mp4"))) == 1
                assert {p.name: p.stat().st_ino for p in destination.iterdir()} == before

    asyncio.run(asyncio.wait_for(run(), 12))
    assert worker.record_native_clip(destination, media_key=_KEY).verified_size == (160, 128)
    with pytest.raises(FileExistsError):
        settings.check_environment()
    config(folder).check_environment()


@pytest.mark.parametrize("case", ["gap", "first", "tampered", "expired"])
def test_diagnostic_never_bypasses_validation(folder, contexts, movie, case):
    client, tls = contexts
    errors: list[str] = []
    destination = folder / "diagnostic-media"

    async def run():
        settings = config(
            folder,
            retain_media=True,
            trigger="native_request",
            idle_seconds=1,
            on_error=errors.append,
        )
        async with running(tls, settings) as (server, peer):
            await upload(server, peer, client, movie)
            window = server._window
            first = next(slot for slot in window.slots.values() if slot.meta)
            if case == "gap":
                first.meta["endtime"] -= 1000
            elif case == "first":
                window.slots[first.bucket - 1] = native.Slot(first.bucket - 1)
            elif case == "tampered":
                path = window.private / window.name(first)
                path.write_bytes(bytes(len(path.read_bytes())))
            capture = server._motion.capture
            capture.last -= 2
            capture.schedule()
            if case == "expired":
                prepare = window._prepare

                def expire(*args):
                    result = prepare(*args)
                    window.deadline = window.clock()
                    return result

                window._prepare = expire
            await drained(server)
            assert errors == ["rejected"]
            assert not list(folder.glob("*.mp4")) and not list(folder.glob(".pending-*"))
            if case in ("tampered", "expired"):
                assert server.native_failure_counts() == {"seal": 1}
                assert not destination.exists()
            else:
                assert server.native_failure_counts() == {"continuity": 1}
                assert not (destination / "manifest.json").exists()
                index = json.loads((destination / "diagnostic.json").read_text())
                assert index["status"] == "diagnostic-only" and index["complete_clip"] is False
                assert index["issue"] == ("gap" if case == "gap" else "first slot")
                assert [p.read_bytes() for p in sorted(destination.glob("*.bin"))] == movie
                with pytest.raises(PyEzvizError):
                    worker.inspect_native_recording(destination)

    asyncio.run(asyncio.wait_for(run(), 10))


@pytest.mark.parametrize("failure", ["link", "occupied", "write"])
def test_diagnostic_storage_is_exclusive_and_fails_closed(
    folder, contexts, movie, monkeypatch, failure
):
    client, tls = contexts
    errors: list[str] = []
    destination = folder / "diagnostic-media"
    other = folder / "untouched"
    other.mkdir()
    sentry = other / "keep"
    payload = b"sentinel"
    sentry.write_bytes(payload)
    original = motion.exclusive

    def fail(name, data, **kwargs):
        if name == "manifest.json":
            raise OSError("simulated failure")
        original(name, data, **kwargs)

    async def run():
        settings = config(
            folder, retain_media=True, trigger="native_request", on_error=errors.append
        )
        with pytest.raises(OSError):
            async with running(tls, settings) as (server, peer):
                if failure == "link":
                    destination.symlink_to(other)
                elif failure == "occupied":
                    destination.mkdir()
                else:
                    monkeypatch.setattr(motion, "exclusive", fail)
                await upload(server, peer, client, movie)
                await drained(server)
                assert errors == ["stopped"] and server.native_failure_counts() == {"stopped": 1}
        assert not list(folder.glob("*.mp4")) and not list(folder.glob(".pending-*"))
        assert list(other.iterdir()) == [sentry] and sentry.read_bytes() == payload
        if failure == "write":
            assert not destination.exists()
        elif failure == "link":
            assert destination.is_symlink()
        else:
            assert not list(destination.iterdir())

    asyncio.run(asyncio.wait_for(run(), 10))


@pytest.mark.parametrize("gap", [False, True])
def test_diagnostic_index_uses_relative_slots_not_arrival_order(folder, gap):
    snapshot: dict[str, bytes] = {}

    async def run():
        window = wire.new_window(folder)
        wire.grant(window)
        first = wire.BUCKET
        last = first + (2 if gap else 1)
        await wire.fill(window, last, blob=wire.BLOB + b"last")
        await wire.fill(window, first, sequence=3, blob=wire.BLOB + b"first")
        async with window.sealed(retain=True, save_diagnostic=snapshot.update) as source:
            assert not gap
            handoff = json.loads((source / "manifest.json").read_text())
            assert [item["file"] for item in handoff["objects"]] == [
                f"part-{bucket:012d}.bin" for bucket in (first, last)
            ]
            assert all("end_offset_ms" not in item for item in handoff["objects"])

    # On discontinuity the diagnostic is saved before the normal seal refuses.
    if gap:
        with pytest.raises(native.DiscontinuousSet):
            asyncio.run(run())
    else:
        asyncio.run(run())
    names = ["part-000000000000.bin", f"part-{2 if gap else 1:012d}.bin"]
    index = "diagnostic.json" if gap else "manifest.json"
    assert list(snapshot) == [*names, index]
    assert [snapshot[name] for name in names] == [wire.BLOB + b"first", wire.BLOB + b"last"]
    info = json.loads(snapshot[index])
    assert info["status"] == ("diagnostic-only" if gap else "matched-objects")
    assert [item["file"] for item in info["objects"]] == names
    assert [item["end_offset_ms"] for item in info["objects"]] == [4000, 14000 if gap else 9000]
    assert not list(folder.glob(".pending-*"))


def test_conversion_is_bounded_and_shutdown_drains(folder, contexts, monkeypatch, movie):
    client, tls = contexts
    active, release = threading.Event(), threading.Event()
    convert = motion._verified_mp4
    done: list[NativeMotionClip] = []

    def blocked(*args):
        active.set()
        assert release.wait(5)
        return convert(*args)

    monkeypatch.setattr(motion, "_verified_mp4", blocked)

    async def run():
        settings = config(folder, trigger="native_request", on_clip=done.append)
        async with running(tls, settings) as (server, peer):
            try:
                await upload(server, peer, client, movie)
                assert await asyncio.to_thread(active.wait, 3)
                # The loop is free; no overlapping uploads or unbounded worker queue.
                await send(peer, native.QUERY, request(), sequence=14)
                await barrier(peer)
                assert server.native_upload_status().refused_requests
                shutdown = asyncio.create_task(server.stop())
                await asyncio.sleep(0)
                assert not shutdown.done()
                shutdown.cancel()
                await asyncio.sleep(0)
                assert not shutdown.done()
            finally:
                release.set()
            with pytest.raises(asyncio.CancelledError):
                await shutdown
        assert len(done) == 1 and not any(p.is_dir() for p in folder.iterdir())

    asyncio.run(asyncio.wait_for(run(), 12))


@pytest.mark.parametrize("case", ["directory_swap", "disk_error"])
def test_storage_failures_stop_admission(folder, contexts, movie, monkeypatch, case):
    client, tls = contexts
    done: list[NativeMotionClip] = []
    errors: list[str] = []
    original = motion._verified_mp4
    moved = folder.with_name("moved")

    def swap(*args):
        result = original(*args)
        folder.rename(moved)
        folder.mkdir(mode=0o700)
        return result

    def fail(*args):
        raise OSError("private path")

    if case == "directory_swap":
        monkeypatch.setattr(motion, "_verified_mp4", swap)
    else:
        monkeypatch.setattr(motion, "publish_at", fail)

    async def run():
        settings = config(
            folder, trigger="native_request", on_clip=done.append, on_error=errors.append
        )
        with pytest.raises(OSError):
            async with running(tls, settings) as (server, peer):
                await upload(server, peer, client, movie)
                await drained(server)
                assert errors == ["stopped"] and not done
                assert server.native_failure_counts() == {"stopped": 1}
                await send(peer, native.QUERY, request())
                await barrier(peer)
                assert not server.native_upload_status().active
        assert not list(folder.glob("*.mp4")) and not list(moved.glob("*.mp4"))

    asyncio.run(asyncio.wait_for(run(), 12))


def test_configuration_and_exclusive_ownership(folder, contexts, media_support):
    _, tls = contexts
    for bad in (
        {"directory": Path("relative")},
        {"media_key": ""},
        {"retain_media": 1},
        {"retain_media": "false"},
        {"keep": True},
        {"keep": 0},
        {"trigger": "unknown"},
        {"match_seconds": -1},
        {"idle_seconds": float("nan")},
        {"idle_seconds": 55},
        {"on_clip": 1},
        {"on_error": 2},
    ):
        with pytest.raises(ValueError):
            config(folder, **bad)
    with pytest.raises(ValueError, match="configuration"):
        wire.server_for(tls, motion=True)

    async def run():
        settings = config(folder)
        second = wire.server_for(tls, motion=settings)
        folder.chmod(0o755)
        with pytest.raises(ValueError):
            await second.start()
        folder.chmod(0o700)
        async with running(tls, settings):
            with pytest.raises(BlockingIOError):
                await second.start()
        await second.start()
        await second.stop()

    asyncio.run(asyncio.wait_for(run(), 10))


def test_manual_callbacks_are_forwarded(folder, contexts):
    _, tls = contexts
    events: list[CameraEvent] = []
    updates: list[str] = []

    async def run():
        async with running(tls, None, on_event=events.append, on_update=updates.append) as (
            server,
            peer,
        ):
            await _send(peer, REPORT, 15, json.dumps(ALARM), 1)
            await _send(peer, "/1002/10", 16, wire.cloud_report(1, 1), 1, "V2.0.0")
            assert events == [EVENT] and updates == [SERIAL, SERIAL]
            assert not server.native_upload_status().active and not list(folder.iterdir())

    asyncio.run(asyncio.wait_for(run(), 10))


def test_replayed_or_invalid_grant_cannot_start_a_second_capture(
    folder, contexts, movie, monkeypatch
):
    client, tls = contexts
    done: list[NativeMotionClip] = []
    queries: list[dict] = []
    make = wire.request

    def remember(**fields):
        queries.append(make(**fields))
        return queries[-1]

    monkeypatch.setattr(wire, "request", remember)

    async def run():
        settings = config(folder, on_clip=done.append)
        async with running(tls, settings) as (server, peer):
            await _send(peer, REQUEST, 15, json.dumps(EARLY), 1)
            before = set(folder.iterdir())
            await send(peer, native.QUERY, request(channel=2))
            await barrier(peer)
            assert not server.native_upload_status().active and set(folder.iterdir()) == before
            await upload(server, peer, client, movie)
            await drained(server)
            assert len(done) == 1
            before = set(folder.iterdir())
            for seq in (1, 33):
                await send(peer, native.QUERY, queries[0], sequence=seq)
                await barrier(peer)
                assert not server.native_upload_status().active
            assert set(folder.iterdir()) == before
            await authenticate(peer)
            assert await connect(peer) == 0
            await _send(peer, REQUEST, 15, json.dumps(EARLY), 1)
            await upload(server, peer, client, movie)
            await drained(server)
            assert len(done) == 2

    asyncio.run(asyncio.wait_for(run(), 12))


def test_ticketed_upload_failure_discards_even_a_confirmed_prefix(folder, contexts, movie):
    client, tls = contexts
    errors: list[str] = []
    done: list[NativeMotionClip] = []

    async def run():
        settings = config(
            folder,
            on_clip=done.append,
            on_error=errors.append,
            idle_seconds=2,
            trigger="native_request",
        )
        async with running(tls, settings) as (server, peer):
            await upload(server, peer, client, movie)
            window = server._window
            assert window
            index = min(k for k in window.slots if k >= 0) + len(movie)
            slot = window.slots[index]
            bad = form(slot.ticket, metadata(window, index, crypt=256))
            # A revoked connection may close without a response.
            response = await asyncio.gather(
                wire.post(server, client, http(bad)), return_exceptions=True
            )
            assert isinstance(response[0], (asyncio.IncompleteReadError, ConnectionError)) or (
                isinstance(response[0], bytes) and response[0].startswith(b"HTTP/1.1 400 ")
            )
            await drained(server)
            assert errors == ["incomplete"] and not done
            assert server.native_failure_counts() == {"incomplete": 1, "upload": 1}
            assert not any(p.is_dir() or p.suffix == ".mp4" for p in folder.iterdir())

    asyncio.run(asyncio.wait_for(run(), 10))


def test_check_fails_without_media_support_before_binding(folder, contexts, monkeypatch):
    _, tls = contexts
    monkeypatch.setattr(motion, "find_spec", lambda name: None)
    server = wire.server_for(tls, motion=config(folder))
    with pytest.raises(RuntimeError, match="streaming extra"):
        asyncio.run(server.start())
    assert not server._servers and not list(folder.iterdir())


@pytest.mark.parametrize(("operation", "stage"), [("_source", "remux"), ("verify", "decode")])
def test_codec_error_rejects_only_the_current_capture(
    folder, contexts, movie, monkeypatch, caplog, operation, stage
):
    av = pytest.importorskip("av")
    client, tls = contexts
    done: list[NativeMotionClip] = []
    errors: list[str] = []

    def unsupported(*_args):
        raise av.error.PatchWelcomeError(1163346256, "private codec detail")

    async def run():
        settings = config(folder, trigger="native_request", on_clip=done.append, on_error=errors.append)
        async with running(tls, settings) as (server, peer):
            with monkeypatch.context() as patch:
                patch.setattr(worker.av, operation, unsupported)
                await upload(server, peer, client, movie)
                await drained(server)
            assert errors == ["rejected"] and server.native_failure_counts() == {stage: 1}
            assert not done and not list(folder.glob("*.mp4"))
            assert not server._motion.failed and "private codec detail" not in caplog.text
            await upload(server, peer, client, movie)
            await drained(server)
            assert errors == ["rejected"] and len(done) == 1 and done[0].path.is_file()

    asyncio.run(asyncio.wait_for(run(), 10))


def test_automatic_recording_uses_pyav_without_ffmpeg_cli(folder, contexts, movie, monkeypatch):
    # The movie fixture uses the CLI to generate test inputs, not for recording.
    monkeypatch.setenv("PATH", str(folder))
    monkeypatch.setattr(os, "defpath", str(folder))
    client, tls = contexts
    done: list[NativeMotionClip] = []

    async def run():
        settings = config(folder, trigger="native_request", on_clip=done.append)
        async with running(tls, settings) as (server, peer):
            await upload(server, peer, client, movie)
            await drained(server)
            assert len(done) == 1 and done[0].info.verified_size == (160, 128)

    asyncio.run(asyncio.wait_for(run(), 10))
