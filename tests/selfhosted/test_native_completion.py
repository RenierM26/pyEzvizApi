"""Continuous recording: same-session generated uploads, not a clock from grant one."""

# ruff: noqa: SLF001 -- deterministic boundary tests against the real capture state.
from __future__ import annotations

import asyncio
import sys
import time

import pytest

from pyezvizapi.selfhosted import NativeMotionClip, _native_upload as native
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire, test_native_motion as auto
from .test_native_hub_example import multi as multi  # noqa: PLC0414
from .test_native_motion import folder as folder  # noqa: PLC0414
from .test_native_motion_drain import connection
from .test_native_motion_example import example, settings as settings  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


def test_continuous_example_and_compatibility_defaults(settings, folder, media_support):
    assert auto.config(folder).finish_policy == "bounded"
    single = example.read_config(settings)
    assert example._motion(single, None).finish_policy == "on_idle"
    assert example._motion(single | {"finish_policy": "bounded"}, None).finish_policy == "bounded"


def test_example_accepts_independent_finish_policies(multi, media_support):
    multi.write_text(multi.read_text() + 'finish_policy = "bounded"\n')
    cameras = example.read_config(multi)["cameras"]
    assert [example._motion(row, None).finish_policy for row in cameras] == ["on_idle", "bounded"]


@pytest.mark.parametrize("invalid", [None, True, "unlimited", "", 1])
def test_reject_unknown_finish_policy(folder, invalid):
    with pytest.raises(ValueError, match="finish policy"):
        auto.config(folder, finish_policy=invalid)


def test_distinct_grants_do_not_renew_tickets_or_replay_old_destinations(tmp_path):
    now = 0
    window = wire.new_window(tmp_path, clock=lambda: now, per_grant=True)
    first = wire.grant(window)
    now = 40
    later = wire.grant(window, sequence=2, requestTime=wire.NOW + 30000)
    shared = first["uploadVideoUrlInfos"][-1]["fields"]["ticket"]
    assert later["uploadVideoUrlInfos"][0]["fields"]["ticket"] == shared
    assert window.lookup(shared).expires_at == 60
    fresh = later["uploadVideoUrlInfos"][1]["fields"]["ticket"]
    assert window.lookup(fresh).expires_at == 100
    assert wire.grant(window) == first
    now = 60
    with pytest.raises(native.Refuse, match="expired ticket"):
        window.lookup(shared)
    with pytest.raises(native.Refuse, match="expired grant"):
        wire.grant(window)
    with pytest.raises(native.Refuse, match="expired grant"):
        wire.grant(window, sequence=2, requestTime=wire.NOW + 30000)
    with pytest.raises(native.Refuse, match="expired overlap"):
        wire.grant(window, sequence=3, requestTime=wire.NOW + 30001)
    assert window.lookup(fresh).expires_at == 100
    assert len(window.sequences) == 2
    now = 100
    with pytest.raises(native.Refuse, match="expired ticket"):
        window.lookup(fresh)


def test_late_third_grant_fits_without_adding_a_twenty_first_slot(tmp_path):
    now = 0
    window = wire.new_window(tmp_path, clock=lambda: now, per_grant=True)
    wire.grant(window)
    now = 35
    wire.grant(window, sequence=2, requestTime=wire.NOW + 35000)
    now = 70
    third = wire.grant(window, sequence=3, requestTime=wire.NOW + 70000)
    assert len(third["uploadVideoUrlInfos"]) == 6
    assert len(window.slots) == 21  # One unused header plus twenty data slots.
    assert window.slots[wire.BUCKET + 19].expires_at == 130
    fourth = wire.grant(window, sequence=4, requestTime=wire.NOW + 70001)
    assert fourth == third
    with pytest.raises(native.Refuse, match="limit"):
        wire.grant(window, sequence=5, requestTime=wire.NOW + 70002)


def test_receipt_after_expiry_cannot_claim_the_part(tmp_path):
    async def run():
        now = 0
        window = wire.new_window(tmp_path, clock=lambda: now, per_grant=True)
        wire.grant(window)
        slot = window.slots[wire.BUCKET]
        data = wire.metadata(window, slot.bucket)
        await window.ingest(wire.form(slot.ticket, data), wire.BOUNDARY)
        now = 60
        with pytest.raises(native.Refuse, match="expired ticket"):
            window.confirm(2, wire.report(data))
        assert not slot.matched
        await window.close()
        assert not list(tmp_path.iterdir())

    asyncio.run(run())


def test_expiry_during_storage_removes_the_object(tmp_path, monkeypatch):
    now = 0
    window = wire.new_window(tmp_path, clock=lambda: now, per_grant=True)
    wire.grant(window)
    slot = window.slots[wire.BUCKET]
    original = native.exclusive

    def slow_write(*args, **kwargs):
        nonlocal now
        original(*args, **kwargs)
        now = 60

    async def run():
        monkeypatch.setattr(native, "exclusive", slow_write)
        with pytest.raises(native.Refuse, match="expired ticket"):
            await window.ingest(
                wire.form(slot.ticket, wire.metadata(window, slot.bucket)), wire.BOUNDARY
            )
        assert slot.meta is None and not slot.busy and not window.reserved
        assert not list(window.private.iterdir())
        await window.close()

    asyncio.run(run())


def continuous(path, clips, errors, **options):
    return auto.config(
        path,
        finish_policy="on_idle",
        on_clip=clips.append,
        on_error=errors.append,
        **({"trigger": "native_request", "idle_seconds": 0.2} | options),
    )


def test_confirmed_parts_survive_first_grant_expiry_and_finish_only_after_idle(
    folder, contexts, movie
):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []

    async def run():
        async with auto.running(tls, continuous(folder, clips, errors)) as (server, peer):
            start = int(time.time() // 5) * 5000
            await wire.offer(server, peer, now=start, sliceNum=1)
            window = server._window
            capture = server._motion.capture
            assert server._timer is None
            first = start // 5000
            await send_part(server, peer, client, first, movie[0], 2)
            # The first ticket has expired. Its already matched part remains
            # valid; only a new grant may admit the next part.
            capture.first -= 61
            window.started -= 61
            for slot in window.slots.values():
                slot.expires_at -= 61
            capture.schedule()
            reply, _ = await wire.offer(server, peer, now=start + 5000, sequence=3, sliceNum=1)
            last = capture.last
            replay, _ = await wire.offer(server, peer, now=start + 5000, sequence=3, sliceNum=1)
            assert replay == reply and capture.last == last
            await send_part(server, peer, client, first + 1, movie[1], 4)
            assert capture.ready() and not clips
            assert all(s.matched for k, s in window.slots.items() if k >= 0)
            last = capture.last
            await auto.drained(server)
            assert asyncio.get_running_loop().time() - last >= capture.config.idle_seconds
            assert not errors and len(clips) == 1
            assert clips[0].end_reason == "idle" and clips[0].source == "native_request"
            assert clips[0].info.video_points == 40 and clips[0].info.audio_blocks == 55

    asyncio.run(asyncio.wait_for(run(), 10))


async def send_part(server, peer, client, bucket, blob, sequence):
    slot = server._window.slots[bucket]
    meta = wire.metadata(server._window, bucket, blob)
    packet = wire.http(wire.form(slot.ticket, meta, blob))
    assert (await wire.post(server, client, packet)).startswith(b"HTTP/1.1 200 ")
    await wire.send(peer, native.REPORT, wire.report(meta), sequence=sequence)
    await wire.barrier(peer)


@pytest.mark.parametrize("case", ["receipt", "absent", "single", "unmatched", "quiet"])
def test_silence_rechecks_eligibility_before_delayed_timer(folder, contexts, movie, case):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []

    async def run():
        trigger = "motion" if case == "unmatched" else "native_request"
        async with auto.running(tls, continuous(folder, clips, errors, trigger=trigger)) as (
            server,
            peer,
        ):
            if case == "absent":
                await wire.offer(server, peer)
            else:
                await auto.upload(
                    server,
                    peer,
                    client,
                    movie[:1] if case == "single" else movie,
                    confirm=case != "receipt",
                )
            capture = server._motion.capture
            if case == "receipt":
                pending = next(s for s in server._window.slots.values() if s.meta and not s.matched)
                pending.expires_at = server._window.clock() - 1
            elif case == "unmatched":
                capture.first -= 2
            else:
                capture.last -= 61
            assert not capture.accepts() and not capture.accepts(pending=True)
            capture.schedule()
            await auto.drained(server)
            if case == "quiet":
                assert len(clips) == 1 and not errors and clips[0].end_reason == "idle"
            elif case == "unmatched":
                assert not clips and not errors
            else:
                assert not clips and errors == ["incomplete"]
                assert server.native_set_failure().code == (
                    "confirmation_expired" if case == "receipt" else "insufficient_parts"
                )
                assert not list(folder.glob("*.mp4"))
            assert not list(folder.glob(".pending-*"))

    asyncio.run(asyncio.wait_for(run(), 10))


@pytest.mark.parametrize("failure", ["eof", "expiry", "disconnect"])
def test_no_confirmed_prefix_on_failed_final_body_and_rearm(folder, contexts, movie, failure):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []

    async def run():
        async with auto.running(tls, continuous(folder, clips, errors)) as (server, peer):
            await auto.upload(server, peer, client, movie)
            win = server._window
            capture = server._motion.capture
            slot = win.slots[min(k for k in win.slots if k >= 0) + 2]
            if failure == "expiry":
                slot.expires_at = win.clock() + 0.6
            packet = wire.http(
                wire.form(slot.ticket, wire.metadata(win, slot.bucket, movie[0]), movie[0])
            )
            async with connection(server, client) as (_reader, writer):
                writer.write(packet[:-32])
                await writer.drain()
                while not win.incoming:
                    await asyncio.sleep(0.005)
                # Old age, a confirmed prefix and even a stale timer callback
                # cannot finish a set with a live admitted upload.
                capture.first -= 62
                capture.last -= 11
                capture._due(capture.last + capture.config.idle_seconds)
                assert capture.timer is None and capture.accepts() and not clips
                if failure == "expiry":
                    await auto.drained(server)
                elif failure == "disconnect":
                    await peer.close()
            await auto.drained(server)
            assert not clips and not list(folder.glob("*.mp4"))
            if failure == "disconnect":
                return
            assert errors == ["incomplete"] and server.native_set_failure().code == "upload_failed"
            if failure == "expiry":
                assert server.native_upload_failure_counts().get("window_timeout") == 1
            await auto.upload(server, peer, client, movie)
            await auto.drained(server)
            assert len(clips) == 1 and clips[0].end_reason == "idle"
            assert server.native_set_failure() is None

    asyncio.run(asyncio.wait_for(run(), 10))


def test_missing_exact_receipt_suspends_idle_until_it_arrives(folder, contexts, movie):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []

    async def run():
        config = continuous(folder, clips, errors)
        async with auto.running(tls, config) as (server, peer):
            await auto.upload(server, peer, client, movie, confirm=False)
            window = server._window
            pending = next(s for s in window.slots.values() if s.meta and not s.matched)
            wrong = wire.report(pending.meta, filesize=pending.meta["filesize"] + 1)
            await wire.send(peer, native.REPORT, wrong, sequence=3)
            await wire.barrier(peer)
            await asyncio.sleep(config.idle_seconds + 0.05)
            assert not pending.matched and server._window is window and not clips
            await wire.send(peer, native.REPORT, wire.report(pending.meta), sequence=4)
            await wire.barrier(peer)
            assert pending.matched and server._motion.capture.ready()
            last = server._motion.capture.last
            await auto.drained(server)
            assert asyncio.get_running_loop().time() - last >= config.idle_seconds
            assert not errors and len(clips) == 1 and clips[0].end_reason == "idle"

    asyncio.run(asyncio.wait_for(run(), 10))
