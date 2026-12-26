"""Opt-in rolling native reception: real loopback, generated media only."""

# ruff: noqa: SLF001 -- inspect the live receiver, grant and worker lifetimes.
from __future__ import annotations

import asyncio
import re
import sys
from threading import Event
import time

import pytest

from pyezvizapi.selfhosted import NativeMotionClip, _native_upload as native
from pyezvizapi.streaming import _native_av as av
from tests.streaming import test_native_recording as media
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)
from tests.streaming.test_native_recording_audio import header
from tests.streaming.test_native_recording_codecs import avc_parts

from . import _native_peer as wire, test_native_motion as auto
from .test_native_completion import continuous, send_part
from .test_native_motion import folder as folder  # noqa: PLC0414
from .test_native_motion_example import example, settings as settings  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


@pytest.mark.parametrize("bad", [1, 11, True, 2.5, "6"])
def test_segment_target_requires_bounded_count(folder, bad):
    with pytest.raises(ValueError, match="segment_parts"):
        continuous(folder, [], [], segment_parts=bad)


@pytest.mark.parametrize(
    "option", [{"trigger": "motion"}, {"finish_policy": "bounded"}, {"retain_media": True}]
)
def test_segment_mode_protects_other_policies(folder, option):
    with pytest.raises(ValueError, match="segment_parts"):
        auto.config(
            folder,
            segment_parts=6,
            **({"trigger": "native_request", "finish_policy": "on_idle"} | option),
        )


def test_rolling_example_is_explicit(settings, media_support):
    assert example._motion(example.read_config(settings), None).segment_parts is None
    settings.write_text(settings.read_text() + '\ntrigger = "native_request"\nsegment_parts = 6\n')
    cfg = example._motion(example.read_config(settings), None)
    assert (cfg.trigger, cfg.finish_policy, cfg.segment_parts) == ("native_request", "on_idle", 6)


def contents(folder):
    """Account for the one persistent retention marker separately from media."""
    files = set(folder.iterdir())
    (marker,) = (f for f in files if re.fullmatch(r"\.ezviz-native-[0-9a-f]{32}", f.name))
    assert marker.is_file() and not marker.is_symlink() and not marker.read_bytes()
    return files - {marker}


def stream(movie, count, *, codec="hevc", with_audio=True):
    """Repacketize full generated GOPs with increasing clocks, including AAC."""
    parts = [p[40:] for p in movie]
    tl = av.timeline(parts, video_codec=codec)
    raw = b"".join(parts)
    video = [b"".join(raw[a:b] for a, b in unit) for unit in tl.video_payloads[:15]]
    audio = [raw[a - 7 : b] for a, b in tl.payloads]
    assert len(video) == 15
    block = 0
    result = []
    for idx in range(count):
        start = idx * 3 * av.CLOCK
        packets = [(start + i * 9000, 0xE0, video[i % 15]) for i in range(30)]
        while with_audio and block * 5760 < start + 3 * av.CLOCK:
            packets.append((block * 5760, 0xC0, audio[block % len(audio)]))
            block += 1
        out = bytearray(movie[0][:40] if with_audio else header(movie[0][:40]))
        for j, (stamp, sid, payload) in enumerate(sorted(packets)):
            out.extend(media._pack_header(stamp + 81000))
            if not j:
                out.extend(media._program_stream_map(codec, audio=with_audio))
            out.extend(media._pes(stamp + av.CLOCK, sid, payload))
        result.append(bytes(out))
    return result


async def offer_slot(server, peer, bucket, idx, grant):
    if not server._window or bucket not in server._window.slots:
        await wire.offer(server, peer, now=bucket * 5000, sequence=idx + 1, sliceNum=grant)


async def feed(server, peer, client, parts, *, offset=0, start=None, grant=7):
    if start is None:
        start = int(time.time() // 5) - 15
    for idx, part in enumerate(parts, offset):
        await offer_slot(server, peer, start + idx, idx, grant)
        await send_part(server, peer, client, start + idx, part, 100 + idx)


@pytest.mark.parametrize("grant", [1, 7])
def test_one_link_exceeds_slot_and_report_limits_without_reusing_grants(
    folder, contexts, movie, grant
):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []
    parts = stream(movie, 30)

    async def run():
        cfg = continuous(folder, clips, errors, segment_parts=4, idle_seconds=0.5)
        async with auto.running(tls, cfg) as (server, peer):
            first = int(time.time() // 5) - 15
            await wire.offer(server, peer, now=first * 5000, sequence=1, sliceNum=grant)
            w = server._window
            ticket = w.slots[first].ticket
            for idx, part in enumerate(parts):
                bucket = first + idx
                await offer_slot(server, peer, bucket, idx, grant)
                meta = wire.metadata(w, bucket, part)
                body = wire.form(w.slots[bucket].ticket, meta, part)
                assert (await wire.post(server, client, wire.http(body))).startswith(
                    b"HTTP/1.1 200 "
                )
                # Waiting between confirmed uploads can legitimately close the
                # window on a slow runner. Wait with a real receipt pending.
                if idx == 9:
                    assert w.slots[bucket].meta is not None and not w.slots[bucket].matched
                    await asyncio.wait_for(asyncio.shield(server._cleanup), 4)
                await wire.send(peer, native.REPORT, wire.report(meta), sequence=100 + idx)
                await wire.barrier(peer)
                if idx == 9:
                    assert clips and w is server._window and not w.closed
                    with pytest.raises(native.Refuse, match="unknown"):
                        w.lookup(ticket)
                    with pytest.raises(native.Refuse, match="sequence"):
                        wire.grant(w, sequence=1, requestTime=first * 5000, sliceNum=grant)
                    with pytest.raises(native.Refuse, match="range"):
                        wire.grant(w, sequence=250, requestTime=first * 5000 + 1, sliceNum=grant)
                assert len(w.slots) <= 21 and len(w.sequences) <= 32 and len(w._retired) <= 32
                assert w.committed == sum(s.meta["filesize"] for s in w.slots.values() if s.meta)
            await auto.drained(server)
            assert not errors
            assert [c.info.parts for c in clips] == [4] * 7 + [2]
            assert [c.segment_index for c in clips] == list(range(1, 9))
            assert [c.end_reason for c in clips] == ["segment"] * 7 + ["idle"]
            assert len({c.requested_at for c in clips}) == 1
            assert sum(c.info.video_points for c in clips) == 900
            assert sum(c.info.audio_blocks for c in clips) == 1407
            assert contents(folder) == {c.path for c in clips}

    asyncio.run(asyncio.wait_for(run(), 20))


def test_waits_for_keyframe_boundary_before_rolling(folder, contexts, media_support):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []
    parts = media._movie(part_count=12)

    async def run():
        async with auto.running(tls, continuous(folder, clips, errors, segment_parts=2)) as (s, p):
            await feed(s, p, client, parts)
            await auto.drained(s)
            assert not errors
            assert [c.info.parts for c in clips] == [3, 3, 3, 3]
            assert [c.info.video_points for c in clips] == [120, 150, 150, 120]
            assert sum(c.info.audio_blocks for c in clips) == 834

    asyncio.run(asyncio.wait_for(run(), 10))


@pytest.mark.parametrize(
    ("fault", "code"),
    [
        ("missing", "slot_gap"),
        ("label", "start_label"),
        ("repeated", "packet_gap"),
        ("jump", "packet_gap"),
    ],
)
def test_bad_seam_cannot_be_hidden_at_a_cut(folder, contexts, movie, fault, code):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []
    parts = stream(movie, 5)

    async def run():
        async with auto.running(tls, continuous(folder, clips, errors, segment_parts=2)) as (s, p):
            _, first = await wire.offer(s, p)
            w = s._window
            for idx in range(4):
                if idx == 2 and fault == "missing":
                    continue
                part = parts[idx]
                if idx >= 2 and fault == "jump":
                    part = parts[idx + 1]
                if idx == 2 and fault == "repeated":
                    part = parts[1]
                k = first + idx
                meta = wire.metadata(w, k, part)
                if idx == 2 and fault == "label":
                    meta["begintime"] += 1000
                body = wire.form(w.slots[k].ticket, meta, part)
                assert (await wire.post(s, client, wire.http(body))).startswith(b"HTTP/1.1 200 ")
                await wire.send(p, native.REPORT, wire.report(meta), sequence=20 + idx)
                await wire.barrier(p)
            await auto.drained(s)
            assert not clips and errors == ["rejected"] and not contents(folder)
            assert s.native_set_failure().code == code
            await feed(s, p, client, movie)
            await auto.drained(s)
            assert len(clips) == 1 and clips[0].segment_index == 1

    asyncio.run(asyncio.wait_for(run(), 8))


def test_no_split_across_missing_receipt_and_stop_discards_tail(folder, contexts, movie):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    parts = stream(movie, 5)

    async def run():
        async with auto.running(tls, continuous(folder, clips, [], segment_parts=2)) as (s, p):
            _, first = await wire.offer(s, p)
            w = s._window
            part = parts[1]
            body = wire.form(w.slots[first + 1].ticket, wire.metadata(w, first + 1, part), part)
            assert (await wire.post(s, client, wire.http(body))).startswith(b"HTTP/1.1 200 ")
            for idx in (0, 2, 3, 4):
                await send_part(s, p, client, first + idx, parts[idx], 20 + idx)
            await asyncio.sleep(0.3)
            assert not clips and s.native_upload_status().confirmed_parts == 4
            assert w.committed == sum(map(len, parts))

    asyncio.run(asyncio.wait_for(run(), 8))
    assert not clips and not contents(folder)


@pytest.fixture
def blocked(monkeypatch):
    """Hold real conversion, not the server loop or TLS connections."""
    entered, release = Event(), Event()
    convert = auto.motion._NativeStore.convert

    def hold(*args):
        entered.set()
        if not release.wait(10):
            raise TimeoutError("conversion release")
        return convert(*args)

    monkeypatch.setattr(auto.motion._NativeStore, "convert", hold)
    return entered, release


async def wait_until(predicate):
    async with asyncio.timeout(4):
        while not predicate():
            await asyncio.sleep(0.005)


@pytest.mark.parametrize("outcome", ["idle", "stop", "gap"])
def test_uploads_continue_during_conversion_and_shutdown_waits_for_worker(
    folder, contexts, movie, blocked, outcome
):
    client, tls = contexts
    entered, release = blocked
    clips: list[NativeMotionClip] = []
    errors: list[str] = []
    parts = stream(movie, 10)

    async def run():
        cfg = continuous(folder, clips, errors, segment_parts=2, idle_seconds=0.35)
        async with auto.running(tls, cfg) as (s, p):
            try:
                first = int(time.time() // 5) - 6
                await feed(s, p, client, parts[:4], start=first)
                await wait_until(entered.is_set)
                task = s._cleanup
                assert task and not task.done() and not clips
                if outcome == "gap":
                    parts[4] = parts[5]
                await feed(s, p, client, parts[4:], offset=4, start=first)
                assert s._cleanup is task and s.native_upload_status().confirmed_parts == 8
                assert not clips and not task.done()
                if outcome == "stop":
                    stop = asyncio.create_task(s.stop())
                    await wait_until(lambda: not s.native_upload_status().active)
                    assert not stop.done()
                    with pytest.raises(BlockingIOError), auto.motion._NativeStore(folder, 1):
                        pytest.fail("storage lock released before worker")
                    release.set()
                    await stop
                else:
                    await wait_until(lambda: not s.native_upload_status().active)
                    assert s._cleanup is not task and not s._available()
                    release.set()
                    await auto.drained(s)
                if outcome == "gap":
                    assert errors == ["rejected"] and s.native_set_failure().code == "packet_gap"
                else:
                    assert not errors
                assert [c.segment_index for c in clips] == (
                    list(range(1, 6)) if outcome == "idle" else [1]
                )
                assert contents(folder) == {c.path for c in clips}
            finally:
                release.set()

    asyncio.run(asyncio.wait_for(run(), 12))


def test_only_one_additional_window_can_open_behind_idle_conversion(
    folder, contexts, movie, blocked
):
    client, tls = contexts
    entered, release = blocked
    clips: list[NativeMotionClip] = []
    errors: list[str] = []

    async def run():
        async with auto.running(tls, continuous(folder, clips, errors, segment_parts=3)) as (s, p):
            try:
                first = int(time.time() // 5) - 6
                await feed(s, p, client, movie, start=first)
                await wait_until(entered.is_set)
                assert not s.native_upload_status().active and s._available()
                await feed(s, p, client, movie, start=first + 3)
                assert s.native_upload_status().confirmed_parts == 2
                await wait_until(lambda: not s.native_upload_status().active)
                await wire.send(
                    p, native.QUERY, wire.request(requestTime=(first + 6) * 5000), sequence=7
                )
                await wire.barrier(p)
                assert not s._available() and s._window is None
                release.set()
                await auto.drained(s)
                assert not errors and [c.segment_index for c in clips] == [1, 1]
                assert clips[0].requested_at < clips[1].requested_at
            finally:
                release.set()

    asyncio.run(asyncio.wait_for(run(), 12))


def test_prefix_storage_failure_retires_tail_and_reaches_stop(folder, contexts, movie, monkeypatch):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []
    parts = stream(movie, 4)

    def fail(*args):
        raise OSError("storage unavailable")

    monkeypatch.setattr(auto.motion._NativeStore, "convert", fail)

    async def run():
        with pytest.raises(OSError, match="storage unavailable"):
            async with auto.running(tls, continuous(folder, clips, errors, segment_parts=2)) as (
                s,
                p,
            ):
                await feed(s, p, client, parts)
                await auto.drained(s)
                assert s._motion.failed and not s.native_upload_status().active
                assert not clips and errors == ["stopped"]

    asyncio.run(asyncio.wait_for(run(), 8))
    assert not contents(folder)


@pytest.mark.parametrize(
    ("codec", "with_audio"), [("h264", True), ("h264", False), ("hevc", False)]
)
def test_each_segment_verifies_the_actual_codec_and_tracks(
    folder, contexts, movie, codec, with_audio
):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []
    source = movie if codec == "hevc" else avc_parts(movie)[0]
    parts = stream(source, 6, codec=codec, with_audio=with_audio)

    async def run():
        cfg = continuous(folder, clips, errors, segment_parts=2, keep=2)
        async with auto.running(tls, cfg) as (s, p):
            await feed(s, p, client, parts)
            await auto.drained(s)
            assert not errors and len(clips) == 3
            assert contents(folder) == {c.path for c in clips[-2:]}
            for c in clips:
                assert c.info.verified_video_codec == codec and c.info.video_points == 60
                assert (c.info.audio_blocks > 0) == with_audio

    asyncio.run(asyncio.wait_for(run(), 8))


def test_saturated_converter_does_not_allocate_an_unbounded_queue(folder, contexts, movie, blocked):
    client, tls = contexts
    entered, release = blocked
    clips: list[NativeMotionClip] = []
    errors: list[str] = []
    parts = stream(movie, 22)

    async def run():
        cfg = continuous(folder, clips, errors, segment_parts=2, idle_seconds=1)
        async with auto.running(tls, cfg) as (s, p):
            try:
                first = int(time.time() // 5) - 12
                await feed(s, p, client, parts[:4], start=first)
                await wait_until(entered.is_set)
                task = s._cleanup
                await feed(s, p, client, parts[4:], offset=4, start=first)
                await wire.send(
                    p, native.QUERY, wire.request(requestTime=(first + 22) * 5000), sequence=88
                )
                await wire.barrier(p)
                assert s._cleanup is task and not clips
                assert s.native_upload_status().confirmed_parts == 20 and len(s._window.slots) == 21
                assert s.native_failure_counts() == {"query": 1}
            finally:
                release.set()
            await auto.drained(s)
            assert not errors and [c.info.parts for c in clips] == [2] * 11

    asyncio.run(asyncio.wait_for(run(), 15))
