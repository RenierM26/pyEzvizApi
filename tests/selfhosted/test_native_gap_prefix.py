"""A confirmed forward gap must never become a seamless recording."""

# ruff: noqa: SLF001 -- exercise real loopback uploads and inspect private staging.
from __future__ import annotations

import asyncio
import sys
import time

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.selfhosted import NativeMotionClip, _native_upload as native
from pyezvizapi.streaming import _native_av as av
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire, test_native_motion as auto
from .test_native_completion import continuous
from .test_native_motion import folder as folder  # noqa: PLC0414
from .test_native_motion_example import example, settings as settings  # noqa: PLC0414
from .test_native_segments import contents, offer_slot, stream

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


async def upload(server, peer, client, parts, *, late=4, start=None):
    if start is None:
        start = int(time.time() // 5) - 14
    for i, part in enumerate(parts):
        bucket = start + i
        await offer_slot(server, peer, bucket, i, 7)
        w = server._window
        meta = wire.metadata(w, bucket, part)
        if i == late:
            meta["begintime"] += 1000
        body = wire.form(w.slots[bucket].ticket, meta, part)
        assert (await wire.post(server, client, wire.http(body))).startswith(b"HTTP/1.1 200 ")
        await wire.send(peer, native.REPORT, wire.report(meta), sequence=100 + i)
        await wire.barrier(peer)


def test_default_rejects_whole_tail_at_first_gap(folder, contexts, movie):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []
    parts = stream(movie, 10)

    async def run():
        cfg = continuous(folder, clips, errors, segment_parts=6, observe_boundaries=True)
        async with auto.running(tls, cfg) as (s, p):
            await upload(s, p, client, parts[:4] + parts[5:])
            await auto.drained(s)
            assert not clips and not contents(folder) and errors == ["rejected"]
            failure = s.native_set_failure()
            assert (failure.code, failure.part, failure.confirmed_parts) == ("start_label", 5, 9)
            b = failure.boundary
            assert (b.previous_end_early_seconds, b.start_late_seconds) == (0, 1)
            assert b.video_step == b.audio_step == "at_least_1_s"

    asyncio.run(asyncio.wait_for(run(), 10))


@pytest.mark.parametrize("bad", [None, 1, "true", 0])
def test_gap_option_is_explicit(folder, bad):
    assert continuous(folder, [], [], segment_parts=6).save_before_gap is False
    with pytest.raises(ValueError, match="save_before_gap"):
        continuous(folder, [], [], segment_parts=6, save_before_gap=bad)


def test_example_requires_rolling(settings, media_support):
    settings.write_text(
        settings.read_text() + '\ntrigger = "native_request"\nsave_before_gap = true\n'
    )
    with pytest.raises(ValueError, match="save_before_gap"):
        example._motion(example.read_config(settings), None)
    settings.write_text(settings.read_text() + "segment_parts = 6\n")
    assert example._motion(example.read_config(settings), None).save_before_gap is True


@pytest.mark.parametrize(
    ("late", "code", "audio"),
    [(4, "start_label", True), (None, "packet_gap", True), (4, "start_label", False)],
)
def test_prefix_then_original_rejection_and_same_link_recovery(
    folder, contexts, movie, late, code, audio
):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    events: list[str] = []
    snapshots: list[native.NativeSetFailure | None] = []
    parts = stream(movie, 10, with_audio=audio)

    async def run():
        def on_clip(clip):
            clips.append(clip)
            events.append(clip.end_reason)
            snapshots.append(s.native_set_failure())

        def on_error(reason):
            events.append(reason)
            snapshots.append(s.native_set_failure())

        cfg = auto.config(
            folder,
            trigger="native_request",
            finish_policy="on_idle",
            idle_seconds=0.3,
            segment_parts=6,
            save_before_gap=True,
            observe_boundaries=True,
            on_clip=on_clip,
            on_error=on_error,
        )
        async with auto.running(tls, cfg) as (s, p):
            first = int(time.time() // 5) - 14
            await upload(s, p, client, parts[:4] + parts[5:], late=late, start=first)
            await auto.drained(s)
            assert events == ["gap_prefix", "rejected"]
            (clip,) = clips
            assert contents(folder) == {clip.path}
            assert (clip.segment_index, clip.info.parts, clip.info.video_points) == (1, 4, 120)
            assert clip.info.audio_blocks == (188 if audio else 0)
            failure = s.native_set_failure()
            assert snapshots == [None, failure]
            assert (
                failure.code,
                failure.part,
                failure.uploaded_parts,
                failure.confirmed_parts,
            ) == (code, 5, 9, 9)
            if late is not None:
                assert failure.boundary.start_late_seconds == 1
                assert failure.boundary.video_step == "at_least_1_s"
                assert failure.boundary.audio_step == ("at_least_1_s" if audio else None)
            assert s.native_failure_counts() == {"continuity": 1}
            await upload(s, p, client, movie, start=first + 14)
            await auto.drained(s)
            assert events == ["gap_prefix", "rejected", "idle"]
            assert snapshots[-1] is None and s.native_set_failure() is None
            assert contents(folder) == {c.path for c in clips}

    asyncio.run(asyncio.wait_for(run(), 10))


@pytest.mark.parametrize(
    "fault",
    [
        "label",
        "reset",
        "short",
        "second_gap",
        "early_end",
        "slot_gap",
        "missing_edge",
        "tampered",
        "unconfirmed",
    ],
)
def test_no_hand_off_for_other_faults(tmp_path, movie, fault):
    parts = stream(movie, 7)
    indices = {
        "label": [0, 1, 2, 3],
        "reset": [0, 1, 0, 1],
        "short": [0, 2, 3, 4],
        "second_gap": [0, 1, 3, 5],
    }.get(fault, [0, 1, 3, 4])

    async def run():
        window = wire.new_window(tmp_path, per_grant=True)
        window.segmented = True
        wire.grant(window)
        for i, idx in enumerate(indices):
            k = wire.BUCKET + i + int(fault == "slot_gap" and i >= 2)
            begin = k * 5000
            if i == (1 if fault == "short" else 2):
                begin += 1000
            end = k * 5000 + (3000 if fault == "early_end" and i == 1 else 4000)
            part = parts[idx]
            if fault == "unconfirmed" and i == 3:
                meta = wire.metadata(window, k, part)
                await window.ingest(wire.form(window.slots[k].ticket, meta, part), wire.BOUNDARY)
            else:
                await wire.fill(window, k, sequence=10 + i, blob=part, begintime=begin, endtime=end)
        last = window.slots[wire.BUCKET + 3]
        if fault == "tampered":
            (window.private / window.name(last)).write_bytes(bytes(len(parts[4])))
        if fault == "missing_edge":
            last.edge = None
        reason = {"tampered": "integrity", "unconfirmed": "unconfirmed"}.get(fault, "gap")
        with pytest.raises(native.Refuse, match=reason):
            async with window.sealed(retain=True, save_before_gap=True):
                pytest.fail("unexpected decoder handoff")
        assert not list(tmp_path.iterdir())

    asyncio.run(run())


def test_prefix_still_requires_full_playback_verification(folder, contexts, movie, monkeypatch):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []
    parts = stream(movie, 5)

    def reject(*args, **kwargs):
        raise PyEzvizError("synthetic verifier rejection")

    monkeypatch.setattr(auto.worker.av, "verify", reject)

    async def run():
        cfg = continuous(folder, clips, errors, segment_parts=6, save_before_gap=True)
        async with auto.running(tls, cfg) as (s, p):
            await upload(s, p, client, parts[:2] + parts[3:], late=2)
            await auto.drained(s)
            assert not clips and not contents(folder) and errors == ["rejected"]
            assert s.native_set_failure().part == 3
            assert s.native_failure_counts() == {"continuity": 1, "decode": 1}

    asyncio.run(asyncio.wait_for(run(), 10))


@pytest.mark.parametrize(
    ("video", "audio", "rate", "expected"),
    [
        (90000, 90000, 16000, True),
        (89999, 90000, 16000, False),
        (90000, 89999, 16000, False),
        (0, 90000, 16000, False),
        (90000, -1, 16000, False),
        (90000, 90000, 48000, False),
        (90000, None, 16000, False),
    ],
)
def test_forward_gap_requires_agreement_on_both_clocks(video, audio, rate, expected):
    left = av.PartEdge((0, 100000), (0, 110000), av.AudioFormat(16000, 1), True)
    right = av.PartEdge(
        (100000 + video, 300000),
        None if audio is None else (110000 + audio, 300000),
        av.AudioFormat(rate, 1),
        False,
    )
    assert right.forward_gap(left) is expected
    assert not right.follows(left)


def test_gap_prefix_after_ordinary_segment_shares_numbering_and_retention(folder, contexts, movie):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []
    parts = stream(movie, 7)

    async def run():
        cfg = continuous(
            folder, clips, errors, segment_parts=2, save_before_gap=True, keep=1, idle_seconds=0.5
        )
        async with auto.running(tls, cfg) as (s, p):
            await upload(s, p, client, parts[:4] + parts[5:])
            await auto.drained(s)
            assert [(c.segment_index, c.end_reason, c.info.parts) for c in clips] == [
                (1, "segment", 2),
                (2, "gap_prefix", 2),
            ]
            assert clips[0].requested_at == clips[1].requested_at
            assert contents(folder) == {clips[1].path} and errors == ["rejected"]
            failure = s.native_set_failure()
            assert (failure.part, failure.confirmed_parts, failure.boundary) == (3, 4, None)

    asyncio.run(asyncio.wait_for(run(), 10))
