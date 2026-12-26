"""Synthetic timeline faults, including a rejection while another camera records."""

from __future__ import annotations

import asyncio
from dataclasses import FrozenInstanceError, asdict, replace
import sys

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.selfhosted import NativeMotionClip, NativeTimelineFailure
from pyezvizapi.streaming import _native_av as av
from pyezvizapi.streaming.media.rtp_timing import _pack_header, _pes
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire, test_native_hub as peers, test_native_motion as motion
from .test_native_hub import cameras as cameras  # noqa: PLC0414

_PACK = _pack_header(0)
_AAC = bytes.fromhex("fff1604001fffc") + bytes(8)
_VIDEO = _pes(90000, 0xE0, b"synthetic-picture")
_AUDIO = _pes(90000, 0xC0, _AAC)
_FIRST = _PACK + _VIDEO + _AUDIO
_NEXT_VIDEO = _pes(180000, 0xE0, b"synthetic-picture")
_NEXT_AUDIO = _pes(180000, 0xC0, _AAC)
_NEXT = _PACK + _NEXT_VIDEO + _NEXT_AUDIO
_LINUX = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


@pytest.mark.parametrize(
    ("later", "code", "packet", "track"),
    [
        (b"private-body", "part_boundary", None, None),
        (_NEXT[:-1], "packet_framing", 3, None),
        (_PACK + _pes(180000, 0xE0, b""), "pes_payload", 2, "video"),
        (_PACK + _pes(180000, 0xC1, _AAC), "extra_track", 2, None),
        (_PACK + _pes(180000, 0xC0, _AAC[:7]), "aac_short", 2, "audio"),
        (_PACK + _pes(180000, 0xC0, bytes(15)), "adts_header", 2, "audio"),
        (_PACK + _pes(180000, 0xC0, _AAC[:-1]), "adts_length", 2, "audio"),
        (_NEXT_VIDEO[:9] + bytes(5) + _NEXT_VIDEO[14:], "invalid_pts", 1, "video"),
        (_NEXT_AUDIO[:9] + bytes(5) + _NEXT_AUDIO[14:], "invalid_pts", 1, "audio"),
        (_NEXT_VIDEO[:7] + b"\0" + _NEXT_VIDEO[8:], "video_continuation", 1, "video"),
        (_VIDEO + _NEXT_AUDIO, "duplicate_pts", 1, "video"),
        (_NEXT_VIDEO + _AUDIO, "duplicate_pts", 2, "audio"),
        (_NEXT_VIDEO + _NEXT_VIDEO, "duplicate_pts", 2, "video"),
        (_NEXT_AUDIO + _pes(1, 0xC0, _AAC), "backward_pts", 2, "audio"),
        (_PACK + _pes(1, 0xE0, b"x"), "backward_pts", 2, "video"),
        (_NEXT_AUDIO, "missing_track", None, "video"),
        (_NEXT_VIDEO, "missing_track", None, "audio"),
        (_PACK, "missing_track", None, None),
    ],
)
def test_first_failed_check_has_only_relative_location(later, code, packet, track):
    progress = av.TimelineProgress()
    with pytest.raises(PyEzvizError):
        av.timeline([_FIRST, later], progress)
    assert (progress.code, progress.part, progress.packet, progress.track) == (
        code,
        2,
        packet,
        track,
    )
    assert "private-body" not in repr(progress)


@pytest.mark.parametrize(
    ("limit", "budget", "code", "part", "packet", "track"),
    [
        ("MAX_PACKETS", 3, "packet_limit", 2, 1, None),
        ("MAX_FRAMES", 1, "timestamp_limit", 2, 2, "video"),
        ("MAX_TICKS", 89999, "span_limit", None, None, None),
    ],
)
def test_budgets_remain_strict(monkeypatch, limit, budget, code, part, packet, track):
    monkeypatch.setattr(av, limit, budget)
    progress = av.TimelineProgress()
    with pytest.raises(PyEzvizError):
        av.timeline([_FIRST, _NEXT], progress)
    assert (progress.code, progress.part, progress.packet, progress.track) == (
        code,
        part,
        packet,
        track,
    )


@_LINUX
def test_callback_snapshot_not_exception_text_or_later_stage(
    contexts, tmp_path, caplog, media_support
):
    client, tls = contexts
    tmp_path.chmod(0o700)
    outcomes: list[tuple[str, NativeTimelineFailure | None, dict[str, int]]] = []

    async def run():
        def on_error(reason):
            outcomes.append(
                (reason, server.native_timeline_failure(), server.native_failure_counts())
            )

        settings = motion.config(tmp_path, trigger="native_request", on_error=on_error)
        async with motion.running(tls, settings) as (server, peer):
            assert server.native_timeline_failure() is None
            await motion.upload(
                server, peer, client, [wire.HEADER + _FIRST, wire.HEADER + b"private-body"]
            )
            await motion.drained(server)
            assert len(outcomes) == 1
            reason, detail, counts = outcomes[0]
            assert reason == "rejected" and counts == {"timeline": 1}
            assert isinstance(detail, NativeTimelineFailure)
            assert asdict(detail) == dict(code="part_boundary", part=2, packet=None, track=None)
            with pytest.raises(FrozenInstanceError):
                detail.part = 99  # type: ignore[misc]  # Frozen at runtime too.
            assert server.native_timeline_failure() == detail
            assert not list(tmp_path.glob("*.mp4"))
        assert server.native_timeline_failure() == detail
        assert not wire.server_for(tls).native_timeline_failure()
        assert "private-body" not in caplog.text

    asyncio.run(asyncio.wait_for(run(), 10))


@_LINUX
def test_two_cameras_reject_and_rearm_independently(cameras, contexts, movie, caplog):
    tls, server = contexts

    async def run():
        enrolled, (qa, qb) = peers.collect(cameras)
        errors: asyncio.Queue[tuple[str, NativeTimelineFailure | None]] = asyncio.Queue()

        def failed(reason):
            errors.put_nowait((reason, hub.native_timeline_failure(peers.SECOND)))

        enrolled[1] = replace(enrolled[1], motion=replace(enrolled[1].motion, on_error=failed))
        hub = peers.hub_for(server, enrolled, max_conversions=2)
        async with peers.running(hub) as (a, b):
            assert hub.native_timeline_failure(peers.SECOND) is None
            bad = [wire.HEADER + _FIRST, wire.HEADER + _NEXT_VIDEO + _AUDIO]
            pa, pb = await asyncio.gather(
                peers.offer(a, peers.SERIAL, movie), peers.offer(b, peers.SECOND, bad)
            )
            await asyncio.gather(
                peers.transfer(hub, tls, a, peers.HOST, pa),
                peers.transfer(hub, tls, b, peers.PEER, pb),
            )
            valid, (reason, detail) = await asyncio.gather(qa.get(), errors.get())
            assert isinstance(valid, NativeMotionClip) and valid.info.parts == 2
            assert reason == "rejected" and qb.empty()
            assert hub.native_failure_counts(peers.SECOND) == {"timeline": 1}
            assert hub.native_failure_counts(peers.SERIAL) == {}
            assert hub.native_timeline_failure(peers.SERIAL) is None
            assert isinstance(detail, NativeTimelineFailure)
            assert asdict(detail) == dict(code="duplicate_pts", part=2, packet=2, track="audio")
            assert not list(enrolled[1].motion.directory.glob("*.mp4"))
            assert hub.recording_available(peers.SECOND)
            await peers.transfer(
                hub, tls, b, peers.PEER, await peers.offer(b, peers.SECOND, movie, 10)
            )
            assert (await qb.get()).info.parts == 2 and errors.empty()
            assert hub.native_timeline_failure(peers.SECOND) is None
            assert hub.native_failure_counts(peers.SECOND) == {"timeline": 1}
        assert peers.SECOND not in caplog.text

    asyncio.run(run())


def test_valid_continuation_does_not_carry_forward_a_failure():
    progress = av.TimelineProgress()
    with pytest.raises(PyEzvizError):
        av.timeline([_FIRST, _NEXT[:-1]], progress)
    assert progress.code == "packet_framing"
    continuation = _NEXT_VIDEO[:7] + b"\0" + _NEXT_VIDEO[8:]
    accepted = av.timeline([_FIRST + continuation, _NEXT], progress)
    assert [len(unit) for unit in accepted.video_payloads] == [2, 1]
    assert progress == av.TimelineProgress()


@_LINUX
@pytest.mark.parametrize(("operation", "stage"), [("timeline", "timeline"), ("prepare", "remux")])
def test_unclassified_and_later_failures_clear_the_last_detail(
    contexts, tmp_path, movie, monkeypatch, caplog, operation, stage
):
    client, tls = contexts
    tmp_path.chmod(0o700)

    def fail(*_args):
        raise PyEzvizError("private-error-detail")

    async def run():
        errors: list[tuple[str, NativeTimelineFailure | None]] = []

        def on_error(reason):
            errors.append((reason, server.native_timeline_failure()))

        settings = motion.config(tmp_path, trigger="native_request", on_error=on_error)
        async with motion.running(tls, settings) as (server, peer):
            bad = [wire.HEADER + _FIRST, wire.HEADER + _NEXT_VIDEO + _AUDIO]
            await motion.upload(server, peer, client, bad)
            await motion.drained(server)
            assert errors == [("rejected", NativeTimelineFailure("duplicate_pts", 2, 2, "audio"))]
            monkeypatch.setattr(av, operation, fail)
            parts = await peers.offer(peer, peers.SERIAL, movie, 10)
            await peers.transfer(server, client, peer, peers.HOST, parts)
            await motion.drained(server)
            assert len(errors) == 2 and errors[-1] == ("rejected", None)
            assert server.native_timeline_failure() is None
            expected = {"timeline": 2} if stage == "timeline" else {"timeline": 1, "remux": 1}
            assert server.native_failure_counts() == expected
        assert "private-error-detail" not in caplog.text
        assert not list(tmp_path.glob("*.mp4"))

    asyncio.run(asyncio.wait_for(run(), 10))
