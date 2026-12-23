"""A short-probe rejection stays on one camera and does not poison its next clip."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import sys

import pytest

from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_picture_probe import (
    _audio_first,
    short_probe as short_probe,  # noqa: PLC0414
)
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import test_native_hub as peers
from .test_native_hub import cameras as cameras  # noqa: PLC0414


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")
def test_short_probe_rejection_then_recovery_on_same_link(cameras, contexts, movie, short_probe):
    client, tls = contexts
    delimiter = b"\0\0\1\x46\x01\x10"
    good = _audio_first(movie, delimiter)
    bad = _audio_first(movie, delimiter * 2)

    async def run():
        enrolled, (qa, qb) = peers.collect(cameras)
        errors: asyncio.Queue = asyncio.Queue()

        def failed(reason):
            errors.put_nowait((reason, hub.native_conversion_failure(peers.SECOND)))

        enrolled[1] = replace(enrolled[1], motion=replace(enrolled[1].motion, on_error=failed))
        hub = peers.hub_for(tls, enrolled, max_conversions=2)
        async with peers.running(hub) as (a, b):
            pa, pb = await asyncio.gather(
                peers.offer(a, peers.SERIAL, good), peers.offer(b, peers.SECOND, bad)
            )
            await asyncio.gather(
                peers.transfer(hub, client, a, peers.HOST, pa),
                peers.transfer(hub, client, b, peers.PEER, pb),
            )
            first, (reason, detail) = await asyncio.gather(qa.get(), errors.get())
            assert reason == "rejected" and detail is not None
            assert (detail.stage, detail.code, detail.track) == (
                "remux",
                "source_picture_packets",
                "video",
            )
            assert detail.video_size is None and detail.accepted_frames is None
            assert hub.native_conversion_failure(peers.SERIAL) is None
            assert not hub.native_failure_counts(peers.SERIAL)
            assert qb.empty() and not list(enrolled[1].motion.directory.glob("*.mp4"))
            await peers.transfer(
                hub, client, b, peers.PEER, await peers.offer(b, peers.SECOND, good, 10)
            )
            second = await qb.get()
            assert first.info.video_points == second.info.video_points == 40
            assert first.info.audio_blocks == second.info.audio_blocks == 55
            assert hub.native_conversion_failure(peers.SECOND) is None
            assert hub.native_failure_counts(peers.SECOND) == {"remux": 1}
            assert short_probe == [(0, 0)] * 5 and errors.empty()

    asyncio.run(asyncio.wait_for(run(), 15))
