"""A camera may change audio profile between events without affecting its peer."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import sys

import pytest

from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)
from tests.streaming.test_native_recording_audio import header, profile
from tests.streaming.test_native_recording_codecs import avc as avc  # noqa: PLC0414

from . import test_native_hub as h
from .test_native_hub import cameras as cameras, contexts as contexts  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


def test_mixed_recordings_reject_missing_declared_audio_and_recover(cameras, contexts, movie, avc):
    client, tls = contexts
    silent, _ = profile(movie)
    stereo, _ = profile(avc, 44100, 2, 450)
    mono, _ = profile(movie, 8000, 1)
    missing = [header(p, 0x2001, 1, 8000) for p in silent]

    async def run():
        enrolled, (left, right) = h.collect(cameras)
        errors: asyncio.Queue[str] = asyncio.Queue()
        enrolled[1] = replace(
            enrolled[1], motion=replace(enrolled[1].motion, on_error=errors.put_nowait)
        )
        hub = h.hub_for(tls, enrolled, max_conversions=2)
        async with h.running(hub) as (a, b):

            async def capture(x, y, seq):
                a_parts, b_parts = await asyncio.gather(
                    h.offer(a, h.SERIAL, x, seq), h.offer(b, h.SECOND, y, seq)
                )
                await asyncio.gather(
                    h.transfer(hub, client, a, h.HOST, a_parts),
                    h.transfer(hub, client, b, h.PEER, b_parts),
                )

            await capture(silent, stereo, 1)
            first, second = await asyncio.gather(left.get(), right.get())
            assert first.info.audio_blocks == 0 and first.info.verified_audio_channels is None
            assert (
                second.info.verified_audio_sample_rate,
                second.info.verified_audio_channels,
            ) == (44100, 2)

            await capture(mono, missing, 10)
            third, reason = await asyncio.gather(left.get(), errors.get())
            assert (third.info.verified_audio_sample_rate, third.info.verified_audio_channels) == (
                8000,
                1,
            )
            assert reason == "rejected" and right.empty()
            issue = hub.native_timeline_failure(h.SECOND)
            assert issue is not None and (issue.code, issue.track) == ("missing_track", "audio")
            assert list(second.path.parent.glob("*.mp4")) == [second.path]

            await capture(stereo, silent, 20)
            last, recovered = await asyncio.gather(left.get(), right.get())
            assert last.info.verified_audio_channels == 2 and recovered.info.audio_blocks == 0
            assert hub.native_timeline_failure(h.SECOND) is None
            assert hub.native_failure_counts(h.SECOND) == {"timeline": 1}
            assert not hub.native_failure_counts(h.SERIAL) and errors.empty()

    asyncio.run(run())
