"""Mixed video codecs on the same HTTPS listener, with only synthetic peers."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import sys

import pytest

from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)
from tests.streaming.test_native_recording_codecs import avc as avc, tagged  # noqa: PLC0414

from . import test_native_hub as h
from .test_native_hub import cameras as cameras, contexts as contexts  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


def test_clip_codec_is_not_camera_state(cameras, contexts, movie, avc):
    client, tls = contexts

    async def run():
        enrolled, (qa, qb) = h.collect(cameras)
        errors: asyncio.Queue[str] = asyncio.Queue()
        enrolled[1] = replace(
            enrolled[1], motion=replace(enrolled[1].motion, on_error=errors.put_nowait)
        )
        hub = h.hub_for(tls, enrolled, max_conversions=2)
        async with h.running(hub) as (a, b):

            async def send(left, right, seq):
                pa, pb = await asyncio.gather(
                    h.offer(a, h.SERIAL, left, seq), h.offer(b, h.SECOND, right, seq)
                )
                await asyncio.gather(
                    h.transfer(hub, client, a, h.HOST, pa), h.transfer(hub, client, b, h.PEER, pb)
                )

            await send(movie, avc, 1)
            first, second = await asyncio.gather(qa.get(), qb.get())
            assert (first.info.verified_video_codec, second.info.verified_video_codec) == (
                "hevc",
                "h264",
            )
            assert not hub.native_failure_counts(h.SERIAL) and not hub.native_failure_counts(
                h.SECOND
            )

            # The second peer labels HEVC as AVC. Its bad set must not
            # publish, change the first peer's decoder or poison a retry.
            await send(avc, tagged(movie, 1), 10)
            third, reason = await asyncio.gather(qa.get(), errors.get())
            assert reason == "rejected" and qb.empty()
            assert (third.info.verified_video_codec, third.info.verified_size) == (
                "h264",
                (320, 240),
            )
            assert list(second.path.parent.glob("*.mp4")) == [second.path]
            assert hub.native_timeline_failure(h.SERIAL) is None
            detail = hub.native_timeline_failure(h.SECOND)
            assert detail is not None and detail.code == "video_codec"
            assert hub.native_failure_counts(h.SECOND) == {"timeline": 1}

            await send(movie, movie, 20)
            last, recovered = await asyncio.gather(qa.get(), qb.get())
            assert last.info.verified_video_codec == recovered.info.verified_video_codec == "hevc"
            assert recovered.info.verified_size == (160, 128)
            assert hub.native_timeline_failure(h.SECOND) is None
            assert not hub.native_failure_counts(h.SERIAL)
            assert errors.empty()

    asyncio.run(run())
