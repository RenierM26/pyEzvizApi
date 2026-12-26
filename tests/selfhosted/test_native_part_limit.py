"""Per-camera native part limits, using only synthetic peers and media."""

# ruff: noqa: SLF001 -- native upload window and loopback fixtures.
from __future__ import annotations

import asyncio
from dataclasses import replace
import json
import sys

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.selfhosted import _native_upload as native
from pyezvizapi.streaming import native_recording as worker
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    _KEY,
    _save,
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire, test_native_hub as h
from .test_native_hub import cameras as cameras  # noqa: PLC0414
from .test_native_motion_example import example, settings as settings  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")
MIB = 1024**2


@pytest.mark.parametrize("bad", [True, False, 0, -1, 1.5, "16", None, 16 * MIB + 1])
def test_part_limit_is_a_bounded_operator_integer(contexts, tmp_path, bad):
    with pytest.raises(ValueError, match="max_part_bytes"):
        wire.server_for(contexts[1], max_part_bytes=bad)
    with pytest.raises(ValueError, match="max_part_bytes"):
        worker.inspect_native_recording(tmp_path, max_part_bytes=bad)
    with pytest.raises(ValueError, match="max_part_bytes"):
        worker.record_native_clip(tmp_path, media_key=_KEY, max_part_bytes=bad)


def test_example_limit_does_not_increase_total(settings, media_support):
    settings.write_text(settings.read_text() + "max_part_bytes = 16777216\n")
    server = example.make_server(
        example.read_config(settings), enable=False, connected=lambda *_: None, error=lambda _: None
    )
    assert server._max_part_bytes == 16 * MIB
    assert server._max_set_bytes == 64 * MIB


def test_large_part_does_not_borrow_from_next_part(tmp_path):
    async def run():
        blob = wire.BLOB.ljust(5 * MIB, b"x")
        window = wire.new_window(
            tmp_path, max_part_bytes=len(blob), max_set_bytes=len(blob) + len(wire.BLOB)
        )
        wire.grant(window)
        with pytest.raises(native.Refuse):
            await wire.fill(window, wire.BUCKET, blob=blob + b"x")
        assert window.committed == window.reserved == 0
        await wire.fill(window, wire.BUCKET, blob=blob)
        with pytest.raises(native.Refuse, match="budget"):
            await wire.fill(window, wire.BUCKET + 1, sequence=3, blob=wire.BLOB + b"x")
        await wire.fill(window, wire.BUCKET + 1, sequence=3)
        assert window.committed == window.max_set_bytes and window.reserved == 0
        async with window.sealed(retain=True) as source:
            with pytest.raises(PyEzvizError, match="Recording size limit"):
                worker.inspect_native_recording(source)
            parts, _ = worker.read_parts(source, window.max_set_bytes, window.max_part_bytes)
            assert parts == [blob[40:], wire.BLOB[40:]]
        assert not list(tmp_path.iterdir())

    asyncio.run(run())


def test_manifest_cannot_override_local_part_limit(tmp_path, movie):
    source = tmp_path / "set"
    target = tmp_path / "result.mp4"
    manifest = _save(source, movie)
    manifest["max_part_bytes"] = 16 * MIB
    (source / "manifest.json").write_text(json.dumps(manifest))
    largest = max(map(len, movie))
    with pytest.raises(PyEzvizError, match="Recording size limit"):
        worker.inspect_native_recording(source, max_part_bytes=largest - 1)
    with pytest.raises(PyEzvizError, match="Recording size limit"):
        worker.record_native_clip(
            source, media_key=_KEY, destination=target, max_part_bytes=largest - 1
        )
    assert not target.exists()
    assert worker.inspect_native_recording(source, max_part_bytes=largest).parts == len(movie)
    assert worker.record_native_clip(source, media_key=_KEY, max_part_bytes=largest).parts == len(
        movie
    )


def test_http_and_playback_limits_are_per_camera(cameras, contexts, movie):
    client, tls = contexts

    async def run():
        enrolled, (clips, other) = h.collect(cameras)
        enrolled = [replace(enrolled[0], max_part_bytes=8 * MIB), enrolled[1]]
        hub = h.hub_for(tls, enrolled)
        async with h.running(hub) as (a, b):
            first = await h.offer(a, h.SERIAL, movie)
            second = await h.offer(b, h.SECOND, movie)
            for serial, address, limit in [
                (h.SERIAL, h.HOST, 8 * MIB),
                (h.SECOND, h.PEER, 4 * MIB),
            ]:
                size = str(limit + 8193).encode()
                request = wire.http(b"x").replace(b"Length: 1", b"Length: " + size)
                response = await wire.post(hub, client, request, local_addr=(address, 0))
                assert response.startswith(b"HTTP/1.1 400 ")
                assert hub.native_http_oversize_counts(serial) == {"up_to_8_kib": 1}
                assert not hub.native_upload_failure_counts(serial)
            await h.transfer(hub, client, a, h.HOST, first)
            await h.transfer(hub, client, b, h.PEER, second)
            assert (await clips.get()).info.video_points == 40
            assert (await other.get()).info.video_points == 40

    asyncio.run(asyncio.wait_for(run(), 12))
