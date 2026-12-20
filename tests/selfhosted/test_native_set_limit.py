"""Offline recording budgets: synthetic native uploads, reports and media only."""

# ruff: noqa: SLF001 -- exercise the private upload window and generated-video helpers.
from __future__ import annotations

import asyncio
import json
import os
import sys

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.selfhosted import NativeMotionClip, _native_upload as native
from pyezvizapi.streaming import native_recording as worker
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    _KEY,
    _save,
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire
from .test_native_motion import config, drained, running, upload
from .test_native_motion_example import example, settings as settings  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")
MIB = 1024**2


@pytest.mark.parametrize("bad", [False, True, 0, -1, 1.5, "64", None, 80 * MIB + 1])
def test_invalid_operator_limits_are_rejected_before_use(contexts, tmp_path, bad):
    with pytest.raises(ValueError, match="max_set_bytes"):
        wire.server_for(contexts[1], max_set_bytes=bad)
    missing = tmp_path / "absent"
    with pytest.raises(ValueError, match="max_set_bytes"):
        worker.inspect_native_recording(missing, max_set_bytes=bad)
    with pytest.raises(ValueError, match="max_set_bytes"):
        worker.record_native_clip(missing, media_key=_KEY, max_set_bytes=bad)


def test_example_and_server_limits_are_per_instance(settings, media_support):
    def build():
        return example.make_server(
            example.read_config(settings),
            enable=False,
            connected=lambda *_: None,
            error=lambda _: None,
        )

    default = build()
    settings.write_text(settings.read_text() + "max_set_bytes = 16777216\n")
    assert build()._max_set_bytes == 16 * MIB
    assert default._max_set_bytes == 64 * MIB
    settings.write_text(settings.read_text().replace("16777216", "true"))
    with pytest.raises(ValueError, match="max_set_bytes"):
        build()


def test_default_window_accepts_exactly_64_mib_but_not_one_byte_more(tmp_path):
    async def run():
        window = wire.new_window(tmp_path)
        full = wire.BLOB.ljust(4 * MIB, b"x")
        final = wire.BLOB
        for start in (0, 7, 14):
            wire.grant(
                window,
                sequence=1 + start // 7,
                requestTime=wire.NOW + start * 5000,
                sliceNum=min(7, 17 - start),
            )
        with pytest.raises(native.Refuse):
            await wire.fill(window, wire.BUCKET, blob=full + b"x")
        for index in range(16):
            part = full if index < 15 else full[: -len(final)]
            await wire.fill(window, wire.BUCKET + index, sequence=10 + index, blob=part)
        with pytest.raises(native.Refuse, match="budget"):
            await wire.fill(window, wire.BUCKET + 16, sequence=26, blob=final + b"x")
        assert window.committed == 64 * MIB - len(final) and window.reserved == 0
        await wire.fill(window, wire.BUCKET + 16, sequence=26, blob=final)
        assert window.committed == 64 * MIB
        async with window.sealed(retain=True) as source:
            assert (source / "manifest.json").is_file()
        assert not list(tmp_path.iterdir())

    asyncio.run(run())


def test_reservations_share_the_budget_with_committed_parts(tmp_path):
    async def run():
        window = wire.new_window(tmp_path, max_set_bytes=3 * len(wire.BLOB) - 1)
        wire.grant(window)
        await wire.fill(window, wire.BUCKET)
        async with window.io:
            pending = asyncio.create_task(wire.fill(window, wire.BUCKET + 1, sequence=3))
            await asyncio.sleep(0)
            assert window.committed == window.reserved == len(wire.BLOB)
            with pytest.raises(native.Refuse, match="budget"):
                await wire.fill(window, wire.BUCKET + 2, sequence=4)
        await pending
        assert window.reserved == 0 and window.committed == 2 * len(wire.BLOB)
        await window.close()

    asyncio.run(asyncio.wait_for(run(), 5))


@pytest.mark.parametrize("over", [True, False])
def test_automatic_limit_covers_diagnostics_and_verified_output(
    tmp_path, contexts, movie, monkeypatch, over
):
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[str] = []
    seen: list[int] = []
    read = worker.read_parts

    def observe(source, limit):
        seen.append(limit)
        return read(source, limit)

    monkeypatch.setattr(worker, "read_parts", observe)

    async def run():
        tmp_path.chmod(0o700)
        options = config(
            tmp_path,
            trigger="native_request",
            retain_media=True,
            on_clip=clips.append,
            on_error=errors.append,
            idle_seconds=10 if over else 0.05,
        )
        limit = sum(map(len, movie)) + (len(wire.BLOB) - 1 if over else 0)
        async with running(tls, options, max_set_bytes=limit) as (server, peer):
            if over:
                # Two confirmed, playable parts must not escape as a partial clip.
                with pytest.raises(asyncio.IncompleteReadError):
                    await upload(server, peer, client, [*movie, wire.BLOB])
            else:
                await upload(server, peer, client, movie)
            await drained(server)
        diagnostic = tmp_path / "diagnostic-media"
        if over:
            assert errors == ["incomplete"] and not clips and not seen
            assert not diagnostic.exists() and not list(tmp_path.glob("*.mp4"))
        else:
            assert not errors and len(clips) == 1 and seen == [limit]
            assert clips[0].info.verified_size == (160, 128)
            assert sum(p.stat().st_size for p in diagnostic.glob("*.bin")) == limit
        assert not list(tmp_path.glob(".pending-*"))

    asyncio.run(asyncio.wait_for(run(), 12))


def test_manifest_cannot_raise_the_local_read_or_conversion_limit(tmp_path, movie):
    source = tmp_path / "input"
    dest = tmp_path / "output.mp4"
    manifest = _save(source, movie)
    manifest["max_set_bytes"] = 80 * MIB
    (source / "manifest.json").write_text(json.dumps(manifest))
    total = sum(map(len, movie))
    with pytest.raises(PyEzvizError, match="Recording size limit"):
        worker.inspect_native_recording(source, max_set_bytes=total - 1)
    with pytest.raises(PyEzvizError, match="Recording size limit"):
        worker.record_native_clip(source, media_key=_KEY, destination=dest, max_set_bytes=total - 1)
    assert not dest.exists()
    assert worker.inspect_native_recording(source, max_set_bytes=total).parts == 2
    assert worker.record_native_clip(source, media_key=_KEY, max_set_bytes=80 * MIB).parts == 2


def test_mp4_final_size_cannot_spend_unused_set_budget(tmp_path, movie, monkeypatch):
    source = tmp_path / "input"
    _save(source, movie)
    dest = tmp_path / "output.mp4"

    def oversized_trailer(clear, _time, _decoded, fd, limit):
        assert limit == len(clear) + 2 * MIB
        os.ftruncate(fd, limit)

    monkeypatch.setattr(worker.av, "_mux", oversized_trailer)
    with pytest.raises(PyEzvizError, match="Native MP4 remux failed"):
        worker.record_native_clip(source, media_key=_KEY, destination=dest, max_set_bytes=80 * MIB)
    assert not dest.exists()
