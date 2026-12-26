"""Optional, coarse timing for rejected seams; independent pre-ticket form counts."""

# ruff: noqa: SLF001 -- drive the same sealed worker and inspect its cleanup.
from __future__ import annotations

import asyncio
from dataclasses import FrozenInstanceError, replace
import struct
import sys

import pytest

from pyezvizapi import selfhosted
from pyezvizapi.selfhosted import _native_upload as native
from pyezvizapi.streaming.media.rtp_timing import _pack_header, _pes
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire, test_native_hub as h, test_native_motion as motion
from .test_native_hub import cameras as cameras  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


@pytest.mark.parametrize("invalid", [1, "true", None])
def test_observation_requires_explicit_boolean(tmp_path, invalid):
    assert motion.config(tmp_path).observe_boundaries is False
    with pytest.raises(ValueError, match="observe_boundaries"):
        motion.config(tmp_path, observe_boundaries=invalid)


def _picture(ticks):
    # No decodable picture: this measurement must not need a codec or media key.
    header = struct.pack("<4sIHHHBBII16x", b"IMKH", 0x101, 2, 5, 0, 0, 0, 0, 0)
    return header + _pack_header(ticks - 9000) + _pes(ticks, 0xE0, b"synthetic")


@pytest.mark.parametrize(
    ("ticks", "step"),
    [
        (-1, "nonpositive"),
        (0, "nonpositive"),
        (1, "under_250_ms"),
        (22499, "under_250_ms"),
        (22500, "250_ms_to_under_1_s"),
        (89999, "250_ms_to_under_1_s"),
        (90000, "at_least_1_s"),
    ],
)
def test_relative_step_bands_never_make_a_discontinuous_set_playable(tmp_path, ticks, step):
    async def run():
        window = wire.new_window(tmp_path, observe_boundaries=True)
        wire.grant(window)
        # Arrival order reversed. Both labels are off but start_label takes priority.
        start = wire.BUCKET * 5000
        await wire.fill(
            window, wire.BUCKET + 1, blob=_picture(180000 + ticks), begintime=start + 9000
        )
        await wire.fill(
            window, wire.BUCKET, blob=_picture(180000), sequence=3, endtime=start + 2000
        )
        with pytest.raises(native.DiscontinuousSet, match=r"^gap$") as exc:
            await window.close(retain=True)
        item = exc.value.failure
        assert (item.code, item.part) == ("start_label", 2)
        assert item.boundary is not None
        assert (item.boundary.previous_end_early_seconds, item.boundary.start_late_seconds) == (
            2,
            4,
        )
        assert (item.boundary.video_step, item.boundary.audio_step) == (step, None)
        with pytest.raises(FrozenInstanceError):
            setattr(item.boundary, "video_step", None)  # noqa: B010
        assert not list(tmp_path.iterdir())

    asyncio.run(run())


@pytest.mark.parametrize("case", ["off", "tampered", "missing", "malformed", "mismatch", "skip"])
def test_unavailable_timing_cannot_replace_the_first_error(tmp_path, case):
    async def run():
        window = wire.new_window(tmp_path, observe_boundaries=case != "off")
        wire.grant(window)
        await wire.fill(
            window, wire.BUCKET, blob=_picture(180000), endtime=wire.BUCKET * 5000 + 3000
        )
        bucket = wire.BUCKET + (2 if case == "skip" else 1)
        blob = _picture(189000)
        if case == "malformed":
            blob = blob[:40] + b"not a packet"
        await wire.fill(window, bucket, blob=blob, sequence=3, crypt=2 if case == "mismatch" else 1)
        path = window.private / window.name(window.slots[bucket])
        if case == "tampered":
            path.write_bytes(_picture(190000))
        if case == "missing":
            path.unlink()
        with pytest.raises(native.DiscontinuousSet, match=r"^gap$") as exc:
            await window.close(retain=True)
        d = exc.value.failure
        if case == "skip":
            assert (d.code, d.part, d.boundary) == ("slot_gap", 2, None)
        else:
            assert (d.code, d.part) == ("end_label", 1)
            expected = None if case == "off" else selfhosted.NativeLabelBoundary(1, 0, None, None)
            assert d.boundary == expected
        assert not list(tmp_path.iterdir())

    asyncio.run(run())


@pytest.mark.parametrize("retain", [True, False])
def test_opt_in_observation_is_local_and_clears_on_recovery(cameras, contexts, movie, retain):
    client, tls = contexts

    async def run():
        callbacks = []
        hub: selfhosted.NativeRecordingHub
        enrolled, (clips, other) = h.collect(cameras)
        config = replace(
            enrolled[0].motion,
            observe_boundaries=True,
            finish_policy="on_idle",
            retain_media=retain,
            idle_seconds=0.25,
            on_error=lambda reason: callbacks.append((reason, hub.native_set_failure(h.SERIAL))),
        )
        enrolled[0] = replace(enrolled[0], motion=config)
        hub = h.hub_for(tls, enrolled)
        async with h.running(hub) as (a, b):
            server = hub._cameras[h.SERIAL]
            reply, first = await wire.offer(hub, a)
            for i, blob in enumerate(movie):
                info = wire.metadata(server._window, first + i, blob)
                if i:
                    info["begintime"] += 1000
                ticket = reply["uploadVideoUrlInfos"][i]["fields"]["ticket"]
                body = wire.http(wire.form(ticket, info, blob))
                await h.transfer(hub, client, a, h.HOST, [(body, wire.report(info), i + 2)])
            await motion.drained(server)
            failure = hub.native_set_failure(h.SERIAL)
            assert failure is not None and failure.code == "start_label" and failure.part == 2
            assert failure.boundary == selfhosted.NativeLabelBoundary(
                0, 1, "under_250_ms", "250_ms_to_under_1_s"
            )
            assert callbacks == [("rejected", failure)] and clips.empty()
            assert not list(config.directory.rglob("*.mp4"))
            assert not list(config.directory.rglob("manifest.json"))
            assert bool(list(config.directory.rglob("*.bin"))) == retain
            assert hub.native_set_failure(h.SECOND) is None
            await h.transfer(hub, client, b, h.PEER, await h.offer(b, h.SECOND, movie))
            assert (await other.get()).info.video_points == 40
            assert hub.native_set_failure(h.SERIAL) == failure
            await h.transfer(hub, client, a, h.HOST, await h.offer(a, h.SERIAL, movie, seq=50))
            assert (await clips.get()).info.video_points == 40
            assert hub.native_set_failure(h.SERIAL) is None

    asyncio.run(asyncio.wait_for(run(), 12))


def test_form_bands_do_not_spend_tickets_or_reset_idle(cameras, contexts, movie):
    client, tls = contexts

    async def run():
        enrolled, (clips, _) = h.collect(cameras)
        hub = h.hub_for(tls, enrolled)
        async with h.running(hub) as (a, _):
            pair = await h.offer(a, h.SERIAL, movie)
            server = hub._cameras[h.SERIAL]
            assert server._motion and server._motion.capture
            last = server._motion.capture.last
            for excess in (1, 8192, 8193, 65536, 65537, 262144, 262145, 1048576, 1048577):
                size = str(native.MAX_FORM_BYTES + excess).encode()
                packet = wire.http(b"x").replace(b"Length: 1", b"Length: " + size)
                assert (await wire.post(hub, client, packet)).startswith(b"HTTP/1.1 400 ")
            assert server._motion.capture.last == last
            assert hub.native_http_size_counts(h.SERIAL) == {"too_large": 9}
            assert hub.native_failure_counts(h.SERIAL) == {"http": 9}
            assert not hub.native_http_oversize_counts(h.SECOND)
            assert not hub.native_upload_failure_counts(h.SERIAL)
            hub.native_http_oversize_counts(h.SERIAL).clear()
            assert hub.native_http_oversize_counts(h.SERIAL) == {
                "up_to_8_kib": 2,
                "over_8_to_64_kib": 2,
                "over_64_to_256_kib": 2,
                "over_256_kib_to_1_mib": 2,
                "over_1_mib": 1,
            }
            server._http_oversizes["over_1_mib"] = 2**31 - 1
            server._record_oversize(2000000)
            assert hub.native_http_oversize_counts(h.SERIAL)["over_1_mib"] == 2**31 - 1
            await h.transfer(hub, client, a, h.HOST, pair)
            assert (await clips.get()).info.parts == 2

    asyncio.run(asyncio.wait_for(run(), 10))
