"""Conversion diagnostics on generated inputs; no private payloads or credentials."""

# ruff: noqa: SLF001 -- generated fixtures and internal media guard boundaries.
from __future__ import annotations

import asyncio
from dataclasses import FrozenInstanceError, asdict, replace
from fractions import Fraction
import os
import sys
from types import SimpleNamespace

import pytest

from pyezvizapi import selfhosted
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import _native_av as av, native_recording as recorder
from tests.streaming import test_native_recording as fixture
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import test_native_hub as peers, test_native_motion as motion
from .test_native_hub import cameras as cameras  # noqa: PLC0414

_LINUX = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


@pytest.mark.parametrize(("width", "height", "count"), [(3840, 2160, 800), (1920, 1080, 3200)])
def test_video_work_limit_exact_boundary(width, height, count):
    # No 4K buffers in the unit test: only exercise the existing work accounting.
    data = av._Decoded()
    frame = SimpleNamespace(
        pts=0,
        time_base=Fraction(1, 15),
        is_corrupt=False,
        width=width,
        height=height,
        format=SimpleNamespace(name="yuv420p"),
        key_frame=True,
        planes=(),
    )
    with av.conversion_checks(av.ConversionProgress()) as check:
        for pos in range(count):
            frame.pts = pos
            data.accept(frame)
        assert data.pixel_work == av.MAX_PIXEL_WORK
        frame.pts = count
        with pytest.raises(PyEzvizError, match="pixel-work" if count == 800 else "video format"):
            data.accept(frame)
        assert check.code == ("pixel_work_limit" if count == 800 else "video_format")
        assert check.track == "video" and check.accepted_frames == len(data.video) == count
        assert check.video_size == ((3840, 2160) if count == 800 else None)
        assert data.pixel_work == av.MAX_PIXEL_WORK


@_LINUX
@pytest.mark.parametrize(
    ("operation", "stage", "code"),
    [
        ("prepare", "remux", "source_layout"),
        ("_streams", "remux", "source_probe"),
        ("_units", "remux", "source_decode"),
        ("_mux", "remux", "mp4_write"),
        ("_decode", "decode", "mp4_decode"),
    ],
)
def test_rejection_location_and_private_callback(
    contexts, tmp_path, movie, monkeypatch, caplog, operation, stage, code
):
    backend = pytest.importorskip("av")
    tmp_path.chmod(0o700)
    client, tls = contexts

    def fail(*_args):
        raise backend.error.PatchWelcomeError(1163346256, "sensitive codec detail")

    async def run():
        outcomes: list[tuple[str, selfhosted.NativeConversionFailure | None]] = []

        def on_error(reason):
            outcomes.append((reason, server.native_conversion_failure()))

        settings = motion.config(tmp_path, trigger="native_request", on_error=on_error)
        async with motion.running(tls, settings) as (server, peer):
            assert server.native_conversion_failure() is None
            with monkeypatch.context() as patch:
                patch.setattr(av, operation, fail)
                await motion.upload(server, peer, client, movie)
                await motion.drained(server)
            assert len(outcomes) == 1
            reason, detail = outcomes[0]
            assert reason == "rejected" and isinstance(detail, selfhosted.NativeConversionFailure)
            assert server.native_timeline_failure() is None
            assert server.native_failure_counts() == {stage: 1}
            assert asdict(detail) == dict(
                stage=stage, code=code, track=None, accepted_frames=None, video_size=None
            )
            with pytest.raises(FrozenInstanceError):
                detail.track = "video"  # type: ignore[misc]  # frozen at runtime
            assert not list(tmp_path.glob("*.mp4"))
            assert "sensitive codec detail" not in repr(detail) + caplog.text
        assert server.native_conversion_failure() == detail

    asyncio.run(asyncio.wait_for(run(), 12))


@_LINUX
def test_two_cameras_keep_distinct_diagnostics_and_clear_on_success(
    cameras, contexts, movie, monkeypatch
):
    client, tls = contexts
    # The same generated frames and audio on both cameras; only the longer
    # sequence crosses this deliberately small work budget.
    short = movie
    longer = fixture._movie(part_count=5)
    counts = av.timeline([part[40:] for part in short])
    budget = len(counts.video) * 160 * 128
    monkeypatch.setattr(av, "MAX_PIXEL_WORK", budget)

    async def run():
        enrolled, (qa, qb) = peers.collect(cameras)
        errors: asyncio.Queue[tuple[str, selfhosted.NativeConversionFailure | None]] = (
            asyncio.Queue()
        )

        def failed(reason):
            errors.put_nowait((reason, hub.native_conversion_failure(peers.SECOND)))

        enrolled[1] = replace(enrolled[1], motion=replace(enrolled[1].motion, on_error=failed))
        hub = peers.hub_for(tls, enrolled, max_conversions=2)
        async with peers.running(hub) as (a, b):
            assert hub.native_conversion_failure(peers.SECOND) is None
            pa, pb = await asyncio.gather(
                peers.offer(a, peers.SERIAL, short), peers.offer(b, peers.SECOND, longer)
            )
            await asyncio.gather(
                peers.transfer(hub, client, a, peers.HOST, pa),
                peers.transfer(hub, client, b, peers.PEER, pb),
            )
            valid, (reason, detail) = await asyncio.gather(qa.get(), errors.get())
            assert valid.info.video_points == len(counts.video) and reason == "rejected"
            assert isinstance(detail, selfhosted.NativeConversionFailure)
            assert asdict(detail) == dict(
                stage="remux",
                code="pixel_work_limit",
                track="video",
                accepted_frames=len(counts.video),
                video_size=(160, 128),
            )
            assert qb.empty() and not list(enrolled[1].motion.directory.glob("*.mp4"))
            assert hub.native_timeline_failure(peers.SECOND) is None
            assert hub.native_conversion_failure(peers.SERIAL) is None
            assert hub.native_failure_counts(peers.SERIAL) == {}
            assert hub.native_failure_counts(peers.SECOND) == {"remux": 1}
            await peers.transfer(
                hub, client, b, peers.PEER, await peers.offer(b, peers.SECOND, short, 10)
            )
            assert (await qb.get()).info.video_points == len(counts.video)
            assert hub.native_conversion_failure(peers.SECOND) is None
            assert hub.native_failure_counts(peers.SECOND) == {"remux": 1} and errors.empty()

    asyncio.run(asyncio.wait_for(run(), 15))


@_LINUX
def test_unchanged_errors_and_no_cross_stage_leak(movie, tmp_path, monkeypatch):
    source = tmp_path / "input"
    fixture._save(source, movie)
    progress = recorder._MediaProgress()
    with monkeypatch.context() as patch:
        patch.setattr(av, "MAX_PIXEL_WORK", 160 * 128)
        with pytest.raises(PyEzvizError, match="Decoded video pixel-work limit exceeded"):
            recorder._verified_mp4(source, fixture._KEY, recorder.DEFAULT_MAX_SET_BYTES, progress)
    assert progress.conversion.code == "pixel_work_limit"
    assert progress.conversion.accepted_frames == 1
    with pytest.raises(PyEzvizError, match="configured media key"):
        recorder._verified_mp4(source, b"", recorder.DEFAULT_MAX_SET_BYTES, progress)
    assert progress.stage == "decrypt" and progress.conversion.code is None
    recorder._verified_mp4(source, fixture._KEY, recorder.DEFAULT_MAX_SET_BYTES, progress)
    assert progress.conversion.code is None


@pytest.mark.parametrize(
    ("fields", "code", "track", "count"),
    [
        ({"pts": None}, "frame_timing", "video", None),
        ({"samples": 1024, "pts": 1, "sample_rate": 8000}, "audio_format", "audio", 0),
        ({"width": 4096, "height": 2160, "pts": 1}, "video_format", "video", 0),
    ],
)
def test_frame_failure_is_scoped_to_its_conversion(fields, code, track, count):
    bad = SimpleNamespace(time_base=Fraction(1, 15), is_corrupt=False, **fields)
    outer = av.ConversionProgress()
    with av.conversion_checks(outer):
        av.checking("mp4_write")
        inner = av.ConversionProgress()
        with pytest.raises(PyEzvizError), av.conversion_checks(inner):
            av._Decoded().accept(bad)
        assert inner == av.ConversionProgress(code, track, count)
        av.checking("mp4_decode")
    av.checking("mp4_clock")
    assert outer == av.ConversionProgress("mp4_decode")


@_LINUX
@pytest.mark.parametrize(
    ("code", "stage", "message"),
    [
        ("source_clock", "remux", "Source frames do not match packet clocks"),
        ("mp4_size", "remux", "Native MP4 size limit"),
        ("mp4_index", "remux", "Missing front MP4 index"),
        ("mp4_media", "decode", "MP4 decoded media differs from source"),
        ("mp4_clock", "decode", "MP4 altered the source timeline"),
    ],
)
def test_real_guards_keep_their_existing_errors(tmp_path, movie, monkeypatch, code, stage, message):
    source = tmp_path / "source"
    # The two-part fixture can stay in FFmpeg's output buffer until close.
    # Use five parts to exercise the per-packet size check before the trailer.
    payload = fixture._movie(part_count=5) if code == "mp4_size" else movie
    fixture._save(source, payload)
    progress = recorder._MediaProgress()
    if code == "source_clock":
        original = av._units

        def shifted(data, times):
            video, audio = original(data, times)
            return ((t + 1, i, unit) for t, i, unit in video), audio

        monkeypatch.setattr(av, "_units", shifted)
    elif code == "mp4_size":
        monkeypatch.setattr(av, "MAX_MP4", 256)
    elif code == "mp4_index":

        def invalid_index(_data, _time, _frames, fd, _limit):
            os.write(fd, b"not an mp4")

        monkeypatch.setattr(av, "_mux", invalid_index)
    else:
        decode = av._decode

        def altered(data, fmt):
            frames = decode(data, fmt)
            if code == "mp4_media":
                frames.pixels.update(b"modified")
            else:
                frames.video[-1] += 1
            return frames

        monkeypatch.setattr(av, "_decode", altered)
    with pytest.raises(PyEzvizError, match=message):
        recorder._verified_mp4(source, fixture._KEY, recorder.DEFAULT_MAX_SET_BYTES, progress)
    assert progress.stage == stage and progress.conversion == av.ConversionProgress(code)


@_LINUX
def test_final_size_diagnostic_before_output_verification(movie, tmp_path, monkeypatch):
    source = tmp_path / "source"
    fixture._save(source, movie)
    progress = recorder._MediaProgress()

    def at_limit(_clear, _time, _frames, fd, limit):
        os.ftruncate(fd, limit)

    monkeypatch.setattr(av, "_mux", at_limit)
    with pytest.raises(PyEzvizError, match="Native MP4 remux failed"):
        recorder._verified_mp4(source, fixture._KEY, recorder.DEFAULT_MAX_SET_BYTES, progress)
    assert progress.stage == "remux"
    assert progress.conversion == av.ConversionProgress("mp4_size")


@_LINUX
def test_unrelated_error_clears_conversion_before_callback(
    contexts, tmp_path, movie, monkeypatch, caplog
):
    tmp_path.chmod(0o700)
    client, tls = contexts

    async def run():
        errors: list[tuple[str, selfhosted.NativeConversionFailure | None]] = []

        def failed(reason):
            errors.append((reason, server.native_conversion_failure()))

        settings = motion.config(tmp_path, trigger="native_request", on_error=failed)
        async with motion.running(tls, settings) as (server, peer):
            with monkeypatch.context() as patch:
                patch.setattr(av, "MAX_PIXEL_WORK", 160 * 128)
                await motion.upload(server, peer, client, movie)
                await motion.drained(server)
            assert len(errors) == 1 and errors[0][1] is not None
            assert errors[0][1].code == "pixel_work_limit"
            bad = [movie[0], fixture._HEADER + b"private-test-body"]
            parts = await peers.offer(peer, peers.SERIAL, bad, 10)
            await peers.transfer(server, client, peer, peers.HOST, parts)
            await motion.drained(server)
            assert len(errors) == 2 and errors[-1] == ("rejected", None)
            assert server.native_conversion_failure() is None
            assert server.native_timeline_failure().code == "part_boundary"
            assert server.native_failure_counts() == {"remux": 1, "timeline": 1}
        assert "private-test-body" not in caplog.text

    asyncio.run(asyncio.wait_for(run(), 15))
