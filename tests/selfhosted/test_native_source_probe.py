"""Isolate native input probe failures from the MP4 writer and decoder."""

# ruff: noqa: SLF001 -- generated recordings and synthetic stream metadata.
from __future__ import annotations

import asyncio
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, replace
import sys
from types import SimpleNamespace
from unittest.mock import sentinel

import pytest

from pyezvizapi import selfhosted
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import _native_av as av
from tests.streaming import test_native_recording as fixture
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)
from tests.streaming.test_native_recording_uhd import _stream

from . import test_native_hub as peers
from .test_native_hub import cameras as cameras  # noqa: PLC0414


@pytest.mark.parametrize(
    ("problem", "code", "track"),
    [
        ("empty", "source_tracks", None),
        ("extra", "source_tracks", None),
        ("two_video", "source_tracks", None),
        ("video", "source_codec", "video"),
        ("audio", "source_codec", "audio"),
        ("no_width", "source_geometry", "video"),
        ("no_height", "source_geometry", "video"),
        ("wide", "source_geometry", "video"),
        ("tall", "source_geometry", "video"),
    ],
)
def test_source_probe_identifies_first_failed_check(monkeypatch, problem, code, track):
    reader = _stream(3840, 2160)
    streams = reader.streams
    video = streams.video[0].codec_context
    audio = streams.audio[0].codec_context
    if problem == "empty":
        streams.clear()
    elif problem == "extra":
        streams.append(object())
    elif problem == "two_video":
        streams.video.extend(streams.audio)
        streams.audio.clear()
    elif problem == "video":
        video.name = audio.name = "untrusted"
        video.width = 0
    elif problem == "audio":
        audio.name = "untrusted"
        video.width = 0
    elif problem in ("no_width", "wide"):
        video.width = 0 if problem == "no_width" else 3841
    else:
        video.height = 0 if problem == "no_height" else 2161

    backend = SimpleNamespace(open=lambda *_a, **_kw: nullcontext(reader))
    monkeypatch.setattr(av, "import_module", lambda _name: backend)
    message = (
        "Expected one audio and one video track"
        if code == "source_tracks"
        else "Unsupported codec or geometry"
    )
    with av.conversion_checks(av.ConversionProgress()) as check:
        with pytest.raises(PyEzvizError, match=message):
            av._source(b"", sentinel.timeline)
        assert check == av.ConversionProgress(code, track)
        # Both later phases reuse the same stream checks. Their codes must
        # not imply an initial source failure, even with the same bad data.
        av.checking("mp4_write")
        with pytest.raises(PyEzvizError, match=message):
            av._streams(reader)
        assert check == av.ConversionProgress("mp4_write")
        av.checking("mp4_decode")
        with pytest.raises(PyEzvizError, match=message):
            av._decode(b"", "mp4")
        assert check == av.ConversionProgress("mp4_decode")


@pytest.mark.parametrize("operation", ["open", "enter", "close"])
def test_source_reader_lifetime(monkeypatch, operation):
    @contextmanager
    def container():
        if operation == "enter":
            raise OSError("private error")
        yield _stream(3840, 2160)
        raise OSError("private error")

    def open_source(*_args, **_kwargs):
        if operation == "open":
            raise OSError("private error")
        return container()

    backend = SimpleNamespace(open=open_source)
    monkeypatch.setattr(av, "import_module", lambda _name: backend)
    with av.conversion_checks(av.ConversionProgress()) as check:
        with pytest.raises(OSError, match="private error"):
            av._source(b"", sentinel.timeline)
        assert check == av.ConversionProgress(
            "source_close" if operation == "close" else "source_open"
        )


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")
def test_probe_failure_stays_on_one_camera(cameras, contexts, movie, monkeypatch, caplog):
    client, tls = contexts
    backend = pytest.importorskip("av")
    real_open = backend.open
    longer = fixture._movie(part_count=5)
    long_size = sum(len(part[40:]) for part in longer)
    assert long_size > sum(len(part[40:]) for part in movie)

    def open_media(file, *args, **kwargs):
        # Only the longer input has an unsupported audio codec. Let PyAV
        # handle both passes of the shorter recording and the retry.
        if kwargs.get("format") == "mpeg" and file.getbuffer().nbytes == long_size:
            reader = _stream(160, 128)
            reader.streams.audio[0].codec_context.name = "private codec value"
            return nullcontext(reader)
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(backend, "open", open_media)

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
            pa, pb = await asyncio.gather(
                peers.offer(a, peers.SERIAL, movie), peers.offer(b, peers.SECOND, longer)
            )
            await asyncio.gather(
                peers.transfer(hub, client, a, peers.HOST, pa),
                peers.transfer(hub, client, b, peers.PEER, pb),
            )
            good, (reason, detail) = await asyncio.gather(qa.get(), errors.get())
            assert reason == "rejected" and detail is not None
            assert asdict(detail) == dict(
                stage="remux",
                code="source_codec",
                track="audio",
                accepted_frames=None,
                video_size=None,
            )
            assert "private codec value" not in repr(detail) + caplog.text
            assert qb.empty() and not list(enrolled[1].motion.directory.glob("*.mp4"))
            assert hub.native_conversion_failure(peers.SERIAL) is None
            assert hub.native_failure_counts(peers.SERIAL) == {}
            assert hub.native_failure_counts(peers.SECOND) == {"remux": 1}
            await peers.transfer(
                hub, client, b, peers.PEER, await peers.offer(b, peers.SECOND, movie, 10)
            )
            assert (await qb.get()).info.video_points == good.info.video_points > 0
            assert hub.native_conversion_failure(peers.SECOND) is None
            assert errors.empty()

    asyncio.run(asyncio.wait_for(run(), 15))
