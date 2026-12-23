"""Source decoder checkpoints on generated media, never on a physical camera."""

# ruff: noqa: SLF001 -- exercise the private source loop and conversion cursor.
from __future__ import annotations

import asyncio
from dataclasses import asdict
import sys
from types import SimpleNamespace

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.selfhosted import NativeConversionFailure, NativeMotionClip
from pyezvizapi.streaming import _native_av as native, native_recording as recording
from tests.streaming import test_native_recording as fixture
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)
from tests.streaming.test_native_recording_codecs import avc_parts

from . import test_native_motion as motion
from .test_native_motion import folder as folder  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


@pytest.mark.parametrize("codec", ["hevc", "h264"])
def test_bad_video_unit_after_valid_pictures(movie, codec):
    """Preserve timestamps and packet lengths but remove one entire coded picture."""
    av = pytest.importorskip("av")
    parts = movie if codec == "hevc" else avc_parts(movie)[0]
    raw = [p[40:] for p in parts]
    time = native.timeline(raw, video_codec=codec)
    clear = bytearray(native.clear_stream(b"".join(raw), time, fixture._KEY))
    for start, end in time.video_payloads[7]:
        clear[start:end] = bytes(end - start)
    with native.conversion_checks(native.ConversionProgress()) as check:
        with pytest.raises(av.error.InvalidDataError):
            native.prepare(bytes(clear), time)
        # These fixtures have no B-frames; the decoder has emitted seven pictures.
        assert check == native.ConversionProgress("source_decode_packet", "video", 7)


@pytest.mark.parametrize("track", ["video", "audio"])
@pytest.mark.parametrize("phase", ["setup", "unit", "packet", "flush"])
def test_buffered_decoder_failure_is_private_and_track_local(
    tmp_path, movie, monkeypatch, track, phase
):
    """Count accepted output frames, not the number of packets sent to a decoder."""
    av = pytest.importorskip("av")
    source = tmp_path / "generated"
    fixture._save(source, movie)
    progress = recording._MediaProgress()
    calls: list[bool] = []

    def fail():
        raise av.error.InvalidDataError(1, "private decoder message")

    class Buffered:
        def decode(self, packet):
            if packet is None or (phase == "packet" and len(calls) == 3):
                fail()
            calls.append(True)
            return []

    def create(codec, mode):
        if (codec == "aac") != (track == "audio"):
            return av.CodecContext.create(codec, mode)
        if phase == "setup":
            fail()
        return Buffered()

    def packet(payload):
        if phase == "unit" and len(calls) == 3:
            fail()
        return av.Packet(payload)

    backend = SimpleNamespace(
        open=av.open, CodecContext=SimpleNamespace(create=create), Packet=packet
    )
    monkeypatch.setattr(native, "import_module", lambda name: backend)
    with pytest.raises(PyEzvizError, match="Cannot convert or verify") as exc:
        recording._verified_mp4(source, fixture._KEY, recording.DEFAULT_MAX_SET_BYTES, progress)
    assert (
        len(calls)
        == {"setup": 0, "unit": 3, "packet": 3, "flush": 55 if track == "audio" else 40}[phase]
    )
    assert progress.stage == "remux"
    assert "private decoder message" not in str(exc.value) + repr(progress.conversion)
    assert progress.conversion == native.ConversionProgress("source_decode_" + phase, track, 0)


def test_source_decoder_rejection_then_same_link_recovery(
    folder, contexts, movie, monkeypatch, caplog
):
    """Fail only at decoder drain, after the last real video picture was accepted."""
    av = pytest.importorskip("av")
    client, tls = contexts
    clips: list[NativeMotionClip] = []
    errors: list[tuple[str, NativeConversionFailure | None]] = []

    class DrainFailure:
        thread_count: int
        options: dict[str, str]

        def __init__(self, codec):
            self.decoder = codec

        def decode(self, packet):
            if packet is None:
                raise av.error.InvalidDataError(1, "private flush failure")
            if not self.decoder.is_open:
                self.decoder.thread_count = self.thread_count
                self.decoder.options = self.options
            return self.decoder.decode(packet)

    def create(codec, mode):
        return DrainFailure(av.CodecContext.create(codec, mode))

    backend = SimpleNamespace(
        open=av.open, CodecContext=SimpleNamespace(create=create), Packet=av.Packet
    )

    async def run():
        def failed(reason):
            errors.append((reason, server.native_conversion_failure()))

        cfg = motion.config(folder, trigger="native_request", on_error=failed, on_clip=clips.append)
        async with motion.running(tls, cfg) as (server, peer):
            with monkeypatch.context() as patch:
                patch.setattr(native, "import_module", lambda name: backend)
                await motion.upload(server, peer, client, movie)
                await motion.drained(server)
            ((reason, detail),) = errors
            assert reason == "rejected" and not clips and not list(folder.glob("*.mp4"))
            assert isinstance(detail, NativeConversionFailure)
            assert asdict(detail) == dict(
                stage="remux",
                code="source_decode_flush",
                track="video",
                accepted_frames=40,
                video_size=None,
            )
            assert "private flush failure" not in repr(detail) + caplog.text
            await motion.upload(server, peer, client, movie)
            await motion.drained(server)
            assert len(clips) == 1 and clips[0].info.video_points == 40
            assert server.native_conversion_failure() is None
            assert server.native_failure_counts() == {"remux": 1}

    asyncio.run(asyncio.wait_for(run(), 12))
