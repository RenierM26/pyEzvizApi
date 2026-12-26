"""Deterministic camera packets with real encoders, MP4 mux and decoded frame checks."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from functools import lru_cache
from hashlib import sha256
import io
import json
import os
from types import SimpleNamespace
from typing import Any

import pytest

from pyezvizapi.streaming import motion
from pyezvizapi.streaming.motion import MotionRecorder
from tests.selfhosted._camera import PICTURE_DATA, PICTURE_REQUEST, _connect, _send
from tests.selfhosted._peer import _run
from tests.selfhosted.test_camera_events import ALARM, EARLY, EVENT, HINT, REPORT, REQUEST, SERIAL

av = pytest.importorskip("av")
pytestmark = pytest.mark.skipif(os.name != "posix", reason="private POSIX store")
TICK = 100_000_000


@lru_cache(maxsize=5)
def video(codec="h264", fmt="mpegts", gop=10, bframes=0):
    buf = io.BytesIO()
    with av.open(buf, mode="w", format=fmt) as dest:
        stream = dest.add_stream({"h264": "libx264", "hevc": "libx265"}[codec], rate=10)
        ctx = stream.codec_context
        ctx.width, ctx.height, ctx.pix_fmt = 128, 96, "yuv420p"
        ctx.gop_size, ctx.max_b_frames, ctx.thread_count = gop, bframes, 1
        params = f"keyint={gop}:min-keyint={gop}:scenecut=0:open-gop=0:bframes={bframes}"
        if codec == "hevc":
            params += ":pools=none:frame-threads=1:log-level=error"
        ctx.options = {
            "preset": "ultrafast",
            ("x265-params" if codec == "hevc" else "x264-params"): params,
        }
        for i in range(340):
            frame = av.VideoFrame(128, 96, "yuv420p")
            for plane, shade in zip(frame.planes, (32 + i % 190, 80, 140), strict=True):
                plane.update(bytes([shade]) * plane.buffer_size)
            frame.pts = i
            dest.mux(stream.encode(frame))
        dest.mux(stream.encode(None))
    return buf.getvalue()


def decoded(src):
    with av.open(src) as container:
        assert len(container.streams) == 1
        rows: list[tuple[int, bytes]] = []
        for frame in container.decode(video=0):
            assert not frame.is_corrupt and (rows or frame.key_frame)
            plane = frame.planes[0]
            raw = memoryview(plane)
            h = sha256()
            for r in range(frame.height):
                h.update(raw[r * plane.line_size : r * plane.line_size + frame.width])
            tick = frame.pts * frame.time_base
            if not rows:
                start = tick
            delta = (tick - start) * 10
            assert delta == int(delta)
            rows.append((int(delta), h.digest()))
        return rows


class Run:
    def __init__(self, path, *, keep=3, **settings):
        self.now = 0
        self.rec = MotionRecorder(SERIAL, path, keep=keep, clock=lambda: self.now, **settings)
        self.rec.on_connection(SERIAL, True)
        self.saved = []

    def play(self, hits, *, raw=None, hook=None):
        def demux(track):
            for i, pkt in enumerate(p for p in src.demux(track) if p.size):
                self.now = i * TICK
                if hook:
                    hook(i, pkt)
                if i in hits:
                    self.rec.on_event(HINT)
                yield pkt

        with av.open(io.BytesIO(raw or video())) as src:
            source: Any = SimpleNamespace(streams=src.streams, demux=demux)
            self.rec.record(source, src.streams.video[0], self.saved.append)
        return self.saved


@pytest.mark.parametrize(
    ("codec", "fmt", "bframes"),
    [("h264", "mpegts", 0), ("h264", "mp4", 0), ("hevc", "mpegts", 0), ("h264", "mpegts", 2)],
)
def test_two_clips(tmp_path, codec, fmt, bframes):
    raw = video(codec, fmt, bframes=bframes)
    run = Run(tmp_path, pre_roll=3, post_roll=4)
    one, two = run.play([65, 85, 130], raw=raw)
    assert (one.pre_roll, one.post_roll, one.triggers, one.capped) == (3.5, 4, 2, False)
    assert (two.pre_roll, two.post_roll, two.triggers) == (3, 4, 1)
    assert not run.rec.missed
    original = decoded(io.BytesIO(raw))
    assert [tick for tick, _ in original] == list(range(340))
    with av.open(io.BytesIO(raw)) as src:
        pts = [pkt.pts * pkt.time_base for pkt in src.demux(video=0) if pkt.size]
    # Reordered video can include a later reference frame before the last B-frames.
    # Compare every selected frame and its actual display time, not decode index.
    for clip, lo, hi in [(one, 30, 125), (two, 100, 170)]:
        expected = sorted(int((p - pts[0]) * 10) for p in pts[lo:hi])
        assert decoded(str(clip.path)) == [(i - lo, original[i][1]) for i in expected]
    for clip in (one, two):
        assert SERIAL not in clip.path.name and str(tmp_path) not in repr(clip)
        assert not clip.path.stat().st_mode & 0o077
    assert not list(tmp_path.glob("*.part"))


@pytest.mark.parametrize(
    "settings",
    [
        {"keep": 0},
        {"keep": True},
        {"keep": 10001},
        {"channel": 0},
        {"post_roll": 0},
        {"pre_roll": 16},
        {"keyframe_slack": 9},
        {"startup_quiet": -1},
        {"max_after": 9},
    ],
)
def test_bounds(tmp_path, settings):
    with pytest.raises(ValueError):
        Run(tmp_path, **settings)


def test_quiet_until_first_gap(tmp_path):
    run = Run(tmp_path, pre_roll=1, post_roll=1)
    # The first request moves the startup deadline. Later live hints extend a clip
    # even if less than the startup quiet interval apart.
    (clip,) = run.play([1, 20, 39, 59, 60])
    assert run.rec.suppressed == 3 and not run.rec.missed
    assert (clip.pre_roll, clip.triggers, clip.post_roll) == (1.9, 2, 1)


def test_disabled_quiet_still_requires_full_buffer(tmp_path):
    run = Run(tmp_path, startup_quiet=0, pre_roll=1, post_roll=1)
    (clip,) = run.play([1, 11])
    assert not run.rec.suppressed and run.rec.missed == 1 and clip.triggers == 1


def test_long_keyframes_and_untimed_start(tmp_path):
    run = Run(tmp_path)

    def startup(i, pkt):
        if i == 0:
            pkt.pts = None

    (clip,) = run.play([89, 129], raw=video(gop=40), hook=startup)
    assert run.rec.missed == 1 and clip.pre_roll == pytest.approx(8.9) and clip.post_roll == 10
    assert len(decoded(str(clip.path))) == 189


@pytest.mark.parametrize(("before", "last_phase"), [(5, 31), (4, 39)])
def test_first_keyframe_phase_after_login(tmp_path, before, last_phase):
    # Reproduce the spacing of three provisional requests from a prototype
    # trial. Vary the first timed keyframe from 0 to 3.9 s after login.
    raw = video(gop=40)
    for phase in range(40):
        run = Run(tmp_path, pre_roll=before, keep=1)
        arrivals = [41_000_000, 121_000_000, 8_171_000_000]

        def deliver(i, pkt, phase=phase, run=run, arrivals=arrivals):
            now = (phase + i) * TICK
            while arrivals and arrivals[0] <= now:
                run.now = arrivals.pop(0)
                run.rec.on_event(HINT)
            run.now = now

        saved = run.play([], raw=raw, hook=deliver)
        assert run.rec.suppressed == 2
        if phase > last_phase:
            assert not saved and run.rec.missed == 1
        else:
            (clip,) = saved
            assert not run.rec.missed and clip.triggers == 1
            assert before <= clip.pre_roll < before + 4
            assert len(decoded(str(clip.path))) == round((clip.pre_roll + clip.post_roll) * 10)


def test_insufficient_slack(tmp_path):
    run = Run(tmp_path, keyframe_slack=3)
    assert not run.play([89], raw=video(gop=40))
    assert run.rec.missed == 1


def test_cap_and_immediate_rearm(tmp_path):
    run = Run(tmp_path, pre_roll=1, post_roll=3, max_after=4)
    first, second = run.play([50, 80, 91])
    assert (first.capped, first.post_roll, first.triggers) == (True, 1, 2)
    assert not second.capped and second.triggers == 1


def test_session_boundaries(tmp_path):
    run = Run(tmp_path)

    def replace_link(i, pkt):
        if i == 71:
            run.rec.on_connection(SERIAL, True)
        if i == 150:
            run.rec.on_connection(SERIAL, False)
        if i == 180:
            run.rec.on_connection(SERIAL, True)

    (clip,) = run.play([70, 72, 140, 151, 181, 230], hook=replace_link)
    assert run.rec.suppressed == 2 and clip.triggers == 1
    assert len(decoded(str(clip.path))) == 150


def test_filter(tmp_path):
    run = Run(tmp_path)

    def send(i, pkt):
        if i == 60:
            run.rec.on_connection("other", True)
            for event in [
                EVENT,
                replace(HINT, serial="other"),
                replace(HINT, channel=2),
                replace(HINT, source="channel99"),
            ]:
                run.rec.on_event(event)

    assert not run.play([], hook=send)
    assert not run.rec.missed and not run.rec.suppressed


def test_busy(tmp_path):
    run = Run(tmp_path)

    def send(i, pkt):
        if i == 60:
            for _ in range(40):
                run.rec.on_event(HINT)

    (clip,) = run.play([], hook=send)
    assert clip.triggers == 32 and run.rec.missed == 8


@pytest.mark.parametrize("case", ["stop", "eof"])
def test_partial(tmp_path, case):
    run = Run(tmp_path)

    def stop(i, pkt):
        if i == 310 and case == "stop":
            run.rec.stop()

    assert not run.play([300], hook=stop)
    assert not list(tmp_path.glob("*.mp4"))
    with pytest.raises(RuntimeError, match="reused"):
        run.play([])


@pytest.mark.parametrize("case", ["stall", "missing", "reset", "drift", "bytes", "packets"])
def test_partial_failure(tmp_path, case, monkeypatch):
    run = Run(tmp_path)

    def damage(i, pkt):
        if case == "drift":
            run.now = 2 * i * TICK
        if i == 80:
            if case == "stall":
                run.now += 2_000_000_000
            if case == "missing":
                pkt.dts = None
            if case == "reset":
                pkt.dts = 0
            if case in ("bytes", "packets"):
                monkeypatch.setattr(motion, "_MAX_" + case.upper(), 1)

    with pytest.raises((ValueError, BufferError)):
        run.play([65], hook=damage)
    assert not list(tmp_path.glob("*.mp4"))


def test_retention_on_success_across_restarts(tmp_path):
    run = Run(tmp_path, keep=2, post_roll=2)
    a, b, c = run.play([60, 120, 180])
    assert not a.path.exists() and b.path.exists() and c.path.exists()
    prefix = c.path.name.rsplit("-", 1)[0]
    other = tmp_path / "keep.mp4"
    content = b"untouched"
    other.write_bytes(content)
    link = tmp_path / (prefix + "-" + "a" * 32 + ".mp4")
    link.symlink_to(other)
    hard = tmp_path / (prefix + "-" + "b" * 32 + ".mp4")
    hard.hardlink_to(other)
    foreign = tmp_path / ("ezviz-" + "0" * 32 + "-" + "0" * 32 + ".mp4")
    foreign.touch()
    (next_clip,) = Run(tmp_path, keep=1).play([60])
    assert next_clip.path.exists() and not b.path.exists() and not c.path.exists()
    assert (
        link.is_symlink() and hard.exists() and foreign.exists() and other.read_bytes() == content
    )


@pytest.mark.parametrize("second_time", [100, 99])
def test_retention_ignores_timestamp_ties_and_rollback(tmp_path, monkeypatch, second_time):
    # Decreasing random suffixes make filename-only tie breaking fail reliably.
    suffixes = iter(["f" * 32, "e" * 32, "d" * 32, "c" * 32])
    monkeypatch.setattr("secrets.token_hex", lambda n: next(suffixes))
    first, second = Run(tmp_path, keep=2, post_roll=2).play([60, 120])
    os.utime(first.path, (100, 100))
    os.utime(second.path, (second_time, second_time))
    (third,) = Run(tmp_path, keep=2).play([60])
    assert not first.path.exists() and second.path.exists() and third.path.exists()


@pytest.mark.parametrize("failure", ["write", "link", "verify"])
def test_failed_write_never_prunes(tmp_path, monkeypatch, failure):
    (earlier,) = Run(tmp_path, keep=1).play([60])

    def fail(*args, **kwargs):
        raise OSError("failed")

    if failure == "verify":
        monkeypatch.setattr("pyezvizapi.streaming.media._motion_mp4._verify", fail)
    else:
        monkeypatch.setattr(os, "fsync" if failure == "write" else "link", fail)
    with pytest.raises(OSError, match="failed"):
        Run(tmp_path, keep=1).play([60])
    assert list(tmp_path.glob("*.mp4")) == [earlier.path] and not list(tmp_path.glob("*.part"))


def test_exclusive(tmp_path):
    def launch(i, pkt):
        if i == 50:
            with pytest.raises(BlockingIOError):
                Run(tmp_path).play([60])

    assert not Run(tmp_path).play([], hook=launch)


def test_non_private(tmp_path):
    link = tmp_path / "link"
    link.symlink_to(tmp_path)
    with pytest.raises(OSError):
        Run(link).play([])
    tmp_path.chmod(0o755)
    with pytest.raises(PermissionError):
        Run(tmp_path).play([])


@pytest.mark.parametrize("picture", [False, True])
def test_authenticated_requests(tmp_path, picture):
    """Feed real packets on a worker; synchronize the fake camera on the SDK loop."""
    run = Run(tmp_path, post_roll=2)
    links = []

    def link(serial, connected):
        links.append(connected)
        run.rec.on_connection(serial, connected)

    async def scenario(server, peer, updates):
        loop = asyncio.get_running_loop()
        await _connect(server, peer)

        def send(i, pkt):
            if i in (1, 2, 60, 61, 65, 100):
                seq = 60 if i == 61 else i
                route, body = (
                    (REPORT, ALARM)
                    if i == 65
                    else ((PICTURE_REQUEST, PICTURE_DATA) if picture else (REQUEST, EARLY))
                )
                response = asyncio.run_coroutine_threadsafe(
                    _send(peer, route, seq, json.dumps(body), 1), loop
                )
                response.result(3)

        await asyncio.to_thread(run.play, [], hook=send)

    _run(scenario, on_event=run.rec.on_event, on_connection=link)
    assert links == [True, False]
    assert run.rec.suppressed == 2 and run.rec.missed == 0
    assert [(c.triggers, c.pre_roll, c.post_roll) for c in run.saved] == [(1, 5, 2), (1, 5, 2)]


@pytest.mark.parametrize("transition", ["stop", "disconnect", "replace"])
def test_retire_during_mux(tmp_path, monkeypatch, transition):
    run = Run(tmp_path)

    def retire(fd):
        if transition == "stop":
            run.rec.stop()
        else:
            run.rec.on_connection(SERIAL, transition == "replace")

    monkeypatch.setattr(os, "fsync", retire)
    assert not run.play([75])
    assert not list(tmp_path.glob("*.mp4")) and not list(tmp_path.glob("*.part"))


def test_missing_first_keyframe(tmp_path):
    def no_clock(i, pkt):
        pkt.pts = None

    with pytest.raises(TimeoutError, match="keyframe"):
        Run(tmp_path).play([60], hook=no_clock)
    assert not list(tmp_path.glob("*.mp4"))


def test_new_hint_just_after_deadline(tmp_path):
    run = Run(tmp_path, pre_roll=1, post_roll=2)

    def send(i, pkt):
        if i == 60:
            run.now -= TICK // 2
            run.rec.on_event(HINT)
            run.now += TICK // 2

    a, b = run.play([80], hook=send)
    assert a.triggers == b.triggers == 1 and a.post_roll == pytest.approx(2.05)


def test_busy_writer_discards_stale_hints(tmp_path):
    run = Run(tmp_path, pre_roll=1, post_roll=2)

    def send(i, pkt):
        if i == 60:
            run.now -= 10 * TICK
            run.rec.on_event(HINT)
            run.now += 10 * TICK

    assert not run.play([], hook=send)
    assert run.rec.missed == 1
