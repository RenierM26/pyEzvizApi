"""Synthetic exact-PES remux controls; no camera fixtures or credentials."""

# ruff: noqa: SLF001 -- exercise packet and decoder boundaries.
from __future__ import annotations

import io

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import _native_av as native
from pyezvizapi.streaming.media.mpegps import _mpeg_ps_packet_pts, _pes_payload_start
from pyezvizapi.streaming.native_recording import record_native_clip
from tests.streaming import test_native_recording as fixture
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)
from tests.streaming.test_native_recording_boundaries import split


def fragments(packet):
    pos = _pes_payload_start(packet, 0)
    assert pos is not None and 0 < pos < len(packet)
    cut = pos + (len(packet) - pos) // 2
    head = bytearray(packet[:cut])
    head[4:6] = (len(head) - 6).to_bytes(2, "big")
    tail = packet[cut:]
    return bytes(head) + b"\0\0\1\xe0" + (len(tail) + 3).to_bytes(2, "big") + b"\x80\0\0" + tail


def test_fragmented_video_preserves_every_timed_access_unit(movie, tmp_path):
    data = []
    for part in movie:
        sections = split(part[40:])
        data.append(part[:40] + b"".join(fragments(p) if p[3] == 0xE0 else p for p in sections))
    source = tmp_path / "event"
    fixture._save(source, data)
    before = native.timeline([p[40:] for p in movie])
    after = native.timeline([p[40:] for p in data])
    assert before.video == after.video and before.audio == after.audio
    assert len(after.video_payloads) == len(after.video)
    assert all(len(spans) == 2 for spans in after.video_payloads)
    report = record_native_clip(source, media_key=fixture._KEY)
    assert report.video_points == 40 and report.audio_blocks == 55
    assert report.verified_size == (160, 128)


def test_source_frames_do_not_use_generic_ps_demux(movie, monkeypatch):
    av = pytest.importorskip("av")
    original = av.open

    class ParametersOnly:
        def __init__(self, reader):
            self.reader = reader
            self.streams = reader.streams

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            self.reader.close()

        def decode(self):
            pytest.fail("Source verification must retain every authoritative PES access unit")

    def opened(*args, **kwargs):
        reader = original(*args, **kwargs)
        return ParametersOnly(reader) if kwargs.get("format") == "mpeg" else reader

    monkeypatch.setattr(av, "open", opened)
    time = native.timeline([p[40:] for p in movie])
    clear = native.clear_stream(b"".join(p[40:] for p in movie), time, fixture._KEY)
    mp4 = native.remux(clear)
    assert native.verify(clear, mp4, time) == (160, 128)
    with original(io.BytesIO(mp4), format="mp4") as reader:
        packets = [p for p in reader.demux(reader.streams.video[0]) if p.size]
        assert len(packets) == len(time.video)
        assert packets[0].is_keyframe and sum(p.is_keyframe for p in packets) == 3


def test_missing_reference_frame_is_not_concealed(movie, tmp_path):
    data = list(movie)
    sections = split(data[0][40:])
    target = next(
        p
        for p in sections
        if p[3] == 0xE0 and _mpeg_ps_packet_pts(p, 0, len(p)) == 90000 + 5 * 9000
    )
    data[0] = data[0][:40] + b"".join(p for p in sections if p is not target)
    source = tmp_path / "event"
    fixture._save(source, data)
    tmp_path.chmod(0o700)
    dest = tmp_path / "must-not-exist.mp4"
    with pytest.raises(PyEzvizError):
        record_native_clip(source, media_key=fixture._KEY, destination=dest)
    assert not dest.exists()


def test_packet_copy_keeps_mp4_output_bounded(movie, monkeypatch):
    time = native.timeline([p[40:] for p in movie])
    clear = native.clear_stream(b"".join(p[40:] for p in movie), time, fixture._KEY)
    monkeypatch.setattr(native, "MAX_MP4", 256)
    with pytest.raises(PyEzvizError, match="MP4"):
        native.remux(clear)


def test_conversion_decodes_source_and_mp4_once_each(movie, tmp_path, monkeypatch):
    path = tmp_path / "event"
    fixture._save(path, movie)
    calls = []
    source, output = native._source, native._decode

    def decode_source(clear, time):
        calls.append("source")
        return source(clear, time)

    def decode_output(data, fmt):
        calls.append(fmt)
        return output(data, fmt)

    monkeypatch.setattr(native, "_source", decode_source)
    monkeypatch.setattr(native, "_decode", decode_output)
    info = record_native_clip(path, media_key=fixture._KEY)
    assert info.verified_size == (160, 128)
    assert calls == ["source", "mp4"]


def test_prepared_source_still_has_to_match_the_original_packet_clocks(movie):
    time = native.timeline([p[40:] for p in movie])
    clear = native.clear_stream(b"".join(p[40:] for p in movie), time, fixture._KEY)
    source = native.prepare(clear)
    mp4 = native.remux(source)
    time.audio[-1] += 1
    with pytest.raises(PyEzvizError, match="packet clocks"):
        native.verify(source, mp4, time)
