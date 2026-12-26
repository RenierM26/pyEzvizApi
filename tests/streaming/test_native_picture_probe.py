"""Generated native recordings with short MPEG probes and ambiguous parser output."""

# ruff: noqa: SLF001 -- synthetic packet assembly and internal probe diagnostics.
from __future__ import annotations

from contextlib import contextmanager
import re
import sys
from types import SimpleNamespace

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import _native_av as native, native_recording as recording
from tests.streaming import test_native_recording as fixture
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)
from tests.streaming.test_native_recording_boundaries import split
from tests.streaming.test_native_recording_codecs import avc as avc  # noqa: PLC0414

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


@pytest.fixture(params=["hevc", "h264"])
def sample(request, movie):
    if request.param == "hevc":
        return movie, b"\x46\x01", (160, 128)
    return request.getfixturevalue("avc"), b"\x09", (320, 240)


def _audio_first(parts, suffix):
    """Let the demuxer see audio first; keep all original picture bytes and clocks."""
    raw = parts[0][40:]
    time = native.timeline([raw])
    start, end = time.video_starts[0], time.video_payloads[0][-1][1]
    audio = next(p for p in split(raw[end:]) if p[3] == 0xC0)
    continuation = b"\0\0\1\xe0" + (len(suffix) + 3).to_bytes(2, "big") + b"\x80\0\0" + suffix
    body = raw[:start] + audio + raw[start:end] + continuation + raw[end:].replace(audio, b"", 1)
    return [parts[0][:40] + body, *parts[1:]]


@pytest.mark.parametrize("cut", [2, 4, 5])
def test_picture_header_across_video_pes(sample, cut, tmp_path):
    parts, delimiter, size = sample
    codec: native.VideoCodec = "hevc" if len(delimiter) == 2 else "h264"
    raw = [p[40:] for p in parts]
    time = native.timeline(raw, video_codec=codec)
    start = time.video_starts[0]
    a, b = time.video_payloads[0][0]
    head = raw[0][a:b]
    assert head.startswith(fixture._START)
    # Inside the start code, before the header, or after its first byte.
    timed = fixture._pes(time.video[0], 0xE0, head[:cut])
    rest = head[cut:]
    continuation = b"\0\0\1\xe0" + (len(rest) + 3).to_bytes(2, "big") + b"\x80\0\0" + rest
    after = raw[0][b:]
    audio = next(p for p in split(after) if p[3] == 0xC0)
    first = raw[0][:start] + timed + audio + continuation + after.replace(audio, b"", 1)
    fragmented = [first, *raw[1:]]
    actual = native.timeline(fragmented, video_codec=codec)

    def units(data, timeline):
        clear = native.clear_stream(b"".join(data), timeline, fixture._KEY)
        return [list(track) for track in native._units(clear, timeline)]

    expected_units = units(raw, time)
    actual_units = units(fragmented, actual)
    assert actual_units == expected_units
    source = tmp_path / "source"
    fixture._save(source, [parts[0][:40] + first, *parts[1:]])
    info = recording.record_native_clip(source, media_key=fixture._KEY)
    assert (info.verified_size, info.video_points, info.audio_blocks) == (size, 40, 55)


@pytest.fixture
def short_probe(monkeypatch):
    av = pytest.importorskip("av")
    original = av.open
    sizes = []

    @contextmanager
    def opened(*args, **kwargs):
        probe = kwargs.get("format") == "mpeg"
        if probe:
            kwargs["options"] = {**kwargs["options"], "probesize": "32"}
        with original(*args, **kwargs) as reader:
            if probe:
                context = reader.streams.video[0].codec_context
                sizes.append((context.width, context.height))
            yield reader

    monkeypatch.setattr(av, "open", opened)
    return sizes


@pytest.mark.parametrize("start", [b"\0\0\1", b"\0\0\0\1"])
def test_first_picture_with_trailing_delimiter(sample, start, tmp_path, short_probe):
    parts, header, size = sample
    suffix = start + header + b"\x30"
    source = tmp_path / "source"
    fixture._save(source, _audio_first(parts, suffix))
    raw, time = recording._load(source, recording._MediaProgress(), recording.DEFAULT_MAX_SET_BYTES)
    clear = native.clear_stream(b"".join(raw), time, fixture._KEY)
    unit = next(native._units(clear, time)[0])[2]
    assert unit.endswith(suffix) and len(time.video_payloads[0]) > 1
    info, mp4 = recording._verified_mp4(source, fixture._KEY, recording.DEFAULT_MAX_SET_BYTES)
    assert short_probe == [(0, 0), (0, 0)]
    assert info.verified_size == size and info.verified_video_codec == time.video_codec
    assert (info.video_points, info.audio_blocks) == (40, 55)
    # A delimiter may be a separate parser packet, never a second frame.
    output = native._decode(mp4, "mp4")
    assert (len(output.video), len(output.audio), output.size) == (40, 55, size)
    assert output.keyframes == [0, 15, 30]


@pytest.mark.parametrize("fault", ["picture", "bad_bits", "twice", "parameters"])
def test_extra_picture_or_other_tail_is_not_a_delimiter(sample, tmp_path, short_probe, fault):
    parts, header, _ = sample
    raw = parts[0][40:]
    time = native.timeline([raw])
    picture = b"".join(raw[a:b] for a, b in time.video_payloads[1])
    aud = fixture._START + header + b"\x10"
    extra = {
        "picture": picture,
        "bad_bits": aud[:-1] + b"\x11",
        "twice": aud * 2,
        "parameters": fixture._START + (b"\x67" if len(header) == 1 else b"\x40\x01") + b"\x80",
    }[fault]
    source, dest = tmp_path / "source", tmp_path / "bad.mp4"
    tmp_path.chmod(0o700)
    fixture._save(source, _audio_first(parts, extra))
    progress = recording._MediaProgress()
    with pytest.raises(PyEzvizError, match="Missing video picture parameters"):
        recording._verified_mp4(source, fixture._KEY, recording.DEFAULT_MAX_SET_BYTES, progress)
    assert short_probe == [(0, 0)] and progress.stage == "remux"
    assert progress.conversion == native.ConversionProgress("source_picture_packets", "video")
    with pytest.raises(PyEzvizError):
        recording.record_native_clip(source, media_key=fixture._KEY, destination=dest)
    assert not dest.exists()


@pytest.mark.parametrize(
    ("fault", "code"),
    [
        ("missing_pps", "source_picture_parameters"),
        ("headers_only", "source_picture_slice"),
        ("damaged_pps", "source_picture_unresolved"),
    ],
)
def test_first_picture_diagnostic_never_uses_later_keyframe(sample, short_probe, fault, code):
    parts, _, _ = sample
    raw = [p[40:] for p in parts]
    time = native.timeline(raw)
    clear = native.clear_stream(b"".join(raw), time, fixture._KEY)
    unit = next(native._units(clear, time)[0])[2]
    # The generated first picture ends with PPS + IDR for both codecs.
    nals = re.split(rb"\x00\x00\x00?\x01", unit)[1:]
    if fault == "missing_pps":
        del nals[-2]
    elif fault == "headers_only":
        del nals[-1]
    else:
        nals[-2] = nals[-2][:2] + bytes(len(nals[-2]) - 2)
    payload = b"".join(fixture._START + nal for nal in nals)
    packet = fixture._pes(time.video[0], 0xE0, payload)
    data = clear[: time.video_starts[0]] + packet + clear[time.video_payloads[0][-1][1] :]
    with native.conversion_checks(native.ConversionProgress()) as check:
        with pytest.raises(PyEzvizError, match="Unsupported codec or geometry"):
            native.prepare(data)
        assert short_probe == [(0, 0)]
        assert check == native.ConversionProgress(code, "video")


@pytest.mark.parametrize("codec", ["hevc", "h264"])
def test_delimiter_must_be_exactly_one_complete_trailing_unit(codec):
    av = pytest.importorskip("av")
    start = fixture._START
    header = b"\x46\x01" if codec == "hevc" else b"\x09"
    allowed = {0x10, 0x30, 0x50} if codec == "hevc" else set(range(16, 256, 32))
    for value in range(256):
        nal = start + header + bytes([value])
        assert native._trailing_delimiter(b"picture" + nal, av.Packet(nal), codec) == (
            value in allowed
        )
    for prefix in (b"junk", start + b"\x46\x02", start + b"\x29", start + b"\x09\x10"):
        bad = prefix + header + b"\x10"
        assert not native._trailing_delimiter(bad, av.Packet(bad), codec)
    valid = start + header + b"\x10"
    assert not native._trailing_delimiter(b"other", av.Packet(valid), codec)


@pytest.mark.parametrize("fail_at", ["input", "flush"])
def test_parser_error_is_not_a_size_or_packet_count(
    monkeypatch, tmp_path, short_probe, movie, fail_at
):
    av = pytest.importorskip("av")

    def parse(data):
        if (data is None) == (fail_at == "flush"):
            raise RuntimeError("private parser text")
        return []

    backend = SimpleNamespace(
        open=av.open,
        CodecContext=SimpleNamespace(create=lambda *_: SimpleNamespace(parse=parse)),
    )
    monkeypatch.setattr(native, "import_module", lambda _: backend)
    source = tmp_path / "source"
    fixture._save(source, movie)
    progress = recording._MediaProgress()
    with pytest.raises(PyEzvizError, match="Cannot convert") as error:
        recording._verified_mp4(source, fixture._KEY, recording.DEFAULT_MAX_SET_BYTES, progress)
    assert short_probe == [(0, 0)] and progress.stage == "remux"
    assert progress.conversion == native.ConversionProgress("source_picture_parse", "video")
    assert "private parser text" not in str(error.value) + repr(progress.conversion)
