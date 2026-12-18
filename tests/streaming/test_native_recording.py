"""Closed receiver handoff; all content and media settings here are synthetic."""

from __future__ import annotations

from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
from typing import Any

from Crypto.Cipher import AES
import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import _native_av
from pyezvizapi.streaming._native_parts import publish
from pyezvizapi.streaming.media.containers import HIKVISION_NAL_ENCRYPTED_PREFIX_LENGTH
from pyezvizapi.streaming.media.rtp_timing import _pack_header, _pes, _program_stream_map
from pyezvizapi.streaming.native_recording import inspect_native_recording, record_native_clip

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux memfd recorder")
_KEY = bytes(range(16))
_FTYP = b"ftyp"
_ENCODER = b"libx265"
_HEADER = struct.pack("<4sIHHHBBII16x", b"IMKH", 0x101, 2, 5, 0x2001, 1, 16, 16000, 32000)
_START = b"\x00\x00\x00\x01"


def _fixture_blocks(data: bytes) -> bytes:
    # Generated media only, using the format's independent test blocks.
    n = min(len(data), HIKVISION_NAL_ENCRYPTED_PREFIX_LENGTH) // 16 * 16
    encrypted = b"".join(
        AES.new(_KEY, AES.MODE_CBC, iv=bytes(16)).encrypt(data[i : i + 16]) for i in range(0, n, 16)
    )
    return encrypted + data[n:]


def _generate(input_spec: str, *args: str) -> bytes:
    exe = shutil.which("ffmpeg")
    if not exe:
        pytest.skip("Synthetic media tests require FFmpeg")
    return subprocess.run(
        [
            exe,
            "-v",
            "error",
            "-nostdin",
            "-f",
            "lavfi",
            "-i",
            input_spec,
            "-threads",
            "1",
            *args,
            "pipe:1",
        ],
        capture_output=True,
        check=True,
        timeout=20,
    ).stdout


def _movie(*, part_count: int = 2) -> list[bytes]:
    duration, audio_blocks = {2: (4, 55), 5: (19, 290), 12: (54, 834)}[part_count]
    raw = _generate(
        f"testsrc2=size=160x128:rate=10:duration={duration}",
        "-c:v",
        "libx265",
        "-preset",
        "ultrafast",
        "-bf",
        "0",
        "-g",
        "15",
        "-x265-params",
        "aud=1:repeat-headers=1:frame-threads=1:scenecut=0:pools=none:log-level=error",
        "-f",
        "hevc",
    )
    v = []
    for nal in re.split(rb"\x00\x00\x00?\x01", raw)[1:]:
        kind = (nal[0] >> 1) & 63
        if kind == 35:
            v.append(b"")
        elif kind in (32, 33, 34) or kind < 32:
            v[-1] += _START + nal[:2] + _fixture_blocks(nal[2:])
    assert len(v) == duration * 10
    a = _generate(
        f"sine=frequency=512:sample_rate=16000:duration={duration}",
        "-ac",
        "1",
        "-c:a",
        "aac",
        "-b:a",
        "32k",
        "-f",
        "adts",
    )
    packets = [(i * 9000, 0xE0, au) for i, au in enumerate(v)]
    for i in range(audio_blocks):
        length = ((a[3] & 3) << 11) | (a[4] << 3) | (a[5] >> 5)
        au, a = a[:length], a[length:]
        time = 7446 + i * 5760 + (28800 if i >= 25 else 0)
        packets.append((time, 0xC0, au[:7] + _fixture_blocks(au[7:])))
    starts = [0, *range(2, duration, 5)]
    parts = [bytearray(_HEADER) for _ in starts]
    for t, sid, payload in sorted(packets):
        out = parts[sum(t >= start * 90000 for start in starts) - 1]
        out.extend(_pack_header(t + 81000))
        if len(out) == len(_HEADER) + 14:
            out.extend(_program_stream_map("hevc", audio=True))
        out.extend(_pes(t + 90000, sid, payload))
    return list(map(bytes, parts))


def _file(path: Path, raw: bytes) -> None:
    path.write_bytes(raw)
    path.chmod(0o600)


def _save(folder: Path, data: list[bytes]) -> dict[str, Any]:
    folder.mkdir(mode=0o700)
    objs = []
    for i, item in enumerate(data):
        name = f"part-{i + 100:012}.bin"
        _file(folder / name, item)
        objs.append(
            {
                "file": name,
                "sha256": hashlib.sha256(item).hexdigest(),
                "size": len(item),
                "report": True,
                "offset_ms": 0 if i == 0 else 2000 + (i - 1) * 5000,
            }
        )
    m = {
        "schema": 1,
        "objects": objs,
        "layout": "inline-imkh",
        "status": "matched-objects",
        "complete_clip": False,
        "tick_delta_ms": 1000,
        "span_ms": 3000 + (len(data) - 2) * 5000,
    }
    _file(folder / "manifest.json", json.dumps(m).encode())
    return m


@pytest.fixture(scope="module")
def media_support() -> None:
    pytest.importorskip("av")
    if not os.path.isfile("/usr/bin/ffmpeg") and not os.path.isfile("/bin/ffmpeg"):
        pytest.skip("A system FFmpeg is required for the remux checks")
    if (
        _ENCODER
        not in subprocess.run(
            ["ffmpeg", "-encoders"], capture_output=True, check=True, timeout=10
        ).stdout
    ):
        pytest.skip("Generating the HEVC fixture requires libx265")


@pytest.fixture(scope="module")
def movie(media_support: None) -> list[bytes]:
    return _movie()


@pytest.fixture(scope="module")
def packets() -> list[bytes]:
    # Parser-only fixtures; no optional codecs needed.
    a = bytes.fromhex("fff1604001fffc") + bytes(8)
    return [
        _HEADER + _pack_header(t - 9000) + _pes(t, 224, b"picture") + _pes(t + 7200, 192, a)
        for t in (90000, 270000)
    ]


def test_inspect_without_optional_player(packets: list[bytes], tmp_path: Path) -> None:
    source = tmp_path / "event"
    _save(source, packets)
    assert inspect_native_recording(source).video_points == 2


def test_verified_recording(movie: list[bytes], tmp_path: Path) -> None:
    source = tmp_path / "event"
    _save(source, movie)
    inspect = inspect_native_recording(source)
    assert inspect.parts == 2 and inspect.video_points == 40 and inspect.audio_blocks == 55
    assert inspect.audio_gaps_seconds == (0.32,) and inspect.mp4_bytes == 0
    dest = tmp_path / "ready.mp4"
    tmp_path.chmod(0o700)
    report = record_native_clip(source, media_key=_KEY)
    assert report.verified_size == (160, 128) and report.mp4_bytes > 0
    assert not dest.exists()
    assert record_native_clip(source, media_key=_KEY, destination=dest) == report
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600 and dest.stat().st_size == report.mp4_bytes
    assert dest.read_bytes()[4:8] == _FTYP
    assert (
        sorted(source.glob("part-*.bin"))
        and [p.read_bytes() for p in sorted(source.glob("part-*.bin"))] == movie
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("report", False),
        ("report", 1),
        ("sha256", "0" * 64),
        ("size", 0),
        ("size", True),
        ("size", 4 * 1024**2 + 1),
        ("offset_ms", 0),
        ("offset_ms", 2.5),
        ("file", "../bad.bin"),
        ("file", "part-000000000100.bin"),
        ("file", "part-000000000102.bin"),
    ],
)
def test_reject_mismatched_object(
    tmp_path: Path, packets: list[bytes], field: str, value: object
) -> None:
    source = tmp_path / "event"
    m = _save(source, packets)
    m["objects"][1][field] = value
    _file(source / "manifest.json", json.dumps(m).encode())
    with pytest.raises(PyEzvizError):
        record_native_clip(source, media_key=_KEY, destination=tmp_path / "bad.mp4")
    assert list(tmp_path.iterdir()) == [source]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema", True),
        ("schema", 2),
        ("layout", "other"),
        ("span_ms", 0),
        ("status", "pending"),
        ("complete_clip", True),
        ("objects", None),
        ("objects", []),
        ("tick_delta_ms", 0),
    ],
)
def test_reject_invalid_manifest(
    tmp_path: Path, packets: list[bytes], field: str, value: object
) -> None:
    source = tmp_path / "event"
    m = _save(source, packets)
    m[field] = value
    _file(source / "manifest.json", json.dumps(m).encode())
    with pytest.raises(PyEzvizError):
        inspect_native_recording(source)


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "extra",
        "ambiguous",
        "permissions",
        "symlink",
        "link",
        "file-mode",
        "truncated",
        "wrong-header",
        "backwards",
        "broken-adts",
        "no-audio",
        "too-few",
        "repeat",
    ],
)
def test_reject_unsafe_or_unsupported_set(tmp_path: Path, packets: list[bytes], case: str) -> None:
    source = tmp_path / "event"
    a, b = packets
    b = {"truncated": b[:-1], "wrong-header": b"BAD!" + b[4:]}.get(case, b)
    if case == "backwards":
        a, b = b, a
    if case == "repeat":
        b = a
    if case == "broken-adts":
        pos = b.index(b"\x00\x00\x01\xc0") + 14
        b = b[:pos] + b"\x00" + b[pos + 1 :]
    if case == "no-audio":
        b = _HEADER + _pack_header(400000) + _pes(410000, 224, b"video")
    m = _save(source, [a] if case == "too-few" else [a, b])
    part = source / m["objects"][0]["file"]
    if case == "missing":
        part.unlink()
    if case == "extra":
        _file(source / "extra", b"extra")
    if case == "ambiguous":
        _file(source / "manifest.json", b'{"schema":1,' + json.dumps(m).encode()[1:])
    if case == "permissions":
        source.chmod(0o755)
    if case == "file-mode":
        part.chmod(0o644)
    if case == "link":
        os.link(part, tmp_path / "copy")
    if case == "symlink":
        saved = part.rename(tmp_path / "moved")
        part.symlink_to(saved)
    with pytest.raises(PyEzvizError):
        inspect_native_recording(source)


def test_publication_is_exclusive(tmp_path: Path) -> None:
    tmp_path.chmod(0o700)
    dest = tmp_path / "result.mp4"
    initial = b"original"
    publish(dest, initial)
    with pytest.raises(FileExistsError):
        publish(dest, b"later")
    assert dest.read_bytes() == initial and list(tmp_path.iterdir()) == [dest]
    tmp_path.chmod(0o755)
    with pytest.raises(PyEzvizError):
        publish(tmp_path / "other.mp4", b"forbidden")
    assert list(tmp_path.iterdir()) == [dest]


def test_failures_never_publish(
    movie: list[bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "event"
    _save(source, movie)
    dest = tmp_path / "bad.mp4"
    with pytest.raises(PyEzvizError, match="separate"):
        record_native_clip(source, media_key=_KEY, destination=source / "wrong.mp4")
    with pytest.raises(PyEzvizError, match="required"):
        record_native_clip(source, media_key=b"", destination=dest)
    monkeypatch.setattr(_native_av, "remux", lambda _: b"not-mp4")
    with pytest.raises(PyEzvizError):
        record_native_clip(source, media_key=_KEY, destination=dest)
    assert list(tmp_path.iterdir()) == [source]


def test_five_parts_preserve_the_shared_clock(media_support: None, tmp_path: Path) -> None:
    source = tmp_path / "event"
    _save(source, _movie(part_count=5))
    info = record_native_clip(source, media_key=_KEY)
    assert (info.parts, info.video_points, info.audio_blocks) == (5, 190, 290)
    assert info.audio_gaps_seconds == (0.32,)
    assert info.audio_offset_seconds == pytest.approx(7446 / 90000)
    assert info.verified_size == (160, 128)
    assert list(tmp_path.iterdir()) == [source]


@pytest.mark.parametrize(
    ("offset", "replacement"),
    [
        (10, 1),  # H.264, as distinct from the HEVC set
        (12, 0),  # not AAC
        (14, 2),  # two channels
        (17, 0),  # changed sample rate
    ],
)
def test_unsupported_profile_rejected_without_key(
    tmp_path: Path, packets: list[bytes], offset: int, replacement: int
) -> None:
    source = tmp_path / "event"
    altered = [item[:offset] + bytes([replacement]) + item[offset + 1 :] for item in packets]
    _save(source, altered)
    with pytest.raises(PyEzvizError, match="Unsupported or changed media format"):
        inspect_native_recording(source)


def test_drift_is_not_published(
    movie: list[bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "event"
    _save(source, movie)
    decode = _native_av._decode  # noqa: SLF001 -- perturb the MP4 clock after real decoding

    def drift(data: bytes, fmt: str) -> Any:
        result = decode(data, fmt)
        if fmt == "mp4":
            result.audio[-1] += Fraction(2, 16000)
        return result

    monkeypatch.setattr(_native_av, "_decode", drift)
    with pytest.raises(PyEzvizError, match="altered the source timeline"):
        record_native_clip(source, media_key=_KEY, destination=tmp_path / "drift.mp4")
    assert list(tmp_path.iterdir()) == [source]


@pytest.mark.parametrize("second_offset", [1000, 2000, 3000, 4000, 5000])
@pytest.mark.parametrize("last_span", [0, 1000, 2000, 3000, 4000])
def test_inclusive_label_edges(packets, tmp_path, second_offset, last_span):
    source = tmp_path / "event"
    manifest = _save(source, packets)
    manifest["objects"][1]["offset_ms"] = second_offset
    manifest["span_ms"] = second_offset + last_span
    _file(source / "manifest.json", json.dumps(manifest).encode())
    info = inspect_native_recording(source)
    # Labels do not replace the independently parsed media timestamps.
    assert info.parts == 2 and info.video_points == 2 and info.video_span_seconds == 2


@pytest.mark.parametrize(
    ("offset", "span"),
    [
        (0, 1000),
        (999, 1000),
        (1001, 2000),
        (6000, 7000),
        (1000, 999),
        (1000, 1001),
        (1000, 6000),
        (True, 1000),
        (1000, True),
    ],
)
def test_inclusive_edges_do_not_accept_other_spans(packets, tmp_path, offset, span):
    source = tmp_path / "event"
    manifest = _save(source, packets)
    manifest["objects"][1]["offset_ms"] = offset
    manifest["span_ms"] = span
    _file(source / "manifest.json", json.dumps(manifest).encode())
    with pytest.raises(PyEzvizError):
        inspect_native_recording(source)
