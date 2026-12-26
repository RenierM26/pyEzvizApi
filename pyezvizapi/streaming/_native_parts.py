"""Read a closed, trusted receiver handoff and publish verified MP4s on Linux."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import hashlib
from itertools import pairwise
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any, Literal

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.media.header import EzvizStreamHeader, parse_ezviz_stream_header

VideoCodec = Literal["h264", "hevc"]

DEFAULT_MAX_PART_BYTES = 4 * 1024**2
MAX_PART = DEFAULT_MAX_PART_BYTES
_MAX_PART_BYTES = 16 * 1024**2
MAX_PARTS = 20
MAX_SET = 80 * 1024**2
DEFAULT_MAX_SET_BYTES = 64 * 1024**2
_MANIFEST = "manifest.json"
_HEADER = 40


def validate_max_part_bytes(value: int) -> int:
    """Only an operator can raise the per-object bound, never a peer or manifest."""
    if type(value) is not int or not 0 < value <= _MAX_PART_BYTES:
        raise ValueError(f"max_part_bytes must be a positive integer up to {_MAX_PART_BYTES}")
    return value


def validate_max_set_bytes(value: int) -> int:
    """Bound the operator's per-set budget independently of any received data."""
    if type(value) is not int or not 0 < value <= MAX_SET:
        raise ValueError(f"max_set_bytes must be a positive integer up to {MAX_SET}")
    return value


def require(ok: bool, reason: str) -> None:
    """Reject even when Python optimizations are enabled."""
    if not ok:
        raise PyEzvizError(reason)


@contextmanager
def _directory(path: Path) -> Iterator[int]:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        s = os.fstat(fd)
        require(
            s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700,
            "Expected a private, owner-only directory",
        )
        yield fd
    finally:
        os.close(fd)


def _read(folder: int, name: str, limit: int) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        require(
            stat.S_ISREG(s.st_mode)
            and stat.S_IMODE(s.st_mode) == 0o600
            and s.st_uid == os.getuid()
            and s.st_nlink == 1
            and 0 < s.st_size <= limit,
            "Unsafe recording file",
        )
        data = f.read(limit + 1)
        require(len(data) == s.st_size, "Recording size changed")
        return data


def _one_object(entries: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(entries)
    require(len(result) == len(entries), "Duplicate manifest field")
    return result


def _integer(value: Any) -> int:
    require(type(value) is int, "Invalid recording number")
    return value


def _manifest(folder: int, max_set_bytes: int, max_part_bytes: int) -> list[dict[str, Any]]:
    m = json.loads(_read(folder, _MANIFEST, 32768), object_pairs_hook=_one_object)
    require(
        isinstance(m, dict)
        and _integer(m.get("schema")) == 1
        and m.get("status") == "matched-objects"
        and m.get("layout") == "inline-imkh"
        and m.get("complete_clip") is False
        and _integer(m.get("tick_delta_ms")) == 1000,
        "Not a matched inline recording",
    )
    objects = m.get("objects")
    if not isinstance(objects, list):
        raise PyEzvizError("Missing recording objects")
    require(2 <= len(objects) <= MAX_PARTS, "Invalid recording set size")
    names = []
    offsets = []
    total = 0
    for item in objects:
        require(isinstance(item, dict) and item.get("report") is True, "Unconfirmed recording part")
        name = item.get("file")
        require(
            isinstance(name, str) and re.fullmatch(r"part-[0-9]{12}\.bin", name) is not None,
            "Invalid recording part name",
        )
        names.append(name)
        offsets.append(_integer(item.get("offset_ms")))
        size = _integer(item.get("size"))
        total += size
        require(_HEADER < size <= max_part_bytes and total <= max_set_bytes, "Recording size limit")
    buckets = [int(name[5:17]) for name in names]
    require(
        all(b == a + 1 for a, b in pairwise(buckets))
        and offsets[0] == 0
        and offsets[1] in (1000, 2000, 3000, 4000, 5000)
        and all(b == a + 5000 for a, b in pairwise(offsets[1:]))
        and _integer(m.get("span_ms")) - offsets[-1] in (0, 1000, 2000, 3000, 4000),
        "Non-contiguous recording manifest",
    )
    expected = {_MANIFEST, *names}
    with os.scandir(folder) as listing:
        for entry in listing:
            require(entry.name in expected, "Unexpected recording file")
            expected.remove(entry.name)
    require(not expected, "Missing recording file")
    return objects


def read_parts(
    source: Path, max_set_bytes: int, max_part_bytes: int = DEFAULT_MAX_PART_BYTES
) -> tuple[list[bytes], EzvizStreamHeader]:
    """Validate the exact byte snapshots used by the decoder, not a prior read."""
    result = []
    previous = None
    with _directory(source) as folder:
        for item in _manifest(folder, max_set_bytes, max_part_bytes):
            raw = _read(folder, item["file"], item["size"])
            require(
                len(raw) == item["size"] and hashlib.sha256(raw).hexdigest() == item.get("sha256"),
                "Recording integrity mismatch",
            )
            header = parse_ezviz_stream_header(raw[:_HEADER])
            # An unknown codec or a damaged AAC track is not a silent recording.
            no_audio = not any(
                (
                    header.audio_codec_code,
                    header.audio_channels,
                    header.audio_sample_rate,
                    header.audio_bitrate_bps,
                    header.audio_bits_per_sample,
                )
            )
            require(
                header.video_codec in ("hevc", "h264")
                and (header.audio_codec == "aac" or no_audio)
                and (previous is None or previous == header),
                "Unsupported or changed media format",
            )
            previous = header
            result.append(raw[_HEADER:])
    if previous is None:
        raise PyEzvizError("Empty native recording")
    return result, previous


def publish(target: Path, data: bytes) -> None:
    """Publish to a new name only. A concurrent winner is never replaced."""
    require(target.suffix == ".mp4", "Expected a new .mp4 file")
    with _directory(target.parent) as folder:
        publish_at(folder, target.name, data)


def publish_at(folder: int, name: str, data: bytes) -> None:
    """Publish a verified MP4 relative to a pinned, private directory descriptor."""
    require(Path(name).name == name and name.endswith(".mp4"), "Expected a local .mp4 name")
    tmp = ".native-" + secrets.token_hex(16)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.link(tmp, name, src_dir_fd=folder, dst_dir_fd=folder, follow_symlinks=False)
    finally:
        os.unlink(tmp, dir_fd=folder)
    os.fsync(folder)
