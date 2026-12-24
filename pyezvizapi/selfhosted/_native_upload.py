"""Bounded native recording grants, exact receipts and private matched-set retention.

Internal engine: no listener, routing changes, device commands or media decryption.
The explicit inline profile uses inclusive time labels, not decoded duration."""

from __future__ import annotations

import asyncio
from collections import deque
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
import hashlib
import hmac
from itertools import pairwise
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time
from typing import Literal, cast
from urllib.parse import urlsplit

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming._native_av import BoundaryStep, PartEdge, boundary_steps, part_edge
from pyezvizapi.streaming._native_parts import (
    DEFAULT_MAX_SET_BYTES,
    MAX_PART,
    MAX_PARTS,
    VideoCodec,
    validate_max_part_bytes,
    validate_max_set_bytes,
)
from pyezvizapi.streaming.media.header import parse_ezviz_stream_header

HEADER = -1
# The offline consumer must be able to read every size the receiver admits.
OBJECT = MAX_PART
TOTAL = DEFAULT_MAX_SET_BYTES
FORM_OVERHEAD = 8192
MAX_FORM_BYTES = OBJECT + FORM_OVERHEAD
TTL = 60
MAX_SLOTS = MAX_PARTS
GRANT_SLOTS = 7
QUERY = "/3000/20751"
REPORT = "/3000/20753"
CALLBACK = (
    "segid",
    "storagemode",
    "index",
    "crypt",
    "begintime",
    "endtime",
    "eventtime",
    "slicelength",
    "filesize",
    "checksum",
    "tzoffset",
)
NUMERIC = set(CALLBACK) - {"segid", "checksum"}
REQUEST = {
    "devId",
    "checksum",
    "requestTime",
    "storageMode",
    "returnMode",
    "version",
    "sliceLength",
    "sliceNum",
    "channel",
    "tzoffset",
}
REQUEST_EXTENSION = {"requestMode", "feature"}


class Refuse(ValueError):
    """Deliberately omit any supplied values from rejection messages."""


class RepeatedGrant(Refuse):
    """The request was already granted on this link, not necessarily this window."""

    def __init__(self, *, current: bool) -> None:
        super().__init__("retired grant")
        self.current = current


class ReusedTicket(Refuse):
    """A known ticket was already busy, pending or confirmed."""


type SetFailureCode = Literal[
    "insufficient_parts",
    "drain_expired",
    "confirmation_expired",
    "upload_failed",
    "first_slot",
    "slot_gap",
    "packet_gap",
    "start_label",
    "end_label",
]


@dataclass(frozen=True, slots=True)
class NativeLabelBoundary:
    """Inclusive label deviations and coarse PES steps, not evidence of playability."""

    previous_end_early_seconds: int
    start_late_seconds: int
    video_step: BoundaryStep | None
    audio_step: BoundaryStep | None


@dataclass(frozen=True, slots=True)
class NativeSetFailure:
    """State at an incomplete or discontinuous automatic set decision.

    Part numbers are one-based among uploaded parts in slot order. Counts do
    not include the unused header destination. No ticket or clock values.
    """

    code: SetFailureCode
    granted_parts: int
    uploaded_parts: int
    confirmed_parts: int
    incoming: int
    reserved_bytes: int
    part: int | None = None
    boundary: NativeLabelBoundary | None = field(default=None, kw_only=True)


class DiscontinuousSet(Refuse):
    """Preserve both the original error and the first failed check."""

    def __init__(self, failure: NativeSetFailure) -> None:
        super().__init__("first slot" if failure.code == "first_slot" else "gap")
        self.failure = failure


def check(ok, why="unexpected form"):
    if not ok:
        raise Refuse(why)


def unique(pairs):
    d = dict(pairs)
    check(len(d) == len(pairs), "duplicate")
    return d


def load(payload):
    check(0 < len(payload) <= 8192, "size")
    try:
        obj = json.loads(
            payload.rstrip(bytes(1)).decode("utf8"),
            object_pairs_hook=unique,
            parse_constant=lambda _: check(False),
        )
    except (ValueError, RecursionError):
        raise Refuse("invalid object") from None
    check(type(obj) is dict, "not an object")
    return obj


def encode(obj):
    return json.dumps(obj, separators=(",", ":"), allow_nan=False)


def integer(value):
    return type(value) is int and -(2**52) < value < 2**52


def request_shape(data):
    """Accept only the original query or its observed all-zero extension."""
    fields = set(data)
    return fields == REQUEST or (
        fields == REQUEST | REQUEST_EXTENSION
        and all(integer(data[k]) and data[k] == 0 for k in REQUEST_EXTENSION)
    )


def safevalue(value):
    return type(value) is str and re.fullmatch("[!-~]{1,128}", value) is not None


def private_dir(parent):
    path = Path(parent)
    st = path.lstat()
    check(
        path.is_absolute()
        and path == path.resolve()
        and stat.S_ISDIR(st.st_mode)
        and (st.st_uid == os.getuid())
        and (not st.st_mode & 0o077),
        "private directory required",
    )
    return path


def exclusive(path, data, *, dir_fd=None):
    """No replace, no following an existing leaf. ACK only a flushed object."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as f:
            check(f.write(data) == len(data), "short write")
            f.flush()
            os.fsync(f.fileno())
        if dir_fd is None:
            sync_dir(path.parent)
    except BaseException:
        if dir_fd is None:
            path.unlink(missing_ok=True)
        else:
            os.unlink(path, dir_fd=dir_fd)
        raise


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def parse_form(data, boundary, max_part_bytes=OBJECT):
    start = b"--" + boundary + b"\r\n"
    tail = b"\r\n--" + boundary + b"--\r\n"
    check(
        data.startswith(start)
        and data.endswith(tail)
        and len(data) <= max_part_bytes + FORM_OVERHEAD
    )
    # Scan only the bounded fields. Splitting the whole form copies the video repeatedly.
    pos = len(start)
    separator = b"\r\n" + start
    pairs = []
    for _ in range(len(CALLBACK) + 1):
        end = data.find(separator, pos, FORM_OVERHEAD)
        check(end >= 0)
        block = data[pos:end]
        pos = end + len(separator)
        m = re.fullmatch(
            b'Content-Disposition: form-data; name="([a-z:]+)"\\r\\n\\r\\n([!-~]{1,128})', block
        )
        if m is None:
            raise Refuse("field")
        pairs.append(tuple(t.decode("ascii") for t in m.groups()))
    meta = unique(pairs)
    check(set(meta) == {"ticket"} | {"x:" + k for k in CALLBACK})
    token = meta.pop("ticket")
    info = {k: meta["x:" + k] for k in CALLBACK}
    for name in NUMERIC:
        raw = info[name]
        check(re.fullmatch("0|-?[1-9][0-9]{0,15}", raw))
        info[name] = int(raw)
        check(integer(info[name]))
    disposition = b'Content-Disposition: form-data; name="file"; filename="record"\r\nContent-Type: application/octet-stream\r\n\r\n'
    check(data.startswith(disposition, pos))
    pos += len(disposition)
    stop = len(data) - len(tail)
    check(0 < stop - pos == info["filesize"] <= max_part_bytes)
    check(data.find(b"\r\n--" + boundary, pos, stop) < 0)
    return (token, info, data[pos:stop])


@dataclass(slots=True)
class UploadProgress:
    """Fixed operation labels only. Each admitted request has its own instance."""

    step: str = "body_read"


@dataclass(repr=False)
class Slot:
    bucket: int
    expires_at: float = 0.0
    ticket: str = field(default_factory=lambda: secrets.token_urlsafe(20))
    meta: dict | None = None
    digest: str | None = None
    matched: bool = False
    busy: bool = False
    edge: PartEdge | None = None
    signature: object | None = None


def inline_header(data, previous=None):
    """Require the SDK's v1.1 layout, not just the observed four-byte prefix."""
    check(len(data) > 40, "short inline object")
    try:
        h = parse_ezviz_stream_header(data[:40])
    except PyEzvizError:
        raise Refuse("inline header") from None
    check(
        h.video_codec in ("hevc", "h264") and (previous is None or h == previous), "inline format"
    )
    return h


def validate_origin(endpoint: str):
    u = urlsplit(endpoint)
    check(
        u.scheme == "https"
        and u.hostname
        and re.fullmatch("[a-z0-9.-]{1,127}", u.hostname)
        and (u.hostname.count(".") >= 1)
        and all(
            re.fullmatch("[a-z0-9]([a-z0-9-]*[a-z0-9])?", x) and len(x) <= 63
            for x in u.hostname.split(".")
        )
        and (u.port != 0)
        and (endpoint == "https://" + u.hostname + (f":{u.port}" if u.port else "")),
        "expected dedicated HTTPS origin",
    )
    return u


class UploadWindow:
    """Single-use, one peer, one channel. No picture route, arbitrary URLs or filesystem names."""

    def __init__(  # noqa: PLR0913 - explicit window policies and clocks
        self,
        parent,
        serial,
        device_id,
        endpoint,
        *,
        clock=time.monotonic,
        wall=time.time,
        recent=(),
        per_grant=False,
        observe_boundaries=False,
        max_set_bytes=TOTAL,
        max_part_bytes=OBJECT,
    ):
        self.max_set_bytes: int = validate_max_set_bytes(max_set_bytes)
        self.max_part_bytes: int = validate_max_part_bytes(max_part_bytes)
        self.parent = private_dir(parent)
        u = validate_origin(endpoint)
        check(re.fullmatch("[A-Za-z0-9]{9}", serial) and len(device_id) == 32, "enrollment")
        self.serial = serial
        self.device_id = device_id
        self.endpoint = endpoint
        self.authority = u.netloc
        self.clock, self.wall = (clock, wall)
        self.per_grant = per_grant
        self.segmented = False
        self.gap_failure: NativeSetFailure | None = None
        self._positions: dict[int, tuple[int, int]] = {}
        self._retired: deque[int] = deque(maxlen=32)
        self._staged_from: Path | None = None
        self.observe_boundaries = observe_boundaries
        self.started = clock()
        # Only the automatic idle policy owns the lifetime of a set. Its
        # tickets still have finite, non-renewable deadlines of their own.
        self.deadline = math.inf if per_grant else self.started + TTL
        self.seg = secrets.token_hex(12)
        self.recent = recent
        self._private: Path | None = None
        self.slots = {}
        self.sequences = {}
        self.profile = None
        self._extended_request: bool | None = None
        self.incoming = 0
        self.reserved = self.committed = 0
        self.closed = False
        self.io = asyncio.Lock()

    @property
    def private(self) -> Path:
        # No filesystem allocation for a malformed first request. A scoped
        # directory is created explicitly on open (manual) or first grant.
        if self._private is None:
            self._private = Path(tempfile.mkdtemp(prefix=".pending-", dir=self.parent))
        return self._private

    def active(self):
        check(not self.closed and self.clock() < self.deadline, "expired")

    def _active_slot(self, slot: Slot) -> None:
        self.active()
        check(self.clock() < slot.expires_at, "expired ticket")

    def _grant_range(self, first: int, count: int, now: float) -> tuple[int, int]:
        """Return the usable half-open range without allocating or renewing slots."""
        if self.slots:
            lo = min(k for k in self.slots if k != HEADER)
            if self.per_grant:
                # As at the hour boundary, offer only the slots that still fit.
                count = min(count, lo + MAX_SLOTS - first)
            check(lo <= first <= max(self.slots) + 1 and first + count <= lo + MAX_SLOTS, "range")
        end = first + count
        init = self.slots.get(HEADER)
        check(not init or (init.meta is None and (not init.busy)), "overlap")
        while first < end:
            prior = self.slots.get(first)
            if prior is None or not prior.matched:
                break
            check(prior.meta is not None and (not prior.busy), "overlap")
            first += 1
        check(first < end, "overlap")
        check(
            all(
                k not in self.slots or (self.slots[k].meta is None and (not self.slots[k].busy))
                for k in range(first, end)
            ),
            "overlap",
        )
        # Overlaps can share unused destinations but never renew them.
        check(
            all(k not in self.slots or now < self.slots[k].expires_at for k in range(first, end)),
            "expired overlap",
        )
        return first, end

    def request(self, seq, d):
        self.active()
        check(integer(seq) and 0 < seq < 2**31 and request_shape(d), "request shape")
        check(all(integer(d[k]) for k in REQUEST - {"devId", "checksum"}), "number")
        check(safevalue(d["devId"]) and safevalue(d["checksum"]), "string")
        check(
            d["devId"] == self.serial or hmac.compare_digest(d["devId"].encode(), self.device_id),
            "device",
        )
        check(
            d["channel"] == 1
            and d["returnMode"] == d["version"] == 1
            and (0 <= d["storageMode"] <= 4),
            "mode",
        )
        size = d["sliceLength"]
        count = d["sliceNum"]
        check(size == 5 and 1 <= count <= 10, "slices")
        check(
            abs(d["tzoffset"]) <= 14 * 3600000
            and d["tzoffset"] % 60000 == 0
            and (abs(d["requestTime"] - round(self.wall() * 1000)) <= 90000),
            "time",
        )
        fp = hashlib.sha256(encode(sorted(d.items())).encode()).digest()
        check(seq not in self._retired, "sequence")
        if seq in self.sequences:
            prev, answer, expires_at = self.sequences[seq]
            check(prev == fp and answer is not None, "sequence")
            check(self.clock() < expires_at, "expired grant")
            return answer
        if fp in self.recent:
            # The recent history spans automatic windows on this connection.
            # Use the live window's grants only to classify, never to reissue.
            current = any(saved == fp for saved, _, _ in self.sequences.values())
            raise RepeatedGrant(current=current)
        check(
            len(self.sequences) < 32
            and sum(answer is not None for _, answer, _ in self.sequences.values()) < 4,
            "limit",
        )
        profile = (d["devId"], d["storageMode"], size, d["tzoffset"])
        extended = d.keys() >= REQUEST_EXTENSION
        check(
            (self.profile is None or self.profile == profile)
            and (self._extended_request is None or self._extended_request == extended),
            "profile",
        )
        count = min(count, GRANT_SLOTS)
        first = d["requestTime"] // (size * 1000)
        per_hour = 3600 // size
        count = min(count, per_hour - first % per_hour)
        now = self.clock()
        first, end = self._grant_range(first, count, now)
        expires_at = min(now + TTL, self.deadline)
        self.profile = profile
        self._extended_request = extended

        def dest(k):
            if k not in self.slots or (k == HEADER and now >= self.slots[k].expires_at):
                self.slots[k] = Slot(k, expires_at=expires_at)
            return dict(
                url=self.endpoint,
                index=k % per_hour if k >= 0 else HEADER,
                fields=dict(ticket=self.slots[k].ticket),
            )

        inner = dict(
            devId=d["devId"],
            channel=1,
            cloudType=4,
            beginIndex=first % per_hour,
            endIndex=first % per_hour + (end - first) - 1,
            segId=self.seg,
            expireAfterDays=1,
            extjson="{}",
            callbackPrefix="x:",
            headerUrlInfo=dest(HEADER),
            uploadVideoUrlInfos=[dest(k) for k in range(first, end)],
        )
        answer = encode(dict(resultCode=10000, resultMessage="OK", responseJson=encode(inner)))
        replay_until = min(self.slots[k].expires_at for k in range(first, end))
        self.sequences[seq] = (fp, answer, replay_until)
        if self.segmented:
            self._positions[seq] = first, end
        return answer

    def lookup(self, token):
        self.active()
        check(re.fullmatch("[A-Za-z0-9_-]{27}", token), "ticket")
        slot = next((s for s in self.slots.values() if hmac.compare_digest(token, s.ticket)), None)
        if slot is None:
            raise Refuse("unavailable: unknown")
        self._active_slot(slot)
        if slot.busy:
            raise ReusedTicket("unavailable: busy")
        if slot.matched:
            raise ReusedTicket("unavailable: confirmed")
        if slot.meta is not None:
            raise ReusedTicket("unavailable: pending")
        return slot

    def name(self, slot, *, relative_to=0):
        if slot.bucket == HEADER:
            return "init.bin"
        return f"part-{slot.bucket - relative_to:012d}.bin"

    def validate(self, slot, m):
        if self.profile is None:
            raise Refuse("profile")
        _, mode, size, offset = self.profile
        check(
            m["segid"] == self.seg
            and m["storagemode"] == mode
            and (m["slicelength"] == size)
            and (m["tzoffset"] == offset)
            and (0 <= m["crypt"] <= 255),
            "metadata",
        )
        t, u, event = (m["begintime"], m["endtime"], m["eventtime"])
        # Header URLs are required by the wire contract, but this profile embeds
        # IMKH in every video object. A separate init upload is unsupported.
        check(slot.bucket != HEADER, "inline profile")
        one_tick = 0 < t == u and t % 1000 == 0
        check(
            m["index"] == slot.bucket % (3600 // size)
            and (0 < t < u or one_tick)
            and t % 1000 == u % 1000 == 0
            and t // (size * 1000) == (u if one_tick else u - 1) // (size * 1000) == slot.bucket
            and u <= slot.bucket * 5000 + 4000,
            "slot",
        )
        # Some devices send a negative missing-event sentinel in multipart but
        # canonicalize it to -1 in the DAS confirmation. Zero remains a value.
        if event < -1:
            m["eventtime"] = -1
        else:
            check(event == -1 or abs(event - t) <= 120000, "event")

    async def ingest(self, body, boundary, *, progress: UploadProgress | None = None):
        if progress is None:
            progress = UploadProgress()
        progress.step = "multipart"
        if len(body) > MAX_FORM_BYTES:
            token, meta, blob = await self._worker(parse_form, body, boundary, self.max_part_bytes)
        else:
            token, meta, blob = parse_form(body, boundary, self.max_part_bytes)
        progress.step = "ticket_recheck"
        slot = self.lookup(token)
        progress.step = "metadata"
        self.validate(slot, meta)
        progress.step = "inline_header"
        header = inline_header(blob)
        progress.step = "set_limit"
        check(self.committed + self.reserved + len(blob) <= self.max_set_bytes, "budget")
        progress.step = "storage"
        self.reserved += len(blob)
        slot.busy = True
        path = self.private / self.name(slot)
        try:
            async with self.io:
                progress.step = "window_changed"
                self._active_slot(slot)
                progress.step = "storage"
                job = asyncio.create_task(asyncio.to_thread(self._store, path, blob, header))
                try:
                    slot.edge, digest = await asyncio.shield(job)
                    slot.signature = header
                    progress.step = "window_changed"
                    self._active_slot(slot)
                except asyncio.CancelledError:
                    await job
                    path.unlink(missing_ok=True)
                    raise
                except Refuse:
                    path.unlink(missing_ok=True)
                    raise
                slot.digest = digest
                slot.meta = meta
                self.committed += len(blob)
        finally:
            self.reserved -= len(blob)
            slot.busy = False

    def _store(self, path, blob, header) -> tuple[PartEdge | None, str]:
        edge = None
        if self.segmented:
            # Leave malformed input to the original timeline check at seal.
            with suppress(PyEzvizError):
                edge = part_edge(
                    blob[40:],
                    cast(VideoCodec, header.video_codec),
                    audio_required=header.audio_codec == "aac",
                )
        digest = hashlib.sha256(blob).hexdigest()
        exclusive(path, blob)
        return edge, digest

    def confirm(self, seq, d):
        self.active()
        check(
            self.profile
            and integer(seq)
            and (0 < seq < 2**31)
            and (seq not in self.sequences and seq not in self._retired)
            and (len(self.sequences) < 32),
            "report",
        )
        fields = set(CALLBACK) | {"devid", "channel", "cloudtype", "extjson"}
        if self._extended_request:
            fields.add("requestMode")
        check(
            set(d) - {"seclabels"} == fields
            and ("seclabels" not in d or type(d["seclabels"]) is str),
            "report shape",
        )
        if self._extended_request:
            check(integer(d["requestMode"]) and d["requestMode"] == 0, "report mode")
        check(all(integer(d[k]) for k in NUMERIC | {"channel", "cloudtype"}), "report number")
        if self.profile is None:
            raise Refuse("profile")
        key = d["begintime"] // (1000 * self.profile[2])
        slot = self.slots.get(key)
        if slot is None or slot.meta is None:
            raise Refuse("unclaimed report")
        check(slot and key >= 0 and slot.meta and (not slot.matched), "unclaimed report")
        check(
            d["devid"] == self.profile[0]
            and d["channel"] == 1
            and (d["cloudtype"] == 4)
            and (d["extjson"] == "{}")
            and all(d[k] == slot.meta[k] for k in CALLBACK),
            "report mismatch",
        )
        self._active_slot(slot)
        slot.matched = True
        self.sequences[seq] = (None, None, None)
        if self.segmented:
            self._positions[seq] = key, key + 1
            # A camera may request a single destination at a time. Only
            # grants with outstanding destinations need a replayable reply.
            for number, (start, end) in tuple(self._positions.items()):
                if self.sequences[number][1] is not None and all(
                    self.slots[k].matched for k in range(start, end)
                ):
                    self._retire(number)

    def _retire(self, seq: int) -> None:
        self._retired.append(seq)
        del self._positions[seq], self.sequences[seq]

    def handle(self, pub):
        self.active()
        check(
            pub.metadata.get("CmdVer") == "v1.0.0"
            and type(pub.metadata.get("MsgType")) is int
            and (pub.metadata["MsgType"] == 1),
            "envelope",
        )
        if pub.topic == QUERY:
            return self.request(pub.sequence, load(pub.body))
        check(pub.topic == REPORT, "route")
        data = load(pub.body)
        self.confirm(pub.sequence, data)
        return None

    def revoke(self):
        self.closed = True
        self.sequences.clear()

    def set_failure(
        self,
        code: SetFailureCode,
        part: int | None = None,
        *,
        boundary: NativeLabelBoundary | None = None,
    ) -> NativeSetFailure:
        """Take a bounded snapshot before detachment or destruction of the slots."""
        slots = [s for k, s in self.slots.items() if k >= 0]
        return NativeSetFailure(
            code=code,
            granted_parts=len(slots),
            uploaded_parts=sum(s.meta is not None for s in slots),
            confirmed_parts=sum(s.matched for s in slots),
            incoming=self.incoming,
            reserved_bytes=self.reserved,
            part=part,
            boundary=boundary,
        )

    def _label_boundary(self, a, b) -> NativeLabelBoundary | None:
        if not self.observe_boundaries:
            return None
        # Only after the rejection is certain, off the server loop. No manifest
        # is produced and a failed measurement must not hide the original code.
        video: BoundaryStep | None
        audio: BoundaryStep | None
        try:
            check(a.meta["crypt"] == b.meta["crypt"], "inline metadata")
            left, header = self._verified_part(a, None)
            right, _ = self._verified_part(b, header)
            check(header.audio_codec == "aac" or header.audio_codec_code == 0, "audio profile")
            video, audio = boundary_steps(
                left[40:],
                right[40:],
                # inline_header already requires one of these two codecs.
                video_codec=cast(VideoCodec, header.video_codec),
                audio_required=header.audio_codec == "aac",
            )
        except (ValueError, OSError, PyEzvizError):
            # Preserve the original label rejection. Neither packet step is
            # trustworthy when the optional measurement failed.
            video = audio = None
        return NativeLabelBoundary(
            previous_end_early_seconds=(a.bucket * 5000 + 4000 - a.meta["endtime"]) // 1000,
            start_late_seconds=(b.meta["begintime"] - b.bucket * 5000) // 1000,
            video_step=video,
            audio_step=audio,
        )

    @staticmethod
    def _continuous(a: Slot, b: Slot) -> bool:
        return (
            a.meta is not None
            and b.meta is not None
            and b.bucket == a.bucket + 1
            and b.meta["begintime"] == b.bucket * 5000
            and a.meta["endtime"] == b.bucket * 5000 - 1000
            and a.meta["crypt"] == b.meta["crypt"]
            and a.signature == b.signature
            and a.edge is not None
            and b.edge is not None
            and b.edge.follows(a.edge)
        )

    def _cut(self, target: int) -> list[Slot]:
        # Keep two confirmed parts for a separately playable tail. A missing
        # slot, unconfirmed part or bad seam must never become a cut point.
        prefix: list[Slot] = []
        for k in sorted(self.slots):
            if k < 0:
                continue
            slot = self.slots[k]
            if not slot.matched or slot.meta is None or slot.edge is None:
                break
            if prefix:
                prev = prefix[-1]
                if not self._continuous(prev, slot):
                    break
                if len(prefix) > target and prev.edge is not None and prev.edge.candidate:
                    return prefix[:-1]
            prefix.append(slot)
        return []

    def split(self, target: int) -> UploadWindow | None:
        """Transfer ownership on the server loop. Never rotate the link or its live tickets."""
        if not self.segmented or self.closed or self.incoming or self.reserved:
            return None
        prefix = self._cut(target)
        if not prefix:
            return None
        sealed = UploadWindow(
            self.parent,
            self.serial,
            self.device_id,
            self.endpoint,
            per_grant=True,
            max_set_bytes=self.max_set_bytes,
            max_part_bytes=self.max_part_bytes,
            observe_boundaries=self.observe_boundaries,
        )
        sealed.segmented = True
        sealed.profile = self.profile
        sealed._staged_from = self.private
        sealed.slots[HEADER] = Slot(HEADER)
        for slot in prefix:
            sealed.slots[slot.bucket] = self.slots.pop(slot.bucket)
        sealed.committed = sum(s.meta["filesize"] for s in prefix if s.meta is not None)
        self.committed -= sealed.committed
        for seq, (first, _) in tuple(self._positions.items()):
            if first <= prefix[-1].bucket:
                # Do not replay a reply containing any retired destination.
                self._retire(seq)
        return sealed

    def _stage_prefix(self) -> None:
        """Move only retired files off-loop; the active directory outlives this worker."""
        source = self._staged_from
        if source is not None:
            try:
                for key, slot in self.slots.items():
                    if key != HEADER:
                        name = self.name(slot)
                        (source / name).rename(self.private / name)
            except BaseException:
                for key, slot in self.slots.items():
                    if key != HEADER:
                        (source / self.name(slot)).unlink(missing_ok=True)
                raise
            self._staged_from = None

    def _discontinuity(self, slots) -> NativeSetFailure | None:
        if slots[0].bucket != min(k for k in self.slots if k >= 0):
            return self.set_failure("first_slot", 1)
        for pos, (a, b) in enumerate(pairwise(slots), 2):
            if b.bucket != a.bucket + 1:
                return self.set_failure("slot_gap", pos)
            if b.meta["begintime"] != b.bucket * 5000:
                return self.set_failure("start_label", pos, boundary=self._label_boundary(a, b))
            if a.meta["endtime"] != b.meta["begintime"] - 1000:
                return self.set_failure("end_label", pos - 1, boundary=self._label_boundary(a, b))
            if self.segmented and a.edge and b.edge and not b.edge.follows(a.edge):
                return self.set_failure("packet_gap", pos)
        return None

    def _verified_part(self, slot, signature):
        """Check the same bytes used for the diagnostic snapshot."""
        path = self.private / self.name(slot)
        st = path.lstat()
        check(
            stat.S_ISREG(st.st_mode)
            and st.st_uid == os.getuid()
            and not st.st_mode & 0o077
            and st.st_nlink == 1
            and st.st_size == slot.meta["filesize"],
            "file",
        )
        data = path.read_bytes()
        check(hashlib.sha256(data).hexdigest() == slot.digest, "integrity")
        return data, inline_header(data, signature)

    def _index(self, slots, *, diagnostic=False, issue=None):
        """Build independent indexes; never rewrite the decoder's manifest in place."""
        start = slots[0].meta["begintime"]
        base = slots[0].bucket if diagnostic else 0
        objects = []
        for slot in slots:
            item = dict(
                file=self.name(slot, relative_to=base),
                size=slot.meta["filesize"],
                sha256=slot.digest,
                report=slot.matched,
                offset_ms=slot.meta["begintime"] - start,
            )
            if diagnostic:
                item["end_offset_ms"] = slot.meta["endtime"] - start
            objects.append(item)
        index = dict(
            schema=1,
            status="diagnostic-only" if issue else "matched-objects",
            complete_clip=False,
            objects=objects,
            span_ms=slots[-1].meta["endtime"] - start,
            layout="inline-imkh",
            tick_delta_ms=1000,
        )
        if issue:
            index["issue"] = "first slot" if issue.code == "first_slot" else "gap"
        return encode(index).encode()

    def _gap_cut(self, slots: list[Slot], issue: NativeSetFailure) -> int:
        """Only one forward break, after at least two complete, contiguous parts."""
        if (
            not self.segmented
            or issue.code not in ("start_label", "packet_gap")
            or issue.part is None
            or issue.part < 3
            or slots[0].edge is None
            or not slots[0].edge.candidate
        ):
            return 0
        cut = issue.part - 1
        for pos, (a, b) in enumerate(pairwise(slots), 1):
            if pos != cut:
                if not self._continuous(a, b):
                    return 0
            elif (
                b.bucket != a.bucket + 1
                or a.meta is None
                or a.meta["endtime"] != a.bucket * 5000 + 4000
                or a.edge is None
                or b.edge is None
                or not b.edge.forward_gap(a.edge)
            ):
                return 0
        return cut

    def _prepare(self, diagnostic=False, save_before_gap=False):
        self._stage_prefix()
        slots = [s for k, s in sorted(self.slots.items()) if k >= 0 and s.meta]
        init = self.slots.get(HEADER)
        if init is None or self.profile is None or not slots or not all(s.matched for s in slots):
            raise Refuse("unconfirmed")
        check(init.meta is None and len(slots) >= 2 and self.profile[2] == 5, "inline profile")
        issue = self._discontinuity(slots)
        cut = self._gap_cut(slots, issue) if issue and save_before_gap and not diagnostic else 0
        if issue and not diagnostic and not cut:
            raise DiscontinuousSet(issue)
        check(all(s.meta["crypt"] == slots[0].meta["crypt"] for s in slots), "inline metadata")
        check(
            sum(s.meta["filesize"] for s in slots) == self.committed <= self.max_set_bytes
            and {p.name for p in self.private.iterdir()} == {self.name(s) for s in slots},
            "object set",
        )
        snapshot: dict[str, bytes] = {}
        signature = None
        for slot in slots:
            data, signature = self._verified_part(slot, signature)
            if diagnostic:
                snapshot[self.name(slot, relative_to=slots[0].bucket)] = data
        if cut:
            # Check every original object above, including the rejected suffix.
            # Only the verified prefix may enter the ordinary decoder handoff.
            for slot in slots[cut:]:
                (self.private / self.name(slot)).unlink()
            slots = slots[:cut]
        if not issue or cut:
            exclusive(self.private / "manifest.json", self._index(slots))
        if diagnostic:
            # Keep the index last. Gaps never produce a decoder-readable handoff.
            name = "diagnostic.json" if issue else "manifest.json"
            snapshot[name] = self._index(slots, diagnostic=True, issue=issue)
        return issue, snapshot, cut

    @staticmethod
    async def _worker(fn, *args):
        task = asyncio.create_task(asyncio.to_thread(fn, *args))
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            await task
            raise

    @asynccontextmanager
    async def sealed(self, *, retain: bool, save_diagnostic=None, save_before_gap=False):
        """Close admission and validate before handing off; remove only our files."""
        valid = not self.closed and self.clock() < self.deadline and (not self.reserved)
        self.revoke()
        async with self.io:
            try:
                if retain:
                    check(valid, "closed")
                    issue, snapshot, cut = await self._worker(
                        self._prepare, save_diagnostic is not None, save_before_gap
                    )
                    check(self.clock() < self.deadline, "expired")
                    if save_diagnostic is not None:
                        await self._worker(save_diagnostic, snapshot)
                        del snapshot
                    if issue:
                        if not cut:
                            raise DiscontinuousSet(issue)
                        self.gap_failure = issue
                yield self.private
            finally:
                if self._private is not None and self.private.exists():
                    for s in self.slots.values():
                        (self.private / self.name(s)).unlink(missing_ok=True)
                    (self.private / "manifest.json").unlink(missing_ok=True)
                    self.private.rmdir()
                self.slots.clear()
                self.profile = None

    async def close(self, retain=False):
        async with self.sealed(retain=retain):
            if not retain:
                return None
            out = self.parent / ("capture-" + secrets.token_hex(16))
            # Reserve the destination exclusively: even a generated-name
            # collision must not replace an existing directory.
            out.mkdir(mode=0o700)
            try:
                self.private.rename(out)
            except BaseException:
                out.rmdir()
                raise
            try:
                sync_dir(self.parent)
            except OSError:
                out.rename(self.private)
                raise
            return out
