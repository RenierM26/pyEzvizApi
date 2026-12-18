"""Bounded ledger and private storage controls with entirely synthetic messages."""

from __future__ import annotations

import asyncio
import json
import stat
import threading

import pytest

from pyezvizapi.selfhosted import _native_upload as native

from ._ecdh_peer import DEVICE_ID
from ._native_peer import (
    BLOB,
    BOUNDARY,
    BUCKET,
    HEADER,
    NOW,
    fill,
    form,
    grant,
    metadata,
    new_window,
    publish,
    report,
    request,
)


@pytest.mark.parametrize("first_offset", [0, 1000, 2000, 3000, 4000])
@pytest.mark.parametrize("last_span", [0, 1000, 2000, 3000, 4000])
def test_inclusive_labels_and_private_manifest(tmp_path, first_offset, last_span):
    async def run():
        window = new_window(tmp_path)
        reply = grant(window)
        assert len(reply["uploadVideoUrlInfos"]) == 7
        assert reply["headerUrlInfo"]["index"] == -1
        assert reply["callbackPrefix"] == "x:" and reply["cloudType"] == 4
        await fill(window, BUCKET, begintime=NOW + first_offset)
        await fill(window, BUCKET + 1, sequence=3, endtime=NOW + 5000 + last_span)
        out = await window.close(retain=True)
        assert out and out.parent == tmp_path and not window.private.exists()
        manifest = json.loads((out / "manifest.json").read_bytes())
        assert manifest["span_ms"] == 5000 + last_span - first_offset
        assert [o["offset_ms"] for o in manifest["objects"]] == [0, 5000 - first_offset]
        assert manifest["complete_clip"] is False
        assert manifest["layout"] == "inline-imkh"
        assert stat.S_IMODE(out.stat().st_mode) == 0o700
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in out.iterdir())
        serialized = (out / "manifest.json").read_bytes()
        for value in (b"synthetic", DEVICE_ID, window.serial.encode(), window.seg.encode()):
            assert value not in serialized
        assert all(s.ticket.encode() not in serialized for s in window.slots.values())

    asyncio.run(run())


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("channel", True),
        ("channel", 2),
        ("returnMode", 0),
        ("version", 2),
        ("storageMode", -1),
        ("storageMode", 5),
        ("sliceLength", 10),
        ("sliceNum", 0),
        ("sliceNum", 11),
        ("requestTime", NOW - 90001),
        ("tzoffset", 1),
        ("tzoffset", 15 * 3600000),
        ("devId", "unknown"),
        ("checksum", ""),
        ("checksum", "x" * 129),
        ("checksum", "line\nbreak"),
    ],
)
def test_request_refusal_has_no_grants(tmp_path, key, value):
    async def run():
        window = new_window(tmp_path)
        with pytest.raises(native.Refuse):
            grant(window, **{key: value})
        assert not window.slots and not window.sequences
        await window.close()
        assert not list(tmp_path.iterdir())

    asyncio.run(run())


def test_reply_replay_profile_and_limits(tmp_path):
    async def run():
        window = new_window(tmp_path)
        one = grant(window)
        assert one == grant(window)
        with pytest.raises(native.Refuse, match="sequence"):
            grant(window, sliceNum=6)
        with pytest.raises(native.Refuse, match="profile"):
            grant(window, 2, storageMode=1)
        for seq in (2, 3, 4):
            grant(window, seq)
        with pytest.raises(native.Refuse, match="limit"):
            grant(window, 5)
        await window.close()

    asyncio.run(run())


def test_twenty_slot_range_and_confirmed_overlap(tmp_path):
    async def run():
        window = new_window(tmp_path)
        grant(window)
        await fill(window, BUCKET)
        reply = grant(window, 3)
        assert len(reply["uploadVideoUrlInfos"]) == 6
        assert reply["beginIndex"] == (BUCKET + 1) % 720
        grant(window, 4, requestTime=NOW + 35000)
        with pytest.raises(native.Refuse, match="range"):
            grant(window, 5, requestTime=NOW + 70000)
        assert len(window.slots) == 15  # fourteen video slots + mandatory header URL
        with pytest.raises(native.Refuse):
            window.lookup(window.slots[BUCKET].ticket)
        await window.close()

    asyncio.run(run())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("segid", "foreign"),
        ("storagemode", 2),
        ("index", 999),
        ("crypt", 256),
        ("begintime", NOW - 1),
        ("begintime", NOW + 1),
        ("endtime", NOW - 1),
        ("endtime", NOW + 5000),
        ("endtime", NOW + 4001),
        ("eventtime", 0),
        ("eventtime", NOW + 120001),
        ("slicelength", 10),
        ("tzoffset", 60000),
        ("filesize", len(BLOB) - 1),
    ],
)
def test_invalid_metadata_rejected_before_write(tmp_path, field, value):
    async def run():
        window = new_window(tmp_path)
        grant(window)
        meta = metadata(window, BUCKET, **{field: value})
        with pytest.raises(native.Refuse):
            await window.ingest(form(window.slots[BUCKET].ticket, meta), BOUNDARY)
        assert window.committed == window.reserved == 0
        assert not list(window.private.iterdir())
        await window.close()

    asyncio.run(run())


def test_event_sentinel_needs_exact_confirmation(tmp_path):
    async def run():
        window = new_window(tmp_path)
        grant(window)
        meta = metadata(window, BUCKET, eventtime=-123456)
        await window.ingest(form(window.slots[BUCKET].ticket, meta), BOUNDARY)
        with pytest.raises(native.Refuse, match="mismatch"):
            window.confirm(2, report(meta))
        window.confirm(2, report(meta, eventtime=-1))
        with pytest.raises(native.Refuse):
            window.confirm(3, report(meta, eventtime=-1))
        with pytest.raises(native.Refuse):
            window.confirm(2, report(meta, eventtime=-1))
        await window.close()

    asyncio.run(run())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("devid", "another"),
        ("channel", 2),
        ("cloudtype", 0),
        ("extjson", "{} "),
        ("checksum", "other"),
        ("filesize", 1),
        ("eventtime", -2),
        ("crypt", True),
        ("seclabels", {}),
        ("extra", "field"),
    ],
)
def test_confirmation_is_exact(tmp_path, field, value):
    async def run():
        window = new_window(tmp_path)
        grant(window)
        meta = metadata(window, BUCKET)
        await window.ingest(form(window.slots[BUCKET].ticket, meta), BOUNDARY)
        with pytest.raises(native.Refuse):
            window.confirm(2, report(meta, **{field: value}))
        assert not window.slots[BUCKET].matched
        await window.close()

    asyncio.run(run())


@pytest.mark.parametrize(
    "bad",
    [
        b"[]",
        b'{"a":1,"a":2}',
        b'{"a":NaN}',
        b" " * 8193,
        b"\xff",
        b'{"a":',
    ],
)
def test_json_has_no_ambiguity(bad):
    with pytest.raises(native.Refuse):
        native.load(bad)


@pytest.mark.parametrize(
    "origin",
    [
        "http://relay.fixture.invalid",
        "https://relay.fixture.invalid/",
        "https://name:pass@relay.fixture.invalid",
        "https://relay.fixture.invalid/?x",
        "https://relay.fixture.invalid/#x",
        "https://-bad.invalid",
        "https://relay.fixture.invalid:0",
        "https://relay.fixture.invalid:70000",
        "https://localhost",
        "https://relay.fixture.invalid\n",
    ],
)
def test_no_arbitrary_upload_destination(origin):
    with pytest.raises(ValueError):
        native.validate_origin(origin)


@pytest.mark.parametrize("failure", ["unknown", "busy", "pending", "init", "header", "budget"])
def test_admission_refusals(tmp_path, failure):
    async def run():
        window = new_window(tmp_path)
        grant(window)
        bucket = -1 if failure == "init" else BUCKET
        slot = window.slots[bucket]
        token = "A" * 27 if failure == "unknown" else slot.ticket
        blob = b"no header" if failure == "header" else BLOB
        meta = metadata(window, bucket, blob)
        if failure == "busy":
            slot.busy = True
        if failure == "pending":
            slot.meta = meta
        if failure == "budget":
            window.committed = native.TOTAL
        with pytest.raises(native.Refuse):
            await window.ingest(form(token, meta, blob), BOUNDARY)
        assert not list(window.private.iterdir()) and not window.reserved
        await window.close()

    asyncio.run(run())


@pytest.mark.parametrize(
    "failure",
    [
        "unconfirmed",
        "one",
        "gap",
        "missing_first",
        "format",
        "crypt",
        "digest",
        "mode",
        "hardlink",
        "missing",
        "expired",
    ],
)
def test_unsafe_retention_is_discarded(tmp_path, failure):
    async def run():
        time = [0.0]
        window = new_window(tmp_path, clock=lambda: time[0])
        grant(window)
        start = BUCKET + 1 if failure == "missing_first" else BUCKET
        await fill(window, start)
        if failure != "one":
            next_bucket = start + (2 if failure == "gap" else 1)
            blob = bytearray(BLOB)
            if failure == "format":
                blob[:40] = struct_header_h264()
            await fill(
                window,
                next_bucket,
                sequence=3,
                blob=bytes(blob),
                crypt=2 if failure == "crypt" else 1,
            )
        first = window.private / window.name(window.slots[start])
        if failure == "unconfirmed":
            window.slots[start].matched = False
        if failure == "digest":
            first.write_bytes(BLOB[:-1] + b"!")
        if failure == "mode":
            first.chmod(0o644)
        if failure == "hardlink":
            (tmp_path / "link").hardlink_to(first)
        if failure == "missing":
            first.unlink()
        if failure == "expired":
            time[0] = native.TTL
        with pytest.raises((native.Refuse, OSError)):
            await window.close(retain=True)
        assert not window.private.exists()
        assert not list(tmp_path.glob("capture-*"))

    asyncio.run(run())


def struct_header_h264():
    header = bytearray(HEADER)
    header[10:12] = (1).to_bytes(2, "little")
    return bytes(header)


def test_private_directory_and_exclusive_writes(tmp_path):
    tmp_path.chmod(0o755)
    with pytest.raises(native.Refuse, match="private"):
        native.private_dir(tmp_path)
    tmp_path.chmod(0o700)
    link = tmp_path / "link"
    link.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(native.Refuse):
        native.private_dir(link)
    target = tmp_path / "object"
    original = b"preserve"
    target.write_bytes(original)
    with pytest.raises(FileExistsError):
        native.exclusive(target, b"new")
    assert target.read_bytes() == original


def test_write_failure_and_cancel_leave_no_pending_bytes(tmp_path, monkeypatch):
    async def run():
        window = new_window(tmp_path)
        grant(window)
        meta = metadata(window, BUCKET)
        body = form(window.slots[BUCKET].ticket, meta)
        original = native.exclusive
        started, release = threading.Event(), threading.Event()

        def delayed(path, data):
            started.set()
            assert release.wait(2)
            original(path, data)

        monkeypatch.setattr(native, "exclusive", delayed)
        task = asyncio.create_task(window.ingest(body, BOUNDARY))
        try:
            assert await asyncio.to_thread(started.wait, 2)
            task.cancel()
        finally:
            release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert window.committed == window.reserved == 0
        assert not list(window.private.iterdir())
        await window.close()

    asyncio.run(run())


@pytest.mark.parametrize("mutate", ["truncated", "duplicate", "numeric", "filename", "oversize"])
def test_strict_multipart(tmp_path, mutate):
    async def run():
        window = new_window(tmp_path)
        grant(window)
        body = form(window.slots[BUCKET].ticket, metadata(window, BUCKET))
        if mutate == "truncated":
            body = body[:-1]
        elif mutate == "duplicate":
            body = body.replace(b'name="x:checksum"', b'name="x:segid"')
        elif mutate == "numeric":
            body = body.replace(b'name="x:crypt"\r\n\r\n1', b'name="x:crypt"\r\n\r\n01')
        elif mutate == "filename":
            body = body.replace(b'filename="record"', b'filename="../outside"')
        else:
            body = b"x" * (native.OBJECT + 8193)
        with pytest.raises(native.Refuse):
            await window.ingest(body, BOUNDARY)
        assert not list(window.private.iterdir())
        await window.close()

    asyncio.run(run())


def test_envelope_route_and_device_id(tmp_path):
    async def run():
        window = new_window(tmp_path)
        for pub in (
            publish(native.QUERY, request(), MsgType=True),
            publish(native.QUERY, request(), CmdVer="unknown"),
            publish("/another/route", request()),
            publish(native.QUERY, request(), sequence=None),
        ):
            with pytest.raises(native.Refuse):
                window.handle(pub)
        assert window.handle(publish(native.QUERY, request(devId=DEVICE_ID.decode())))
        with pytest.raises(native.Refuse):
            window.handle(publish(native.REPORT, {}, sequence=2))
        await window.close()
        with pytest.raises(native.Refuse):
            window.request(3, request())

    asyncio.run(run())


def test_grants_stop_at_hour_boundary(tmp_path):
    async def run():
        window = new_window(tmp_path)
        next_hour = (NOW // 3600000 + 1) * 3600000
        window.wall = lambda: (next_hour - 1000) / 1000
        answer = grant(window, requestTime=next_hour - 1000)
        assert answer["beginIndex"] == answer["endIndex"] == 719
        assert len(answer["uploadVideoUrlInfos"]) == 1
        window.wall = lambda: next_hour / 1000
        answer = grant(window, 2, requestTime=next_hour)
        assert answer["beginIndex"] == 0 and answer["endIndex"] == 6
        await window.close()

    asyncio.run(run())


def test_retention_collision_preserves_existing_directory(tmp_path, monkeypatch):
    async def run():
        window = new_window(tmp_path)
        grant(window)
        await fill(window, BUCKET)
        await fill(window, BUCKET + 1, sequence=3)
        existing = tmp_path / ("capture-" + "a" * 32)
        existing.mkdir(mode=0o700)
        marker = existing / "preserve"
        marker.touch()
        monkeypatch.setattr(native.secrets, "token_hex", lambda _: "a" * 32)
        with pytest.raises(FileExistsError):
            await window.close(retain=True)
        assert list(existing.iterdir()) == [marker]
        assert not window.private.exists()

    asyncio.run(run())


def test_disk_error_leaves_no_committed_part(tmp_path, monkeypatch):
    async def run():
        window = new_window(tmp_path)
        grant(window)

        def fail_sync(_path):
            raise OSError("synthetic IO failure")

        monkeypatch.setattr(native, "sync_dir", fail_sync)
        with pytest.raises(OSError, match="synthetic"):
            await window.ingest(
                form(window.slots[BUCKET].ticket, metadata(window, BUCKET)), BOUNDARY
            )
        assert window.committed == window.reserved == 0
        assert window.slots[BUCKET].meta is None and not list(window.private.iterdir())
        await window.close()

    asyncio.run(run())


def test_revocation_during_write_prevents_commit(tmp_path, monkeypatch):
    async def run():
        window = new_window(tmp_path)
        grant(window)
        started, release = threading.Event(), threading.Event()
        original = native.exclusive

        def delayed(path, data):
            started.set()
            assert release.wait(2)
            original(path, data)

        monkeypatch.setattr(native, "exclusive", delayed)
        task = asyncio.create_task(
            window.ingest(form(window.slots[BUCKET].ticket, metadata(window, BUCKET)), BOUNDARY)
        )
        try:
            assert await asyncio.to_thread(started.wait, 2)
            window.revoke()
        finally:
            release.set()
        with pytest.raises(native.Refuse, match="expired"):
            await task
        assert window.committed == window.reserved == 0
        await window.close()
        assert not list(tmp_path.iterdir())

    asyncio.run(run())
