"""Synthetic full-profile JPEG and its authenticated named H80x receipt."""

# ruff: noqa: SLF001 -- exercise pending-picture binding and wire envelopes.
from __future__ import annotations

import asyncio
import base64
from copy import deepcopy
from datetime import UTC, datetime, timedelta, timezone
import json
import ssl
import struct
import zlib

import pytest

from pyezvizapi.selfhosted import AlarmPicture, CameraEvent, _picture_tags as tags, _pictures, codec
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414

from . import test_h80x_person_pictures as person
from ._camera import _send
from ._native_peer import barrier, send
from ._peer import SERIAL, FakePlug, _read
from .test_camera_events import REPORT, REQUEST
from .test_h80x_full_person_pictures import extra
from .test_h80x_person_events import PERSON_UPLOAD

CHECKSUM = person.photo._encrypt(person.photo.ALIGNED, person.photo.PASSWORD)[16:48].decode()
REFERENCE = person.photo.REF
_stamp = person.photo.META["timestamp"]
if not isinstance(_stamp, str):
    raise TypeError("Synthetic camera timestamp must be text")
STAMP = datetime.fromisoformat(_stamp)


def receipt(reference=REFERENCE):
    start = STAMP.replace(tzinfo=timezone(timedelta(hours=2))) - timedelta(seconds=5)
    end = start + timedelta(seconds=37)
    return {
        "basic": {
            "UUID": "01234567-89ab-cdef-0123-456789abcdef",
            "dateTime": start.isoformat(timespec="milliseconds"),
        },
        "intelligentTag": {
            "startTime": start.isoformat(timespec="milliseconds"),
            "endTime": end.isoformat(timespec="milliseconds"),
            "pictures": [
                {
                    "bucket": "local-alarms",
                    "checksum": CHECKSUM,
                    "cloudtype": 31,
                    "crypt": 1,
                    "fileid": reference + "-2-1",
                    "lifecycle": 7,
                }
            ],
            "storageID": "opaque local record",
            "storageType": "local",
            "tags": [{"type": "human"}],
        },
        "serviceInfo": {"AIFilter": 0, "confLevel": 0, "recheck": 0},
    }


def publish(data=None, *, topic=None, metadata=None, sequence=31, raw=None):
    return codec.DevicePublish(
        tags.topic(SERIAL) if topic is None else topic,
        0,
        None,
        sequence,
        {"Seq": sequence} if metadata is None else metadata,
        json.dumps(receipt() if data is None else data).encode() if raw is None else raw,
    )


def matched(pub):
    return tags.matches(
        pub, serial=SERIAL, file_id=REFERENCE + "-2-1", checksum=CHECKSUM.encode(), stamp=STAMP
    )


def test_complete_named_receipt_matches_the_exact_pending_picture():
    assert matched(publish())


def changed(path, value):
    data = deepcopy(receipt())
    parent = data
    for part in path[:-1]:
        parent = parent[part]
    if value is ...:
        del parent[path[-1]]
    else:
        parent[path[-1]] = value
    return data


@pytest.mark.parametrize(
    "path,value",
    [
        (("unknown",), 0),
        (("basic", "UUID"), "bad"),
        (("basic", "UUID"), True),
        (("basic", "dateTime"), None),
        (("basic", "dateTime"), "2023-11-14T00:13:14.000+02:00"),
        (("basic", "unknown"), 0),
        (("intelligentTag", "startTime"), "2023-11-16T00:13:14.000+02:00"),
        (("intelligentTag", "endTime"), "2023-11-14T00:13:14.000+02:00"),
        (("intelligentTag", "endTime"), "2023-11-15T02:13:51.000+04:00"),
        (("intelligentTag", "endTime"), "2023-11-15T00:18:14.000+02:00"),
        (("intelligentTag", "storageType"), "cloud"),
        (("intelligentTag", "storageID"), ""),
        (("intelligentTag", "storageID"), "bad\nslot"),
        (("intelligentTag", "storageID"), "x" * 65),
        (("intelligentTag", "tags"), [{"type": "vehicle"}]),
        (("intelligentTag", "tags"), [{"type": "human"}, {"type": "human"}]),
        (("intelligentTag", "pictures"), []),
        (("intelligentTag", "pictures", 0, "fileid"), "foreign-2-1"),
        (("intelligentTag", "pictures", 0, "checksum"), "0" * 32),
        (("intelligentTag", "pictures", 0, "checksum"), None),
        (("intelligentTag", "pictures", 0, "cloudtype"), True),
        (("intelligentTag", "pictures", 0, "cloudtype"), 1),
        (("intelligentTag", "pictures", 0, "crypt"), True),
        (("intelligentTag", "pictures", 0, "crypt"), 3),
        (("intelligentTag", "pictures", 0, "bucket"), "other"),
        (("intelligentTag", "pictures", 0, "lifecycle"), True),
        (("intelligentTag", "pictures", 0, "lifecycle"), 1),
        (("intelligentTag", "pictures", 0, "extra"), 0),
        (("intelligentTag", "pictures", 0, "fileid"), ...),
        (("serviceInfo", "AIFilter"), False),
        (("serviceInfo", "confLevel"), 1),
        (("serviceInfo", "recheck"), None),
        (("serviceInfo", "extra"), 0),
        (("serviceInfo",), ...),
    ],
)
def test_named_receipt_rejects_unqualified_profile(path, value):
    assert not matched(publish(changed(path, value)))


@pytest.mark.parametrize(
    "kwargs",
    [
        {"topic": "/iot/FOREIGN/global/1-global/model/event/report/IntelligentTag/IntelligentTag"},
        {
            "topic": "/iot/"
            + SERIAL
            + "/global/2-global/model/event/report/IntelligentTag/IntelligentTag"
        },
        {"metadata": {"Seq": True}, "sequence": 1},
        {"metadata": {"Seq": 32}},
        {"metadata": {"Seq": 31, "MsgType": 1}},
        {"sequence": None},
        {"sequence": True},
        {"raw": b"not JSON"},
        {"raw": b"[]"},
        {"raw": b"\xff"},
        {"raw": b'{"basic":{},"basic":{},"intelligentTag":{},"serviceInfo":{}}'},
    ],
)
def test_named_receipt_rejects_wrong_envelope_or_json(kwargs):
    assert not matched(publish(**kwargs))


async def send_tag(peer, data, *, topic=None, metadata=None, sequence=31):
    assert peer.writer and peer.session_key
    route = (tags.topic(SERIAL) if topic is None else topic).encode()
    meta = json.dumps(
        {"Seq": sequence} if metadata is None else metadata, separators=(",", ":")
    ).encode()
    clear = struct.pack(">H", len(meta)) + meta + json.dumps(data).encode()
    body = struct.pack(">H", len(route)) + route + codec.encrypt(peer.session_key, clear)
    peer.writer.write(codec.header(3, len(body)) + body)
    await peer.writer.drain()
    await barrier(peer)


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_full_person_jpeg_confirmed_by_its_named_receipt_once(contexts, version):
    client, tls = contexts
    client.minimum_version = client.maximum_version = version
    tls.minimum_version = tls.maximum_version = version
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with person.camera(tls, events, pictures, frozenset({"person"})) as (_, peer, port):
            token, reference, file_id = await person.offer(peer)
            data = receipt(reference)
            await send_tag(peer, data)  # Never confirm before a validated upload.
            assert not pictures
            response = await person.post(
                port, client, token, reference, file_id, **extra(reference)
            )
            assert response.startswith(b"HTTP/1.1 200 ")
            assert not pictures
            bad = deepcopy(data)
            bad["intelligentTag"]["pictures"][0]["checksum"] = "0" * 32
            await send_tag(peer, bad)
            assert not pictures
            await send_tag(peer, data)
            assert len(pictures) == 1 and pictures[0].jpeg == person.photo.JPEG
            assert events[-1] == pictures[0].event and events[-1].source == "alarm_report"
            assert events[-1].event_type == "person" and not events[-1].provisional
            await send_tag(peer, data)
            await _send(peer, REPORT, 77, json.dumps(person.report(reference, file_id)), 1)
            assert len(pictures) == 1

    asyncio.run(run())


def test_compact_or_expired_picture_cannot_gain_named_confirmation(contexts):
    client, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with person.camera(tls, events, pictures, frozenset({"person"})) as (
            server,
            peer,
            port,
        ):
            token, reference, file_id = await person.offer(peer)
            response = await person.post(port, client, token, reference, file_id)
            assert response.startswith(b"HTTP/1.1 200 ")
            await send_tag(peer, receipt(reference))
            assert not pictures
            await _send(peer, REPORT, 42, json.dumps(person.report(reference, file_id)), 1)
            assert len(pictures) == 1
        pictures.clear()
        async with person.camera(tls, events, pictures, frozenset({"person"})) as (
            server,
            peer,
            port,
        ):
            token, reference, file_id = await person.offer(peer)
            response = await person.post(
                port, client, token, reference, file_id, **extra(reference)
            )
            assert response.startswith(b"HTTP/1.1 200 ")
            link = server._sessions[SERIAL].connection
            assert link and link.upload
            link.upload.close()
            await send_tag(peer, receipt(reference))
            assert not pictures

    asyncio.run(run())


@pytest.mark.parametrize("case", ["expire", "replacement"])
def test_named_receipt_cannot_survive_its_deadline_or_connection(contexts, case):
    client, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with person.camera(tls, events, pictures, frozenset({"person"})) as (
            server,
            peer,
            port,
        ):
            token, reference, file_id = await person.offer(peer)
            response = await person.post(
                port, client, token, reference, file_id, **extra(reference)
            )
            assert response.startswith(b"HTTP/1.1 200 ")
            if case == "expire":
                link = server._sessions[SERIAL].connection
                assert link and link.upload
                link.upload._timer.cancel()
                await send_tag(peer, receipt(reference))
            else:
                await peer.close()
                replacement = FakePlug(peer.lbs_port)
                try:
                    replacement.auth_i_0102 = True
                    await replacement.authenticate()
                    status = await replacement.connect()
                    assert status == 0
                    await send_tag(replacement, receipt(reference))
                finally:
                    await replacement.close()
            assert not pictures

    asyncio.run(run())


def test_unsolicited_named_receipt_is_not_a_passive_person_event(contexts):
    _, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with person.camera(tls, events, pictures, frozenset({"person"})) as (_, peer, _):
            await send_tag(peer, receipt())
            assert not events and not pictures

    asyncio.run(run())


def test_named_receipt_preserves_single_decrypt_and_existing_report_deadline(contexts, monkeypatch):
    client, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []
    original = _pictures.decrypt_image_block
    calls: list[int] = []

    def counted(*args):
        calls.append(1)
        return original(*args)

    monkeypatch.setattr(_pictures, "decrypt_image_block", counted)

    async def run():
        async with person.camera(tls, events, pictures, frozenset({"person"})) as (
            server,
            peer,
            port,
        ):
            token, reference, file_id = await person.offer(peer)
            response = await person.post(
                port, client, token, reference, file_id, **extra(reference)
            )
            assert response.startswith(b"HTTP/1.1 200 ")
            link = server._sessions[SERIAL].connection
            assert link and link.upload
            slot = link.upload
            assert _pictures.UPLOAD_TIMEOUT == 12 and _pictures.REPORT_TIMEOUT == 30
            assert 0 < slot._timer.when() - asyncio.get_running_loop().time() <= 30
            await send_tag(peer, receipt(reference))
            assert calls == [1] and len(pictures) == 1
            assert not slot.active and not slot._checksum and not slot._tag_profile

    asyncio.run(run())


def test_old_named_receipt_cannot_confirm_the_next_person_picture(contexts):
    client, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with person.camera(tls, events, pictures, frozenset({"person"})) as (
            server,
            peer,
            port,
        ):
            token, reference, file_id = await person.offer(peer)
            response = await person.post(
                port, client, token, reference, file_id, **extra(reference)
            )
            assert response.startswith(b"HTTP/1.1 200 ")
            old = receipt(reference)
            await send_tag(peer, old)
            assert len(pictures) == 1
            server._clock = lambda: 1_700_000_002.0
            await send(peer, REQUEST, PERSON_UPLOAD, sequence=36)
            assert peer.reader and peer.session_key
            first, wire = await _read(peer.reader)
            response = codec.decode_publish(first, wire, peer.session_key)
            envelope = json.loads(zlib.decompress(base64.b64decode(response.body, validate=True)))
            info = json.loads(envelope["responseJson"])
            (item,) = info["uploadPictureUrlInfos"]
            new = info["eventId"]
            assert new != reference
            accepted = await person.post(
                port, client, item["fields"]["key"], new, item["fileId"], **extra(new)
            )
            assert accepted.startswith(b"HTTP/1.1 200 ")
            await send_tag(peer, old)
            assert len(pictures) == 1
            await send_tag(peer, receipt(new))
            assert len(pictures) == 2 and pictures[0].file_id != pictures[1].file_id

    asyncio.run(run())


def test_named_receipt_requires_camera_wall_time_not_an_assumed_utc_stamp():
    assert not tags.matches(
        publish(),
        serial=SERIAL,
        file_id=REFERENCE + "-2-1",
        checksum=CHECKSUM.encode(),
        stamp=STAMP.replace(tzinfo=UTC),
    )


@pytest.mark.parametrize(
    "path", [("basic", "dateTime"), ("intelligentTag", "startTime"), ("intelligentTag", "endTime")]
)
def test_receipt_rejects_overflowing_offset_minutes(path):
    section, field = path
    # fromisoformat alone would normalize the malformed offset to +02:00.
    wrong = receipt()[section][field].replace("+02:00", "+01:60")
    assert not matched(publish(changed(path, wrong)))
