"""Opt-in person-picture contract with generated JPEGs and server-issued references."""

# ruff: noqa: SLF001
from __future__ import annotations

import asyncio
import base64
from contextlib import asynccontextmanager
from datetime import timedelta, timezone
import json
import ssl
import zlib

import pytest

from pyezvizapi.selfhosted import (
    AlarmPicture,
    AlarmPictureListener,
    CameraEvent,
    SelfHostedServer,
    codec,
)
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414

from . import test_alarm_pictures as photo
from ._camera import PICTURE_REQUEST, _send
from ._native_peer import barrier, send
from ._peer import CODE, SERIAL, FakePlug, _read
from .test_camera_events import EARLY, REPORT, REQUEST
from .test_h80x_person_events import PERSON_PICTURE, PERSON_UPLOAD


@asynccontextmanager
async def camera(tls, events, pictures, event_types=frozenset({"motion"})):
    listener = AlarmPictureListener(
        hostname=photo.HOST,
        on_picture=pictures.append,
        port=0,
        ssl_context=tls,
        timezone=timezone(timedelta(hours=2)),
        event_types=event_types,
    )
    server = SelfHostedServer(
        {SERIAL: CODE},
        host="127.0.0.1",
        das_address="127.0.0.1",
        lbs_port=0,
        das_port=0,
        profiles={SERIAL: photo.GRANT},
        image_passwords={SERIAL: photo.PASSWORD},
        alarm_pictures=listener,
        on_event=events.append,
        clock=lambda: 1_700_000_000.0,
    )
    async with asyncio.timeout(10):
        await server.start()
        upload, lbs, das = server._servers
        server.das_port = das.sockets[0].getsockname()[1]
        peer = FakePlug(lbs.sockets[0].getsockname()[1])
        try:
            peer.auth_i_0102 = True
            await peer.authenticate()
            assert await peer.connect() == codec.CONNACK_ACCEPTED
            yield server, peer, upload.sockets[0].getsockname()[1]
        finally:
            await peer.close()
            await server.stop()


async def offer(peer, data=PERSON_UPLOAD):
    await send(peer, REQUEST, data, sequence=35)
    assert peer.reader and peer.session_key
    first, body = await _read(peer.reader)
    reply = codec.decode_publish(first, body, peer.session_key)
    assert reply.topic == f"/{SERIAL}/2000/4104" and reply.sequence == 35
    result = json.loads(zlib.decompress(base64.b64decode(reply.body, validate=True)))
    assert result["resultCode"] == 10000
    info = json.loads(result["responseJson"])
    assert info["eventType"] == data["eventType"] and info["channel"] == 1
    assert info["fileSizeLimit"] == photo._pictures.MAX_JPEG_BYTES
    (item,) = info["uploadPictureUrlInfos"]
    assert item["fileId"] == info["eventId"] + "-2-1"
    return item["fields"]["key"], info["eventId"], item["fileId"]


def metadata(reference, kind="SmartHumanDet"):
    return {**photo.META, "alarmId": reference, "alarmType": kind}


def report(reference, file_id, **changes):
    return {
        **metadata(reference),
        "capturePictures": [{**photo.ITEM, "fileid": file_id}],
        **changes,
    }


async def post(port, client, ticket, reference, file_id, **changes):
    meta = metadata(reference)
    meta.update(changes)
    body = photo._form(
        ticket, meta=json.dumps(meta).encode(), changes={"x:fileid": file_id.encode()}
    )
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", port, ssl=client, server_hostname=photo.HOST
    )
    try:
        writer.write(photo._http(body))
        await writer.drain()
        return await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_person_picture_needs_exact_grant_bound_metadata_and_das_confirmation(contexts, version):
    av = pytest.importorskip("av")
    client, tls = contexts
    client.minimum_version = client.maximum_version = version
    tls.minimum_version = tls.maximum_version = version
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with camera(tls, events, pictures, frozenset({"person"})) as (_, peer, port):
            token, reference, file_id = await offer(peer)
            await barrier(peer)
            assert len(events) == 1 and events[0].event_type == "person" and events[0].provisional
            # A person report alone is not proof of a JPEG.
            await _send(peer, REPORT, 40, json.dumps(report(reference, file_id)), 1)
            assert not pictures and len(events) == 1
            assert (await post(port, client, token, reference, file_id)).startswith(
                b"HTTP/1.1 200 "
            )
            assert not pictures
            await _send(peer, REPORT, 41, json.dumps(report(reference, file_id)), 1)
            assert len(pictures) == 1 and pictures[0].jpeg == photo.JPEG
            assert pictures[0].width == pictures[0].height == 8
            (image,) = av.CodecContext.create("mjpeg", "r").decode(av.Packet(pictures[0].jpeg))
            assert (image.width, image.height) == (8, 8)
            assert image.format.name == "gray"
            assert image.planes[0].width * image.planes[0].height == 64
            assert pictures[0].event.event_type == "person"
            assert not pictures[0].event.provisional
            assert events[-1] == pictures[0].event and len(events) == 2
            await _send(peer, REPORT, 42, json.dumps(report(reference, file_id)), 1)
            assert len(pictures) == 1 and len(events) == 2

    asyncio.run(run())


@pytest.mark.parametrize(
    "event_types,data,topic",
    [
        (frozenset({"motion"}), PERSON_UPLOAD, REQUEST),
        (frozenset(), PERSON_UPLOAD, REQUEST),
        (frozenset({"person"}), EARLY, REQUEST),
        (frozenset({"person"}), PERSON_PICTURE, PICTURE_REQUEST),
    ],
)
def test_picture_selection_is_explicit_and_20747_never_gets_an_offer(
    contexts, event_types, data, topic
):
    _, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with camera(tls, events, pictures, event_types) as (server, peer, _):
            await send(peer, topic, data, sequence=18)
            await barrier(peer)  # An unsolicited 4104 would fail the barrier.
            assert len(events) == 1 and not pictures
            connection = server._sessions[SERIAL].connection
            assert connection and connection.upload is None

    asyncio.run(run())


@pytest.mark.parametrize(
    "changes",
    [
        {"devSerial": "TESTCAM02"},
        {"channel": 2},
        {"channelType": True},
        {"status": False},
        {"alarmType": "motiondetect"},
        {"alarmId": "foreign"},
        {"timestamp": "now"},
        {"unknown": 0},
        {"capturePictures": []},
    ],
)
def test_person_jpeg_rejects_unrelated_or_unqualified_metadata(contexts, changes):
    client, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with camera(tls, events, pictures, frozenset({"person"})) as (_, peer, port):
            token, reference, file_id = await offer(peer)
            assert (await post(port, client, token, reference, file_id, **changes)).startswith(
                b"HTTP/1.1 409 "
            )
            await _send(peer, REPORT, 40, json.dumps(report(reference, file_id)), 1)
            assert not pictures and len(events) == 1

    asyncio.run(run())


@pytest.mark.parametrize(
    "changes",
    [
        {"alarmId": "foreign"},
        {"timestamp": "2023-11-15T00:13:18"},
        {"channel": 2},
        {"channelType": True},
        {"status": False},
        {"feature": 0},
        {"capturePictures": []},
    ],
)
def test_person_jpeg_waits_for_an_exact_current_ticket_report(contexts, changes):
    client, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with camera(tls, events, pictures, frozenset({"person"})) as (_, peer, port):
            token, reference, file_id = await offer(peer)
            assert (await post(port, client, token, reference, file_id)).startswith(
                b"HTTP/1.1 200 "
            )
            await _send(peer, REPORT, 40, json.dumps(report(reference, file_id, **changes)), 1)
            assert not pictures and len(events) == 1
            await _send(peer, REPORT, 41, json.dumps(report(reference, file_id)), 1)
            assert len(pictures) == 1 and pictures[0].event.event_type == "person"

    asyncio.run(run())


@pytest.mark.parametrize(
    "bad", [None, "person", ["person"], {"person"}, frozenset({"other"}), frozenset({True})]
)
def test_picture_event_selection_is_immutable_and_known(bad):
    with pytest.raises(ValueError, match="event types"):
        AlarmPictureListener(hostname=photo.HOST, on_picture=lambda _: None, event_types=bad)


def test_motion_report_cannot_complete_a_validated_person_jpeg(contexts):
    client, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with camera(tls, events, pictures, frozenset({"person"})) as (_, peer, port):
            token, reference, file_id = await offer(peer)
            assert (await post(port, client, token, reference, file_id)).startswith(
                b"HTTP/1.1 200 "
            )
            await _send(
                peer,
                REPORT,
                40,
                json.dumps(report(reference, file_id, alarmType="motiondetect")),
                1,
            )
            assert not pictures and events[-1].event_type == "motion"
            await _send(peer, REPORT, 41, json.dumps(report(reference, file_id)), 1)
            assert len(pictures) == 1 and pictures[0].event.event_type == "person"

    asyncio.run(run())


@pytest.mark.parametrize("case", ["disconnect", "expire"])
def test_validated_person_picture_does_not_survive_its_connection_or_budget(contexts, case):
    client, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with camera(tls, events, pictures, frozenset({"person"})) as (server, peer, port):
            token, reference, file_id = await offer(peer)
            assert (await post(port, client, token, reference, file_id)).startswith(
                b"HTTP/1.1 200 "
            )
            if case == "expire":
                link = server._sessions[SERIAL].connection
                assert link and link.upload
                link.upload.close()
                await _send(peer, REPORT, 40, json.dumps(report(reference, file_id)), 1)
            else:
                await peer.close()
                replacement = FakePlug(peer.lbs_port)
                try:
                    replacement.auth_i_0102 = True
                    await replacement.authenticate()
                    assert await replacement.connect() == codec.CONNACK_ACCEPTED
                    await _send(replacement, REPORT, 40, json.dumps(report(reference, file_id)), 1)
                finally:
                    await replacement.close()
            assert not pictures and len(events) == 1

    asyncio.run(run())


@pytest.mark.parametrize("role,version", [(2, "v1.0.0"), (True, "v1.0.0"), (1, "v2.0.0")])
def test_person_picture_report_keeps_envelope_checks(contexts, role, version):
    client, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with camera(tls, events, pictures, frozenset({"person"})) as (_, peer, port):
            token, reference, file_id = await offer(peer)
            assert (await post(port, client, token, reference, file_id)).startswith(
                b"HTTP/1.1 200 "
            )
            await _send(peer, REPORT, 40, json.dumps(report(reference, file_id)), role, version)
            assert not pictures and len(events) == 1
            await _send(peer, REPORT, 41, json.dumps(report(reference, file_id)), 1)
            assert len(pictures) == 1

    asyncio.run(run())
