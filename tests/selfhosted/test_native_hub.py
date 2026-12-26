"""Two distinct synthetic cameras, real loopback listeners and generated media."""

from __future__ import annotations

import asyncio
import base64
from contextlib import ExitStack, asynccontextmanager
from dataclasses import replace
import json
import socket
import ssl
import sys
import threading
import time
from types import SimpleNamespace
import zlib

import pytest

from pyezvizapi.push.longlink import codec as client
from pyezvizapi.selfhosted import (
    AlarmPicture,
    AlarmPictureListener,
    DeviceCapability as Cap,
    DeviceCategory,
    DevicePolicy,
    NativeCameraConfig,
    NativeMotionClip,
    NativeRecordingHub,
    _native_motion as motion,
    codec,
)
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from . import _native_peer as wire, test_h80x_person_pictures as person
from ._camera import _send
from ._ecdh_peer import authenticate, connect
from ._peer import CODE, SERIAL, FakePlug, _mqtt_string, _read
from .test_native_motion import config

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")
HOST = "127.0.0.1"
SECOND = "Z00000002"
PEER = "127.0.0.2"
OTHER = "FEDCBA"


@pytest.fixture
def cameras(tmp_path):
    def camera(folder, serial, address, code, keep):
        path = tmp_path / folder
        path.mkdir(mode=0o700)
        return NativeCameraConfig(
            subserial=serial,
            verification_code=code,
            peer_address=address,
            policy=wire.RECEIVE,
            motion=config(path, trigger="native_request", keep=keep),
            c1c_ecdh=serial == SERIAL,
        )

    return [camera("a", SERIAL, HOST, CODE, 1), camera("b", SECOND, PEER, OTHER, 2)]


def hub_for(tls, cameras, **changes):
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    options = dict(
        host=HOST, upload_origin=wire.ORIGIN, ssl_context=tls, lbs_port=0, das_port=0, http_port=0
    )
    return NativeRecordingHub(cameras, **(options | changes))


async def first(hub):
    peer = FakePlug(hub.lbs_port)
    await authenticate(peer)
    assert peer.das == (HOST, hub.das_port) and await connect(peer) == 0
    return peer


async def second(hub):
    """Use the other peer address and the existing classic client codec."""
    peer = FakePlug(hub.lbs_port)
    serial, local = SECOND.encode(), (PEER, 0)
    key = codec.share_key_for(SECOND, OTHER)
    r, w = await asyncio.open_connection(HOST, hub.lbs_port, local_addr=local)
    try:
        w.write(client.authentication_i(serial, key, 23))
        _, reply = await _read(r)
        nonce = client.authentication_ii(reply, serial, key, 23)
        w.write(client.authentication_iii_create(serial, key, nonce, 37))
        _, reply = await _read(r)
        device, _, session = client.authentication_iv_create(
            reply, serial, key, bytes((23, nonce, 37))
        )
        request = json.dumps({"DevSerial": SECOND, "Type": "DAS"}).encode()
        payload = b"\x01\x01\x00" + client.encrypt(session, request)
        w.write(client.header(10, len(payload)) + payload)
        _, reply = await _read(r)
        redirect = client.das_response(reply, session)
        assert (redirect["Address"], redirect["Port"]) == (HOST, hub.das_port)
    finally:
        w.close()
        await w.wait_closed()
    peer.session_key = session
    peer.reader, peer.writer = await asyncio.open_connection(HOST, hub.das_port, local_addr=local)
    will = client.encrypt(session, json.dumps({"SubSerial": SECOND}).encode())
    topic = f"/Basic/pu2cenplt/{SECOND}/devinfo".encode().ljust(128, b"\0")
    body = _mqtt_string(b"MQTT") + bytes([4, 0xEE, 0, 30])
    body += b"".join(_mqtt_string(x) for x in (device, topic, will, serial, b"test"))
    peer.writer.write(client.header(1, len(body)) + body)
    # DAS returns the session-present flag even on the initial CONNECT.
    assert await _read(peer.reader) == (0x20, bytes([1, codec.CONNACK_ACCEPTED]))
    return peer


@asynccontextmanager
async def running(hub):
    async with asyncio.timeout(15):
        await hub.start()
        try:
            a, b = await asyncio.gather(first(hub), second(hub))
            try:
                yield a, b
            finally:
                await a.close()
                await b.close()
        finally:
            await hub.stop()


async def offer(peer, serial, movie, seq=1):
    stamp = int(time.time() * 1000)
    if stamp // 5000 % 720 > 713:
        stamp -= 35000
    query = wire.request(devId=serial, requestTime=stamp, checksum=f"fixture-{seq}")
    await wire.send(peer, wire.native.QUERY, query, sequence=seq)
    start, body = await _read(peer.reader)
    reply = codec.decode_publish(start, body, peer.session_key)
    assert reply.topic == f"/{serial}/3000/20752" and reply.sequence == seq
    response = json.loads(zlib.decompress(base64.b64decode(reply.body)))
    grant = json.loads(response["responseJson"])
    assert grant["devId"] == serial
    for_slot = SimpleNamespace(seg=grant["segId"])
    result = []
    for i, blob in enumerate(movie):
        meta = wire.metadata(for_slot, stamp // 5000 + i, blob)
        token = grant["uploadVideoUrlInfos"][i]["fields"]["ticket"]
        packet = wire.http(wire.form(token, meta, blob))
        result.append((packet, wire.report(meta, devid=serial), seq + i + 1))
    return result


async def transfer(hub, tls, peer, address, parts):
    for packet, report, seq in parts:
        reply = await wire.post(hub, tls, packet, local_addr=(address, 0))
        assert reply.startswith(b"HTTP/1.1 200 ")
        await wire.send(peer, wire.native.REPORT, report, sequence=seq)
    await wire.barrier(peer)


def collect(cameras):
    queues = [asyncio.Queue[NativeMotionClip]() for _ in cameras]
    return [
        replace(c, motion=replace(c.motion, on_clip=q.put_nowait))
        for c, q in zip(cameras, queues, strict=True)
    ], queues


def test_concurrent_recordings_rearm_independently_and_keep_private_history(
    cameras, contexts, movie
):
    tls, server = contexts

    async def run():
        enrolled, (qa, qb) = collect(cameras)
        hub = hub_for(server, enrolled)
        assert hub.subserials == [SERIAL, SECOND] and not hub.recording_available(SECOND)
        async with running(hub) as (a, b):
            assert hub.state(SERIAL).connected and hub.state(SECOND).connected
            assert hub.recording_available(SERIAL) and hub.recording_available(SECOND)
            for seq in (1, 10, 20):
                # Deliberately use the same request sequence and time bucket on both links.
                pa, pb = await asyncio.gather(
                    offer(a, SERIAL, movie, seq), offer(b, SECOND, movie, seq)
                )
                if seq == 1:
                    wrong = await wire.post(hub, tls, pa[0][0], local_addr=(PEER, 0))
                    assert wrong.startswith(b"HTTP/1.1 400 ")
                    assert hub.native_failure_counts(SECOND) == {"ticket": 1}
                    assert not hub.native_failure_counts(SERIAL)
                    assert not hub.native_upload_status(SECOND).uploaded_parts
                    assert not hub.native_upload_status(SERIAL).uploaded_parts
                await asyncio.gather(
                    transfer(hub, tls, a, HOST, pa), transfer(hub, tls, b, PEER, pb)
                )
                clips = await asyncio.gather(qa.get(), qb.get())
                for camera, clip in zip(enrolled, clips, strict=True):
                    assert clip.info.video_points == 40 and clip.info.audio_blocks == 55
                    assert clip.path.parent == camera.motion.directory and clip.path.is_file()
                    evidence = hub.recording_observation(camera.subserial, max_age=30)
                    assert evidence.connected and evidence.confirmed_part_age_seconds is not None
            assert qa.empty() and qb.empty()
        for c in cameras:
            assert not hub.recording_available(c.subserial) and not hub.state(c.subserial).connected
            assert len(list(c.motion.directory.glob("*.mp4"))) == c.motion.keep
            assert not any(p.is_dir() for p in c.motion.directory.iterdir())
        await hub.stop()
        async with running(hub) as (_, b):
            assert hub.recording_observation(SECOND, max_age=30).confirmed_part_age_seconds is None
            await transfer(hub, tls, b, PEER, await offer(b, SECOND, movie))
            assert (await qb.get()).path.parent == cameras[1].motion.directory
        assert len(list(cameras[1].motion.directory.glob("*.mp4"))) == 2

    asyncio.run(run())


def test_disconnect_revokes_only_one_camera(cameras, contexts, movie):
    tls, server = contexts

    async def run():
        enrolled, (qa, qb) = collect(cameras)
        hub = hub_for(server, enrolled)
        async with running(hub) as (a, b):
            pa, pb = await asyncio.gather(offer(a, SERIAL, movie), offer(b, SECOND, movie))
            await transfer(hub, tls, a, HOST, pa[:1])
            await a.close()
            while hub.state(SERIAL).connected:
                await asyncio.sleep(0.005)
            assert hub.native_upload_status(SECOND).active
            await transfer(hub, tls, b, PEER, pb)
            assert (await qb.get()).info.parts == 2 and qa.empty()
            while any(p.is_dir() for p in cameras[0].motion.directory.iterdir()):
                await asyncio.sleep(0.005)
            replacement = await first(hub)
            try:
                fresh = await offer(replacement, SERIAL, movie)
                assert (await wire.post(hub, tls, pa[1][0])).startswith(b"HTTP/1.1 400 ")
                await transfer(hub, tls, replacement, HOST, fresh)
                assert (await qa.get()).info.parts == 2
                await wire.barrier(b)
            finally:
                await replacement.close()

    asyncio.run(run())


def test_storage_failure_does_not_stop_other_cameras(cameras, contexts, movie):
    tls, server = contexts

    async def run():
        enrolled, (qa, qb) = collect(cameras)
        hub = hub_for(server, enrolled)
        async with running(hub) as (a, b):
            cameras[0].motion.directory.chmod(0o750)
            await wire.send(a, wire.native.QUERY, wire.request(requestTime=int(time.time() * 1000)))
            await wire.barrier(a)
            assert not hub.recording_available(SERIAL) and hub.recording_available(SECOND)
            assert hub.native_failure_counts(SERIAL)["stopped"] == 1
            await transfer(hub, tls, b, PEER, await offer(b, SECOND, movie))
            assert (await qb.get()).info.parts == 2 and qa.empty()
            assert not hub.native_failure_counts(SECOND)

    asyncio.run(run())


def test_hub_requires_explicit_minimum_tls_version(contexts, cameras):
    _, tls = contexts
    tls.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    with pytest.raises(ValueError, match="TLS"):
        NativeRecordingHub(cameras, host=HOST, upload_origin=wire.ORIGIN, ssl_context=tls)


@pytest.mark.parametrize(
    "kind",
    [
        "serial",
        "peer",
        "directory",
        "policy",
        "duplicate_port",
        "no_camera",
        "wrong_family",
        "no_slots",
        "boolean_slots",
        "no_motion",
        "no_identity",
    ],
)
def test_invalid_hub_configuration_is_rejected_before_start(cameras, contexts, kind):
    _, server = contexts
    a, b = cameras
    options: dict[str, int] = {}
    with pytest.raises(ValueError):
        if kind == "serial":
            b = replace(b, subserial=SERIAL)
        elif kind == "peer":
            b = replace(b, peer_address=HOST)
        elif kind == "directory":
            b = replace(b, motion=a.motion)
        elif kind == "policy":
            b = replace(
                b,
                policy=DevicePolicy(
                    DeviceCategory.CAMERA,
                    {Cap.RECEIVE_NATIVE_RECORDINGS, Cap.SET_CLOUD_RECORDING_ALL_DAY},
                ),
            )
        elif kind == "duplicate_port":
            options.update(lbs_port=8820, das_port=8820)
        elif kind == "wrong_family":
            b = replace(b, peer_address="::1")
        elif kind == "no_slots":
            options.update(max_conversions=0)
        elif kind == "boolean_slots":
            options.update(max_conversions=True)
        elif kind == "no_motion":
            b = replace(b, motion=None)
        elif kind == "no_identity":
            b = replace(b, verification_code="")
        hub_for(server, [] if kind == "no_camera" else [a, b], **options)
    for c in cameras:
        assert not list(c.motion.directory.iterdir())
        assert all(
            value not in repr(c) for value in (c.subserial, c.verification_code, c.peer_address)
        )


def test_rejection_of_unregistered_source_and_misrouted_identity(cameras, contexts):
    _, server = contexts
    hub = hub_for(server, cameras)

    async def run():
        async with running(hub) as (a, b):
            for port in (hub.lbs_port, hub.das_port):
                reader, writer = await asyncio.open_connection(
                    HOST, port, local_addr=("127.0.0.3", 0)
                )
                try:
                    assert not await asyncio.wait_for(reader.read(1), 2)
                finally:
                    writer.close()
            reader, writer = await asyncio.open_connection(HOST, hub.lbs_port)
            try:
                writer.write(
                    client.authentication_i(SECOND.encode(), codec.share_key_for(SECOND, OTHER), 23)
                )
                assert not await asyncio.wait_for(reader.read(1), 2)
            finally:
                writer.close()
            await wire.send(
                a,
                wire.native.QUERY,
                wire.request(devId=SECOND, requestTime=int(time.time() * 1000)),
            )
            await asyncio.gather(wire.barrier(a), wire.barrier(b))
            assert hub.native_failure_counts(SERIAL) == {"query": 1}
            assert not hub.native_failure_counts(SECOND)
            assert not any(hub.native_upload_status(s).active for s in hub.subserials)

    asyncio.run(run())


@pytest.mark.parametrize(
    "fixed",
    [("video",), ("das", "picture"), ("video", "picture")],
    ids=["video", "das-picture", "video-picture"],
)
def test_automatic_listeners_do_not_claim_fixed_ports(cameras, contexts, monkeypatch, fixed):
    _, server = contexts
    policy = DevicePolicy(
        DeviceCategory.CAMERA, {Cap.RECEIVE_NATIVE_RECORDINGS, Cap.RECEIVE_ALARM_PICTURES}
    )
    camera = replace(cameras[0], policy=policy, image_password=person.photo.PASSWORD)
    start_server = asyncio.start_server

    async def run():
        with ExitStack() as stack:
            # Keep real loopback sockets bound; never race to reclaim a released port.
            ports = {}
            available = {}
            for service in fixed:
                sock = stack.enter_context(socket.socket())
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((HOST, 0))
                ports[service] = sock.getsockname()[1]
                available[ports[service]] = sock

            async def allocate(callback, host, port, **kwargs):
                # Model the kernel choosing a not-yet-reserved fixed port for bind(0).
                if port == 0 and available:
                    port = next(iter(available))
                if port in available:
                    return await start_server(callback, sock=available.pop(port), **kwargs)
                return await start_server(callback, host, port, **kwargs)

            monkeypatch.setattr(asyncio, "start_server", allocate)
            pictures = AlarmPictureListener(
                hostname=person.photo.HOST,
                ssl_context=server,
                port=ports.get("picture", 0),
                on_picture=lambda _: None,
            )
            hub = hub_for(
                server,
                [camera],
                das_port=ports.get("das", 0),
                http_port=ports.get("video", 0),
                alarm_pictures=pictures,
            )
            await hub.start()
            try:
                actual = dict(
                    lbs=hub.lbs_port,
                    das=hub.das_port,
                    video=hub.http_port,
                    picture=hub.picture_port,
                )
                assert ports.items() <= actual.items()
                assert all(actual.values()) and len(set(actual.values())) == len(actual)
            finally:
                await hub.stop()

    asyncio.run(run())


def test_start_rolls_back_on_port_or_directory_conflict(cameras, contexts):
    _, server = contexts

    async def run():
        listener = await asyncio.start_server(lambda _r, w: w.close(), HOST, 0)
        port = listener.sockets[0].getsockname()[1]
        hub = hub_for(server, cameras, http_port=port)
        try:
            with pytest.raises(OSError):
                await hub.start()
            assert not hub.recording_available(SERIAL)
        finally:
            listener.close()
            await listener.wait_closed()
        other = hub_for(server, cameras[1:])
        await other.start()
        try:
            with pytest.raises(BlockingIOError):
                await hub.start()
            assert not hub.recording_available(SERIAL) and other.recording_available(SECOND)
            probe = hub_for(server, cameras[:1], http_port=port)
            await probe.start()
            await probe.stop()
        finally:
            await other.stop()
        await hub.start()
        try:
            with pytest.raises(ValueError, match="already started"):
                await hub.start()
            assert hub.http_port == port and all(hub.recording_available(s) for s in hub.subserials)
        finally:
            await hub.stop()

    asyncio.run(asyncio.wait_for(run(), 8))


@pytest.mark.parametrize("slots", [1, 2])
def test_stop_waits_for_bounded_conversions_even_if_cancelled(
    cameras, contexts, movie, monkeypatch, slots
):
    tls, server = contexts
    entered: list[str] = []
    release = threading.Event()
    store = motion._NativeStore  # noqa: SLF001 - observe actual worker concurrency
    original = store.convert

    def pause(self, *args):
        entered.append(self.directory.name)
        if not release.wait(10):
            raise RuntimeError("Timed out waiting for the test")
        return original(self, *args)

    monkeypatch.setattr(store, "convert", pause)

    async def run():
        enrolled, (qa, qb) = collect(cameras)
        hub = hub_for(server, enrolled, max_conversions=slots)
        async with running(hub) as (a, b):
            try:
                pa, pb = await asyncio.gather(offer(a, SERIAL, movie), offer(b, SECOND, movie))
                await asyncio.gather(
                    transfer(hub, tls, a, HOST, pa), transfer(hub, tls, b, PEER, pb)
                )
                # Both windows must seal even with a single conversion worker.
                while len(entered) < slots or not all(
                    list(c.motion.directory.glob("*/manifest.json")) for c in enrolled
                ):
                    await asyncio.sleep(0.005)
                await asyncio.gather(wire.barrier(a), wire.barrier(b))
                task = asyncio.create_task(hub.stop())
                while hub.recording_available(SERIAL):
                    await asyncio.sleep(0)
                task.cancel()
                await asyncio.sleep(0.02)
                assert not task.done() and len(entered) == slots
            finally:
                release.set()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert sorted(entered) == ["a", "b"] and qa.qsize() == qb.qsize() == 1
            assert all(not any(p.is_dir() for p in c.motion.directory.iterdir()) for c in cameras)
        await hub.start()
        await hub.stop()

    asyncio.run(run())


def test_shared_picture_port_still_requires_the_issuing_camera(cameras, contexts):
    tls, server = contexts
    received: list[AlarmPicture] = []
    listener = AlarmPictureListener(
        hostname=person.photo.HOST,
        ssl_context=server,
        port=0,
        event_types=frozenset({"person"}),
        on_picture=received.append,
    )
    policy = DevicePolicy(
        DeviceCategory.CAMERA, {Cap.RECEIVE_NATIVE_RECORDINGS, Cap.RECEIVE_ALARM_PICTURES}
    )
    enrolled = [replace(c, policy=policy, image_password=person.photo.PASSWORD) for c in cameras]
    hub = hub_for(server, enrolled, alarm_pictures=listener)
    with pytest.raises(ValueError):
        hub_for(server, enrolled, alarm_pictures=replace(listener, ssl_context=None))
    with pytest.raises(ValueError):
        hub_for(server, cameras, alarm_pictures=listener)
    with pytest.raises(ValueError):
        hub_for(server, enrolled)

    async def run():
        async with running(hub) as (a, b):
            token, reference, file_id = await person.offer(a)
            body = person.photo._form(  # noqa: SLF001 - reuse the generated JPEG envelope
                token,
                boundary=wire.BOUNDARY,
                meta=json.dumps(person.metadata(reference)).encode(),
                changes={"x:fileid": file_id.encode()},
            )
            remote = SimpleNamespace(http_port=hub.picture_port)
            response = await wire.post(
                remote,
                tls,
                wire.http(body, extra=b"X-Forwarded-For: 127.0.0.1\r\n"),
                local_addr=(PEER, 0),
            )
            assert response.startswith(b"HTTP/1.1 403 ") and not received
            response = await person.post(hub.picture_port, tls, token, reference, file_id)
            assert response.startswith(b"HTTP/1.1 200 ") and not received
            await _send(a, person.REPORT, 41, json.dumps(person.report(reference, file_id)), 1)
            assert len(received) == 1 and received[0].event.serial == SERIAL
            assert received[0].jpeg == person.photo.JPEG
            await wire.barrier(b)

    asyncio.run(run())


def test_restart_retires_incomplete_logins(cameras, contexts):
    _, server = contexts
    hub = hub_for(server, cameras)

    async def run():
        await hub.start()
        waiting = FakePlug(hub.lbs_port)
        try:
            await authenticate(waiting)
        finally:
            await hub.stop()
        await hub.start()
        try:
            waiting.das = (HOST, hub.das_port)
            assert await connect(waiting) == codec.CONNACK_REAUTHENTICATE
            assert not hub.state(SERIAL).connected
            fresh = await first(hub)
            try:
                await wire.barrier(fresh)
                assert hub.state(SERIAL).connected
            finally:
                await fresh.close()
        finally:
            await waiting.close()
            await hub.stop()

    asyncio.run(asyncio.wait_for(run(), 8))
