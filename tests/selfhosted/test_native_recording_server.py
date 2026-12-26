"""Synthetic camera -> ECDH -> authenticated grants -> HTTPS -> closed media."""

# ruff: noqa: SLF001
from __future__ import annotations

import asyncio
import json
import ssl
import sys
import time

import pytest

from pyezvizapi.selfhosted import (
    CameraEvent,
    DeviceCategory,
    DevicePolicy,
    _native_upload as native,
)
from pyezvizapi.streaming.native_recording import inspect_native_recording, record_native_clip
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import (
    _KEY,
    media_support as media_support,  # noqa: PLC0414
    movie as movie,  # noqa: PLC0414
)

from ._camera import PICTURE_DATA, PICTURE_REQUEST, _send
from ._ecdh_peer import authenticate, connect
from ._native_peer import (
    BOUNDARY,
    barrier,
    camera_for,
    form,
    http,
    metadata,
    offer,
    post,
    report,
    request,
    send,
    server_for,
)
from ._peer import SERIAL, _start_server

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux receiver")


@pytest.mark.parametrize("extended", [False, True], ids=["classic", "zero-extension"])
@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_end_to_end_verified_native_clip(tmp_path, contexts, movie, version, extended):
    client, tls = contexts
    client.minimum_version = client.maximum_version = version
    tls.minimum_version = tls.maximum_version = version
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)

    async def run():
        server = server_for(tls)
        with pytest.raises(ValueError, match="authenticated"):
            server.open_native_recording(parent)
        camera = await camera_for(server)
        try:
            assert not server.native_upload_status().active
            assert not list(parent.iterdir())
            # Reception is separate from camera-control grants and sends no enable.
            with pytest.raises(ValueError, match="set_cloud_recording_all_day"):
                await server.set_cloud_recording_all_day(SERIAL, True)
            server.open_native_recording(parent)
            with pytest.raises(ValueError, match="already"):
                server.open_native_recording(parent)
            fields = dict(requestMode=0, feature=0, storageMode=1, sliceNum=10) if extended else {}
            reply, bucket = await offer(server, camera, **fields)
            assert len(reply["uploadVideoUrlInfos"]) == 7
            window = server._window
            assert window
            for i, blob in enumerate(movie):
                # A one-tick first part and a one-tick last part: the labels are
                # NOT the decoded timestamps/duration of these generated packets.
                label = (bucket + i) * 5000 + (4000 if i == 0 else 0)
                meta = metadata(
                    window,
                    bucket + i,
                    blob,
                    begintime=label,
                    endtime=label,
                    storagemode=1 if extended else 0,
                    crypt=3 if extended else 1,
                )
                slot = reply["uploadVideoUrlInfos"][i]
                body = form(slot["fields"]["ticket"], meta, blob)
                assert (await post(server, client, http(body))).startswith(b"HTTP/1.1 200 ")
                await send(
                    camera,
                    native.REPORT,
                    report(meta, **({"requestMode": 0} if extended else {})),
                    sequence=i + 2,
                )
            await barrier(camera)
            status = server.native_upload_status()
            assert status.active and status.uploaded_parts == status.confirmed_parts == 2
            assert status.received_bytes == sum(map(len, movie))
            assert server.native_failure_counts() == {}
            out = await server.finish_native_recording(retain=True)
            assert out and not server.native_upload_status().active
            assert list(parent.iterdir()) == [out]
            assert not server.state(SERIAL).cloud_recording
            return out
        finally:
            await camera.close()
            await server.stop()

    out = asyncio.run(asyncio.wait_for(run(), 12))
    assert inspect_native_recording(out).video_points == 40
    result = record_native_clip(out, media_key=_KEY)
    assert result.verified_size == (160, 128)
    assert result.audio_gaps_seconds == (0.32,) and result.mp4_bytes > 0


@pytest.mark.parametrize(
    "extension",
    [
        {"requestMode": True, "feature": 0},
        {"requestMode": 0, "feature": True},
        {"requestMode": 1, "feature": 0},
        {"requestMode": 0, "feature": 1},
        {"requestMode": 0},
        {"feature": 0},
        {"requestMode": 0, "feature": 0, "unknown": 0},
    ],
)
def test_query_extension_refusal_sends_no_upload_offer(tmp_path, contexts, extension):
    _, tls = contexts
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)

    async def run():
        server = server_for(tls)
        camera = await camera_for(server)
        try:
            server.open_native_recording(parent)
            await send(
                camera,
                native.QUERY,
                request(requestTime=round(time.time() * 1000), **extension),
            )
            # No unsolicited offer may appear before the barrier's PINGRESP.
            await barrier(camera)
            assert server.native_failure_counts() == {"query": 1}
            assert server.native_upload_status().received_bytes == 0
            window = server._window
            assert window and not window.slots and not window.sequences
        finally:
            await camera.close()
            await server.stop()
            assert not list(parent.iterdir())

    asyncio.run(asyncio.wait_for(run(), 12))


_REFUSAL_STAGE = {
    "unknown_ticket": "ticket",
    "duplicate_ticket": "reused_ticket",
    "bad_form": "ticket",
    "bad_header": "upload",
    "bad_metadata": "upload",
}


@pytest.mark.parametrize(
    "case",
    [
        "no_window",
        "unknown_ticket",
        "wrong_host",
        "double_host",
        "transfer",
        "cookie",
        "auth",
        "expect",
        "encoding",
        "too_large",
        "method",
        "bad_form",
        "bad_header",
        "bad_metadata",
        "duplicate_ticket",
    ],
)
def test_http_refusals_write_no_bytes(tmp_path, contexts, case):
    client, tls = contexts
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)

    async def run():  # noqa: PLR0912 - exercise distinct malformed HTTP forms
        server = server_for(tls)
        camera = await camera_for(server)
        try:
            server.open_native_recording(parent)
            reply, bucket = await offer(server, camera)
            window = server._window
            assert window
            token = reply["uploadVideoUrlInfos"][0]["fields"]["ticket"]
            meta = metadata(window, bucket)
            body = form(token, meta)
            packet = http(body)
            if case == "no_window":
                await server.finish_native_recording()
            elif case == "unknown_ticket":
                packet = http(form("X" * 27, meta))
            elif case == "wrong_host":
                packet = http(body, host=b"other.fixture.invalid")
            elif case == "double_host":
                packet = http(body, extra=b"Host: relay.fixture.invalid\r\n")
            elif case in ("transfer", "cookie", "auth", "expect", "encoding"):
                name = {
                    "transfer": "Transfer-Encoding",
                    "cookie": "Cookie",
                    "auth": "Authorization",
                    "expect": "Expect",
                    "encoding": "Content-Encoding",
                }[case]
                packet = http(body, extra=f"{name}: forbidden\r\n".encode())
            elif case == "too_large":
                packet = packet.replace(
                    b"Content-Length: " + str(len(body)).encode(),
                    b"Content-Length: " + str(native.OBJECT + 8193).encode(),
                )
            elif case == "method":
                packet = packet.replace(b"POST / ", b"POST /other ")
            elif case == "bad_form":
                packet = http(body.replace(b'name="ticket"', b'name="other"'))
            elif case == "bad_header":
                packet = http(form(token, metadata(window, bucket, b"bad"), b"bad"))
            elif case == "bad_metadata":
                packet = http(form(token, metadata(window, bucket, crypt=256)))
            elif case == "duplicate_ticket":
                assert (await post(server, client, packet)).startswith(b"HTTP/1.1 200 ")
            response = await post(server, client, packet)
            assert response.startswith(b"HTTP/1.1 400 ")
            assert server.native_upload_status().refused_requests == 1
            assert server.native_failure_counts() == {_REFUSAL_STAGE.get(case, "http"): 1}
            if case != "duplicate_ticket":
                assert server.native_upload_status().received_bytes == 0
        finally:
            await camera.close()
            await server.stop()
            assert not list(parent.iterdir())

    asyncio.run(asyncio.wait_for(run(), 12))


def test_interleaved_upload_stages_are_request_local(tmp_path, contexts):
    client, tls = contexts
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)

    async def run():
        server = server_for(tls)
        camera = await camera_for(server)
        try:
            server.open_native_recording(parent)
            reply, bucket = await offer(server, camera)
            window = server._window
            token = reply["uploadVideoUrlInfos"][0]["fields"]["ticket"]
            body = form(token, metadata(window, bucket, crypt=256))
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", server.http_port, ssl=client, server_hostname="relay.fixture.invalid"
            )
            try:
                writer.write(http(body)[:-1])
                await writer.drain()
                while not window.incoming:
                    await asyncio.sleep(0.005)
                bad = form("X" * 27, metadata(window, bucket))
                assert (await post(server, client, http(bad))).startswith(b"HTTP/1.1 400 ")
                assert server.native_failure_counts() == {"ticket": 1}
                writer.write(body[-1:])
                await writer.drain()
                response = await reader.readuntil(b"\r\n\r\n")
                assert response.startswith(b"HTTP/1.1 400 ")
                assert server.native_failure_counts() == {"ticket": 1, "upload": 1}
                assert not window.committed and not window.incoming
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            await camera.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 10))


def test_failure_counts_survive_close_without_peer_data(tmp_path, contexts):
    _, tls = contexts
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)

    async def run():
        server = server_for(tls)
        camera = await camera_for(server)
        try:
            server.open_native_recording(parent)
            await send(camera, native.QUERY, request(checksum="private test", channel=2))
            await send(camera, native.REPORT, {"unknown": "private test"}, sequence=2)
            await barrier(camera)
            with pytest.raises(native.Refuse):
                await server.finish_native_recording(retain=True)
            expected = {"query": 1, "confirmation": 1, "seal": 1}
            counts = server.native_failure_counts()
            assert counts == expected
            counts.clear()
            server.open_native_recording(parent)
            assert server.native_failure_counts() == expected
            assert server.native_upload_status().refused_requests == 0
        finally:
            await camera.close()
            await server.stop()
        assert server.native_failure_counts() == expected

    asyncio.run(asyncio.wait_for(run(), 10))


def test_diagnostic_keys_are_fixed_and_counts_saturate(contexts):
    _, tls = contexts
    server = server_for(tls)
    server._record_failure("not an allowed category")
    server._failures["http"] = 2**31 - 1
    server._record_failure("http")
    assert server.native_failure_counts() == {"http": 2**31 - 1}


@pytest.mark.parametrize(
    "action", ["finish", "expiry", "disconnect", "replacement", "remove", "stop"]
)
def test_window_revocation_discards_and_never_rearms(tmp_path, contexts, action):
    _, tls = contexts
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)

    async def run():
        server = server_for(tls)
        camera = await camera_for(server)
        try:
            server.open_native_recording(parent)
            _, bucket = await offer(server, camera)
            window = server._window
            assert window
            await window.ingest(
                form(window.slots[bucket].ticket, metadata(window, bucket)), BOUNDARY
            )
            if action == "finish":
                assert await server.finish_native_recording() is None
            elif action == "expiry":
                window.deadline = window.clock()
                server._revoke_native()
            elif action == "disconnect":
                assert camera.writer
                camera.writer.write(b"\xe0\x00")
                await camera.writer.drain()
                assert camera.reader and not await camera.reader.read(1)
            elif action == "replacement":
                await authenticate(camera)
                assert await connect(camera) == 0
            elif action == "remove":
                server.remove_device(SERIAL)
            else:
                await server.stop()
            await server.finish_native_recording()
            assert not server.native_upload_status().active
            assert not list(parent.iterdir())
            with pytest.raises(native.Refuse):
                window.lookup(
                    next(iter(window.slots.values())).ticket if window.slots else "A" * 27
                )
        finally:
            await camera.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 12))


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("host", "0.0.0.0"),
        ("peer_address", "8.8.8.8"),
        ("peer_address", "224.0.0.1"),
        ("upload_origin", "http://relay.fixture.invalid"),
        ("ssl_context", None),
        ("http_port", True),
        ("http_port", -1),
        ("policy", DevicePolicy(DeviceCategory.CAMERA)),
        ("c1c_ecdh", 1),
        ("policy", DevicePolicy(DeviceCategory.PLUG)),
    ],
)
def test_explicit_listener_boundaries(contexts, option, value):
    _, tls = contexts
    with pytest.raises(ValueError):
        server_for(tls, **{option: value})


def test_tls_required_and_peer_address_pinned(tmp_path, contexts):
    client, tls = contexts

    async def run():
        server = server_for(tls, peer_address="127.0.0.2")
        await _start_server(server)
        try:
            for port in (server.lbs_port, server.das_port):
                r, w = await asyncio.open_connection("127.0.0.1", port)
                try:
                    assert not await asyncio.wait_for(r.read(1), 2)
                finally:
                    w.close()
                    await w.wait_closed()
            with pytest.raises((asyncio.IncompleteReadError, ConnectionError)):
                await post(server, client, http(b"not media"))
            r, w = await asyncio.open_connection("127.0.0.1", server.http_port)
            try:
                w.write(http(b"not TLS"))
                await w.drain()
                assert not await asyncio.wait_for(r.read(1), 2)
            finally:
                w.close()
                await w.wait_closed()
        finally:
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 8))


def test_bind_failure_stops_base_listeners(contexts):
    _, tls = contexts

    async def run():
        busy = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        server = server_for(tls, http_port=busy.sockets[0].getsockname()[1])
        try:
            with pytest.raises(OSError):
                await server.start()
            assert not server._servers and server._native_listener is None
        finally:
            busy.close()
            await busy.wait_closed()
            await server.stop()

    asyncio.run(run())


def test_cancelled_finish_waits_for_discard(tmp_path, contexts):
    _, tls = contexts
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)

    async def run():
        server = server_for(tls)
        camera = await camera_for(server)
        try:
            server.open_native_recording(parent)
            window = server._window
            assert window
            await window.io.acquire()
            finish = asyncio.create_task(server.finish_native_recording())
            await asyncio.sleep(0)  # start close while the test holds the IO lock
            finish.cancel()
            await asyncio.sleep(0)
            assert not finish.done()
            window.io.release()
            with pytest.raises(asyncio.CancelledError):
                await finish
            assert not list(parent.iterdir())
        finally:
            await camera.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 8))


def test_picture_motion_does_not_implicitly_open_an_upload_window(contexts):
    _, tls = contexts
    events: list[CameraEvent] = []

    async def run():
        server = server_for(tls, on_event=events.append)
        camera = await camera_for(server)
        try:
            await _send(camera, PICTURE_REQUEST, 7, json.dumps(PICTURE_DATA), 1)
            assert [event.source for event in events] == ["picture_request"]
            assert not server.native_upload_status().active
            # _send requires the next frame to be PINGRESP, not an upload offer.
            await _send(
                camera,
                native.QUERY,
                8,
                json.dumps(request(requestTime=round(time.time() * 1000))),
                1,
            )
            assert not server.native_upload_status().active and server._window is None
            assert not server.state(SERIAL).cloud_recording
        finally:
            await camera.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 10))
