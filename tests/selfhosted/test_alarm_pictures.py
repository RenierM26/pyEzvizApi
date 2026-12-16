"""Original motion pictures over authenticated loopback DAS and a local POST."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from itertools import product
import json
import re
import ssl
import threading
import zlib

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.push.longlink import codec as client
from pyezvizapi.selfhosted import (
    AlarmPicture,
    AlarmPictureListener,
    CameraEvent,
    DeviceCapability,
    DeviceCategory,
    DevicePolicy,
    DeviceProfile,
    SelfHostedServer,
    _pictures,
    codec,
)
from pyezvizapi.streaming.local.hcnetsdk.jpeg import jpeg_payload
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414 - pytest fixture

from ._camera import _send
from ._peer import CODE, SERIAL, FakePlug, _mqtt_string, _read
from .test_camera_events import EARLY, HINT, REPORT, REQUEST
from .test_camera_reads import SPAN
from .test_selfhosted_server import _until

HOST = "relay.fixture.invalid"
PASSWORD = " test image é "
GRANT = DevicePolicy(DeviceCategory.CAMERA, {DeviceCapability.RECEIVE_ALARM_PICTURES})
REF = f"20231115001320-{SERIAL}-1-10002"
FILE_ID = REF + "-2-1"
META = {
    "devSerial": SERIAL,
    "channel": 1,
    "channelType": 1,
    "status": 1,
    "alarmType": "motiondetect",
    "alarmId": REF,
    "timestamp": "2023-11-15T00:13:19",
}
ITEM = {"fileid": FILE_ID, "type": "JPEG", "crypt": 1, "tinyvideo": 0}
ALARM = META | {"capturePictures": [ITEM]}


def _jpeg(size: int, *, comment: bytes = b"private") -> bytes:
    """An 8x8 gray block, with a misleading end marker inside a comment."""

    def segment(marker: int, data: bytes) -> bytes:
        return bytes([255, marker]) + (len(data) + 2).to_bytes(2, "big") + data

    table = b"\x01" + bytes(16)
    frame = (
        segment(219, b"\0" + bytes([1]) * 64)
        + segment(192, bytes([8, 0, 8, 0, 8, 1, 1, 17, 0]))
        + segment(196, b"\0" + table + b"\x10" + table)
        + segment(218, bytes([1, 1, 0, 0, 63, 0]))
        + b"\x3f\xff\xd9"
    )
    # Each comment has a two-byte length, even in the large upload cases.
    remaining = size - len(frame) - 2
    comments = bytearray()
    while remaining > 65537:
        comments += segment(254, b"." * 32764)
        remaining -= 32768
    comments += segment(254, (comment + b"\xff\xd9").ljust(remaining - 4, b"."))
    return b"\xff\xd8" + comments + frame


JPEG = _jpeg(26525)
ALIGNMENT = b"\x89ab"
ALIGNED = JPEG + ALIGNMENT


def _encrypt(raw: bytes, password: str) -> bytes:
    # Known wire labels for the two synthetic inputs only. Keep the fixture
    # independent of the SDK's image password implementation.
    labels = {
        PASSWORD: b"82cc69e93dc98e681a4f052e36c50f11",
        CODE: b"aa37ad52a5a65df39791a95818fb3298",
    }
    key = password.encode()
    cipher = AES.new(key[:16].ljust(16, b"\0"), AES.MODE_CBC, b"01234567" + bytes(8))
    return b"hikencodepicture" + labels[password] + cipher.encrypt(pad(raw, 16))


def _form(
    ticket: str,
    *,
    raw: bytes = ALIGNED,
    boundary: bytes = b"test",
    password: str = PASSWORD,
    meta: bytes = json.dumps(META).encode(),
    changes: dict[str, bytes] | None = None,
    blob: bytes | None = None,
) -> bytes:
    obj = _encrypt(raw, password) if blob is None else blob
    # Ordinary picture formatter order shared by the two readable builds.
    parts = {
        "key": ticket.encode(),
        "x:crypt": b"3",
        "x:checksum": obj[16:48],
        "x:type": b"JPEG",
        "x:length": str(len(raw)).encode(),
        "x:fileid": FILE_ID.encode(),
        "x:tinyvideo": b"0",
        "x:lifecycle": b"7",
        "x:cloudtype": b"31",
        "x:bucket": b"local-alarms",
        "x:businessbox": base64.b64encode(meta),
        "file": obj,
    }
    parts.update(changes or {})
    form = bytearray()
    for name, value in parts.items():
        form += (
            b"--" + boundary + b'\r\nContent-Disposition: form-data; name="' + name.encode() + b'"'
        )
        if name == "file":
            form += b'; filename="pic"\r\nContent-Type: application/octet-stream'
        form += b"\r\n\r\n" + value + b"\r\n"
    return bytes(form + b"--" + boundary + b"--\r\n")


def _picture_server(
    receive: Callable[[AlarmPicture], None],
    *,
    lbs_port: int = 0,
    das_port: int = 0,
    upload_port: int = 0,
    tls: ssl.SSLContext | None = None,
    on_event: Callable[[CameraEvent], None] | None = None,
    clock: Callable[[], float] = lambda: 1_700_000_000.0,
) -> SelfHostedServer:
    config = AlarmPictureListener(
        hostname=HOST,
        port=upload_port,
        ssl_context=tls,
        on_picture=receive,
        timezone=timezone(timedelta(hours=2)),
    )
    return SelfHostedServer(
        {SERIAL: CODE},
        host="127.0.0.1",
        das_address="127.0.0.1",
        lbs_port=lbs_port,
        das_port=das_port,
        profiles={SERIAL: GRANT},
        image_passwords={SERIAL: PASSWORD},
        alarm_pictures=config,
        on_event=on_event,
        clock=clock,
    )


@asynccontextmanager
async def _camera(
    receive: Callable[[AlarmPicture], None],
    *,
    tls: ssl.SSLContext | None = None,
    on_event: Callable[[CameraEvent], None] | None = None,
    clock: Callable[[], float] = lambda: 1_700_000_000.0,
) -> AsyncIterator[tuple[SelfHostedServer, FakePlug, int]]:
    server = _picture_server(receive, tls=tls, on_event=on_event, clock=clock)
    async with asyncio.timeout(8):
        await server.start()
        upload, lbs, das = server._servers  # noqa: SLF001
        server.das_port = das.sockets[0].getsockname()[1]
        camera = FakePlug(lbs.sockets[0].getsockname()[1])
        try:
            camera.auth_i_0102 = True
            await camera.authenticate()
            assert await camera.connect() == codec.CONNACK_ACCEPTED
            yield server, camera, upload.sockets[0].getsockname()[1]
        finally:
            await camera.close()
            await server.stop()


async def _request(camera: FakePlug, seq: int = 35, ref: str = REF) -> str:
    assert camera.reader and camera.writer and camera.session_key
    meta = json.dumps({"CmdVer": "v1.0.0", "Seq": seq, "MsgType": 1}).encode()
    body = len(meta).to_bytes(2, "big") + meta + json.dumps(EARLY).encode()
    # PUBACK echoes the packet ID; the separate 4104 must echo the command sequence.
    message_id = (seq + 500).to_bytes(2, "big")
    data = _mqtt_string(REQUEST.encode()) + message_id + client.encrypt(camera.session_key, body)
    camera.writer.write(b"\x33" + client.header(3, len(data))[1:] + data)
    assert await _read(camera.reader) == (0x40, message_id)
    first, payload = await _read(camera.reader)
    reply = codec.decode_publish(first, payload, camera.session_key)
    assert reply.topic == f"/{SERIAL}/2000/4104" and reply.qos == 0
    assert reply.metadata == {"Seq": seq, "CmdVer": "2.0", "isCrypto": 0, "Compress": ""}
    result = json.loads(zlib.decompress(base64.b64decode(reply.body, validate=True)))
    info = json.loads(result.pop("responseJson"))
    assert result == {"resultCode": 10000}
    (picture,) = info.pop("uploadPictureUrlInfos")
    assert info == {
        "bucket": "local-alarms",
        "businessType": 1,
        "channel": 1,
        "cloudType": 31,
        "devSerial": SERIAL,
        "eventId": ref,
        "eventType": "motiondetect",
        "fileSizeLimit": 10 * 1024 * 1024,
        "lifeCycle": 7,
        "protocolType": 0,
    }
    fields = picture.pop("fields")
    assert picture == {"fileId": ref + "-2-1", "type": "jpg", "url": f"https://{HOST}"}
    assert fields.keys() == {"key"} and re.fullmatch("[0-9a-f]{32}", fields["key"])
    return fields["key"]


def _http(body: bytes) -> bytes:
    return (
        f"POST / HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {len(body)}\r\n"
        "Content-Type: multipart/form-data; boundary=test\r\n\r\n"
    ).encode() + body


def _camera_http(ticket: str, raw: bytes = ALIGNED) -> bytes:
    """Recreate the cameras' long multipart boundary and HTTP/1.1 header layout."""
    boundary = b"------WebKitFormBoundary12345678901458876604029"
    body = _form(ticket, raw=raw, boundary=boundary)
    return (
        f"POST / HTTP/1.1\r\nContent-Length: {len(body)}\r\n"
        f"Content-Type: multipart/form-data; boundary={boundary.decode()}\r\n"
        f"Host: {HOST}\r\nConnection: Keep-Alive\r\n\r\n"
    ).encode() + body


async def _upload_status(reader: asyncio.StreamReader) -> int:
    response = await reader.read()
    assert response.endswith(b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    return int(response.split()[1])


async def _post(port: int, data: bytes, tls: ssl.SSLContext | None = None) -> int:
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", port, ssl=tls, server_hostname=HOST if tls else None
    )
    try:
        writer.write(data)
        await writer.drain()
        return await _upload_status(reader)
    finally:
        writer.close()
        await writer.wait_closed()


def test_original_picture_over_https(contexts: tuple[ssl.SSLContext, ssl.SSLContext]) -> None:
    client_tls, server_tls = contexts
    events: list[CameraEvent] = []
    photos: list[AlarmPicture] = []

    async def scenario() -> None:
        async with _camera(photos.append, tls=server_tls, on_event=events.append) as (
            server,
            camera,
            port,
        ):
            initial = server.state(SERIAL)
            ticket = await _request(camera)
            assert events == [HINT]
            # Repeats and overlapping requests must not replace this ticket.
            await _send(camera, REQUEST, 35, json.dumps(EARLY), 1)
            await _send(camera, REQUEST, 36, json.dumps(EARLY), 1)
            assert events == [HINT, HINT]
            post = _camera_http(ticket)
            assert await _post(port, post, client_tls) == 200
            assert not photos
            assert await _post(port, post, client_tls) == 403
            await _send(camera, REPORT, 37, json.dumps(ALARM), 1)
            await _send(camera, REPORT, 38, json.dumps(ALARM), 1)
            assert len(events) == 3 and events[-1].alarm_ref == REF
            assert photos == [AlarmPicture(events[-1], FILE_ID, JPEG)]
            assert (photos[0].width, photos[0].height) == (8, 8)
            assert photos[0].alignment_bytes == 3 and photos[0].declared_length == 26528
            assert "private" not in repr(photos) and SERIAL not in repr(photos)
            assert server.state(SERIAL) == initial
            # Even a different sequence must not reissue the same second-resolution ID.
            await _send(camera, REQUEST, 39, json.dumps(EARLY), 1)

    asyncio.run(scenario())


@pytest.mark.parametrize("suffix", [0, 1, 2, 3])
def test_exact_jpeg_with_optional_word_alignment(suffix: int) -> None:
    photos: list[AlarmPicture] = []

    async def scenario() -> None:
        async with _camera(photos.append) as (_, camera, port):
            ticket = await _request(camera)
            jpeg = _jpeg(300 - suffix)
            data = _form(ticket, raw=jpeg + b"x" * suffix)
            if not suffix:
                data = data.replace(
                    b'--test\r\nContent-Disposition: form-data; name="x:length"\r\n\r\n300\r\n', b""
                )
            assert await _post(port, _http(data)) == 200
            await _send(camera, REPORT, 50, json.dumps(ALARM), 1)
            assert len(photos) == 1 and photos[0].jpeg == jpeg
            assert photos[0].alignment_bytes == suffix
            assert photos[0].declared_length == (300 if suffix else None)

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "alter",
    [
        {"alarmId": REF.replace("1320", "1321")},
        {"timestamp": "2023-11-15T00:13:20"},
        {"channel": 2},
        {"devSerial": "OTHER"},
        {"capturePictures": []},
        {"capturePictures": [ITEM, ITEM]},
        {"capturePictures": ["file"]},
        *[
            {"capturePictures": [ITEM | change]}
            for change in (
                {"fileid": REF},
                {"type": "jpg"},
                {"crypt": True},
                {"tinyvideo": False},
            )
        ],
    ],
)
def test_only_a_matching_report_releases_bytes(alter: dict[str, object]) -> None:
    photos: list[AlarmPicture] = []

    async def scenario() -> None:
        async with _camera(photos.append) as (_, camera, port):
            ticket = await _request(camera)
            assert await _post(port, _http(_form(ticket))) == 200
            await _send(camera, REPORT, 1, json.dumps(ALARM | alter), 1)
            assert not photos
            await _send(camera, REPORT, 2, json.dumps(ALARM), 1)
            assert len(photos) == 1

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "make",
    [
        lambda t: _form(t, password=CODE),  # login must not be a fallback
        lambda t: _form(t, raw=JPEG[:-2]),
        lambda t: _form(t, raw=JPEG + b"xx"),
        lambda t: _form(t, raw=JPEG + b"\xff\xd8x"),
        lambda t: _form(t, raw=JPEG + JPEG),
        lambda t: _form(t, raw=JPEG.replace(b"\xff\xdb", b"\xff\xfe")),  # no DQT
        lambda t: _form(t, raw=JPEG.replace(b"\xff\xc4", b"\xff\xfe")),  # no DHT
        lambda t: _form(t, raw=JPEG.replace(b"\xff\xdb\x00C\x00", b"\xff\xdb\x00C\x04")),
        lambda t: _form(t, raw=JPEG.replace(b"\xff\xc4\x00&\x00\x01", b"\xff\xc4\x00&\x00\x02")),
        lambda t: _form(t, raw=JPEG.replace(b"\xff\xc4\x00&\x00", b"\xff\xc4\x00&\x01")),
        lambda t: _form(t, raw=JPEG.replace(b"\x11\x00\xff\xc4", b"\x01\x00\xff\xc4")),
        lambda t: _form(t, raw=JPEG.replace(b"\x08\x00\x08\x00\x08", b"\x08\x02\x00\x03\x00")),
        lambda t: _form(t, raw=JPEG[:-2] + b"\xff\xd0x\xff\xd9"),
        lambda t: _form(t, raw=JPEG.replace(b"\xff\xda", b"\xff\xdd\x00\x03x\xff\xda")),
        lambda t: _form(t, raw=JPEG.replace(b"\xff\xda", b"\xff\xc4\x00\x02\xff\xda")),
        lambda t: _form(t, raw=JPEG.replace(b"\xff\xda", b"\xff\xc4\x00\x03\x00\xff\xda")),
        lambda t: _form(t).replace(b'filename="pic"', b'filename="record"'),
        lambda t: _form(t, raw=b"\xff\xd8broken\xff\xd9"),
        lambda t: _form(t, blob=b"not an image"),
        lambda t: _form(t, meta=b'{"status":1,' + json.dumps(META).encode()[1:]),
        lambda t: _form(t, meta=b"[" * 1500 + b"]" * 1500),
        lambda t: _form(t).replace(b'name="x:length"', b'name="x:type"'),
        lambda t: _form(t).replace(b'filename="pic"', b'filename="bad"'),
        lambda t: _form(t)[:-1],
        *[
            lambda t, change=change: _form(t, changes=change)
            for change in (
                {"x:checksum": b"0" * 32},
                {"x:crypt": b"1"},
                {"x:crypt": b"4"},  # A different uploader mode, not this image envelope.
                {"x:businessbox": b"!"},
                {"x:bucket": b"other"},
                {"x:type": b"video"},
                {"x:fileid": REF.encode()},
                {"x:tinyvideo": b"1"},
                {"x:cloudtype": b"0"},
                {"x:lifecycle": b"8"},
                {"x:unknown": b"1"},
            )
        ],
        *[
            lambda t, change=change: _form(t, meta=json.dumps(META | change).encode())
            for change in (
                {"channel": True},
                {"devSerial": "OTHER"},
                {"alarmId": REF[:-1] + "3"},
                {"status": True},
                {"capturePictures": [ITEM]},
                {"timestamp": "now"},
            )
        ],
    ],
)
def test_rejected_upload_consumes_ticket(make: Callable[[str], bytes]) -> None:
    photos: list[AlarmPicture] = []

    async def scenario() -> None:
        async with _camera(photos.append) as (_, camera, port):
            ticket = await _request(camera)
            assert await _post(port, _http(make(ticket))) == 409
            assert await _post(port, _http(_form(ticket))) == 403
            await _send(camera, REPORT, 1, json.dumps(ALARM), 1)
            assert not photos

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("hint", "expected"),
    [
        (b"", None),
        (b"26525", 26525),
        (b"0", 0),
        (b"999999", 999999),
        (b"invalid", None),
        (b"9" * 5000, None),
    ],
)
def test_length_is_advisory(hint: bytes, expected: int | None) -> None:
    photos: list[AlarmPicture] = []

    async def scenario() -> None:
        async with _camera(photos.append) as (_, camera, port):
            ticket = await _request(camera)
            data = _form(ticket, changes={"x:length": hint})
            assert await _post(port, _http(data)) == 200
            await _send(camera, REPORT, 40, json.dumps(ALARM), 1)
            (picture,) = photos
            assert picture.jpeg == JPEG and picture.alignment_bytes == 3
            assert picture.declared_length == expected

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("size", "fill", "status"),
    [
        (2 * 1024**2 - 3, 3, 200),
        (2 * 1024**2 + 1, 3, 409),
        (2 * 1024**2 + 1, 0, 200),
        (10 * 1024**2, 0, 200),
        (10 * 1024**2 + 1, 0, 409),
    ],
)
def test_upload_budget_independent_of_lan(size: int, fill: int, status: int) -> None:
    jpeg = _jpeg(size)
    assert len(jpeg) == size
    if size > 2 * 1024**2:
        with pytest.raises(PyEzvizError, match="oversized"):
            jpeg_payload(jpeg)
    photos: list[AlarmPicture] = []

    async def scenario() -> None:
        async with _camera(photos.append) as (_, camera, port):
            ticket = await _request(camera)
            body = _form(ticket, raw=jpeg + b"x" * fill)
            assert await _post(port, _http(body)) == status
            await _send(camera, REPORT, 40, json.dumps(ALARM), 1)
            assert [picture.jpeg for picture in photos] == ([jpeg] if status == 200 else [])

    asyncio.run(scenario())


def test_dimensions_and_restart_interval_from_frame() -> None:
    # Two 8x8 gray blocks separated by RST0; a restart every MCU.
    jpeg = JPEG.replace(b"\x08\x00\x08\x00\x08", b"\x08\x00\x08\x00\x10")
    jpeg = jpeg.replace(b"\xff\xda", b"\xff\xdd\x00\x04\x00\x01\xff\xda")
    jpeg = jpeg[:-2] + b"\xff\xd0\x3f\xff\xd9"
    photos: list[AlarmPicture] = []

    async def scenario() -> None:
        async with _camera(photos.append) as (_, camera, port):
            ticket = await _request(camera)
            assert await _post(port, _camera_http(ticket, jpeg)) == 200
            await _send(camera, REPORT, 40, json.dumps(ALARM), 1)
            (picture,) = photos
            assert (picture.width, picture.height) == (16, 8)
            assert picture.jpeg == jpeg and not picture.alignment_bytes

    asyncio.run(scenario())


def test_explicit_grant_listener_and_password_required() -> None:
    listener = AlarmPictureListener(hostname=HOST, on_picture=lambda _: None)
    with pytest.raises(ValueError, match="listener"):
        SelfHostedServer(
            {SERIAL: CODE},
            das_address="127.0.0.1",
            profiles={SERIAL: GRANT},
            image_passwords={SERIAL: PASSWORD},
        )
    with pytest.raises(ValueError, match="configured device"):
        SelfHostedServer({}, das_address="127.0.0.1", image_passwords={SERIAL: PASSWORD})
    server = SelfHostedServer({}, das_address="127.0.0.1", alarm_pictures=listener)
    for profile in (
        DeviceProfile.CAMERA,
        DeviceProfile.CS_T30,
        DevicePolicy(DeviceCategory.CAMERA),
    ):
        with pytest.raises(ValueError, match="receive_alarm_pictures"):
            server.add_device(SERIAL, CODE, profile=profile, image_password=PASSWORD)
    for password in (None, ""):
        with pytest.raises(ValueError, match="image password"):
            server.add_device(SERIAL, CODE, profile=GRANT, image_password=password)
    with pytest.raises(ValueError, match="serial"):
        server.add_device("invalid/serial", CODE, profile=GRANT, image_password=PASSWORD)
    assert not server.subserials


@pytest.mark.parametrize(
    "host", ["", "http://other", "host:443", "name@other", "foo/path", "a..b", "a\nb", "a" * 64]
)
def test_reject_non_host_upload_destinations(host: str) -> None:
    with pytest.raises(ValueError, match="hostname"):
        AlarmPictureListener(hostname=host, on_picture=lambda _: None)


def test_camera_authority_budget_is_smaller_than_dns_limit() -> None:
    host = "a" * 63 + "." + "b" * 63
    assert AlarmPictureListener(hostname=host, on_picture=lambda _: None).hostname == host
    with pytest.raises(ValueError, match="hostname"):
        AlarmPictureListener(hostname="a" * 63 + "." + "b" * 61 + ".cc", on_picture=lambda _: None)


def test_plaintext_only_behind_loopback_proxy() -> None:
    with pytest.raises(ValueError, match="TLS"):
        AlarmPictureListener(hostname=HOST, host="192.0.2.1", on_picture=lambda _: None)
    with pytest.raises(ValueError, match="address"):
        AlarmPictureListener(
            hostname=HOST,
            host="0.0.0.0",
            on_picture=lambda _: None,
            ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),
        )
    with pytest.raises(ValueError, match="TLS server"):
        AlarmPictureListener(
            hostname=HOST,
            on_picture=lambda _: None,
            ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
        )


def test_only_ticketed_post_to_dedicated_origin() -> None:
    async def scenario() -> None:
        async with _camera(lambda _: pytest.fail("unexpected picture")) as (_, camera, port):
            ticket = await _request(camera)
            body = _form(ticket, raw=_jpeg(300))
            request = _http(body)
            for original, replacement in (
                (b"POST / ", b"GET / "),
                (b"POST / ", b"POST /other "),
                (HOST.encode(), b"other.test"),
                (b"Host:", b"Host: duplicate\r\nHost:"),
                (b"Host:", b"Cookie: unwanted\r\nHost:"),
                (b"Host:", b"Content-Encoding: gzip\r\nHost:"),
                (b"Host:", b"Transfer-Encoding: chunked\r\nHost:"),
                (b"Host:", b"Content-Length: 1\r\nHost:"),
                (b"Content-Length:", b"X-Unknown:"),
                (b"boundary=test", b"boundary=bad!"),
                (b'name="key"', b'name="bad"'),
            ):
                assert await _post(port, request.replace(original, replacement, 1)) == 400
            size = str(len(body)).encode()
            for length in (11 * 1024**2 + 1, 99999999):
                header = request.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"
                assert await _post(port, header.replace(size, str(length).encode(), 1)) == 413
            # The listener must not wait for a file before rejecting a bad key.
            prefix = request.split(ticket.encode(), 1)[0]
            assert await _post(port, prefix + b"!" * 32) == 403
            assert await _post(port, request) == 200

    asyncio.run(scenario())


def test_policy_replacement_drops_password_and_ticket() -> None:
    async def scenario() -> None:
        async with _camera(lambda _: pytest.fail("unexpected picture")) as (server, camera, port):
            with pytest.raises(ValueError, match="password"):
                server.add_device(SERIAL, CODE, profile=GRANT)
            assert server.state(SERIAL).connected
            await _send(camera, REQUEST, 1, json.dumps(EARLY | {"channel": 2}), 1)
            await _send(camera, REQUEST, 2, json.dumps(EARLY | {"picNum": 2}), 1)
            ticket = await _request(camera)
            server.add_device(SERIAL, CODE, profile=DevicePolicy(DeviceCategory.CAMERA))
            assert await _post(port, _http(_form(ticket))) == 403
            await camera.close()
            await camera.authenticate()
            assert await camera.connect() == codec.CONNACK_ACCEPTED
            await _send(camera, REQUEST, 3, json.dumps(EARLY), 1)

    asyncio.run(scenario())


async def _next_motion(camera: FakePlug, port: int, old_ticket: str) -> str:
    """A stale POST and a late report must not disturb a new pending picture."""
    ref = REF.replace("1320", "1321")
    ticket = await _request(camera, 36, ref)
    assert ticket != old_ticket
    assert await _post(port, _http(_form(old_ticket))) == 403
    assert await _post(port, _motion_post(ticket, ref)) == 200
    await _send(camera, REPORT, 37, json.dumps(ALARM), 1)
    await _send(camera, REPORT, 38, json.dumps(ALARM).replace(REF, ref), 1)
    return ref + "-2-1"


def _motion_post(ticket: str, ref: str, raw: bytes = ALIGNED) -> bytes:
    metadata = json.dumps(META | {"alarmId": ref}).encode()
    fields = {"x:fileid": (ref + "-2-1").encode()}
    return _http(_form(ticket, raw=raw, meta=metadata, changes=fields))


async def _motion_report(camera: FakePlug, seq: int, ref: str) -> None:
    await _send(camera, REPORT, seq, json.dumps(ALARM).replace(REF, ref), 1)


@pytest.mark.parametrize("truncated", [False, True])
def test_failed_claim_releases_slot_before_deadline(truncated: bool) -> None:
    photos: list[AlarmPicture] = []

    async def scenario() -> None:
        now = 1_700_000_000.0
        async with _camera(photos.append, clock=lambda: now) as (_, camera, port):
            ticket = await _request(camera)
            if truncated:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                try:
                    writer.write(_http(_form(ticket))[:-25])
                    writer.write_eof()
                    assert (await reader.read()).startswith(b"HTTP/1.1 400 ")
                finally:
                    writer.close()
                    await writer.wait_closed()
            else:
                assert await _post(port, _http(_form(ticket, password=CODE))) == 409
            # A spent ticket must stay spent. Its second-resolution ID is reserved too.
            assert await _post(port, _http(_form(ticket))) == 403
            await _send(camera, REQUEST, 34, json.dumps(EARLY), 1)
            now += 1
            file_id = await _next_motion(camera, port, ticket)
            assert [p.file_id for p in photos] == [file_id]

    asyncio.run(scenario())


@pytest.mark.parametrize("uploaded", [True, False])
def test_replacement_connection_cannot_inherit_ticket_or_photo(uploaded: bool) -> None:
    photos: list[AlarmPicture] = []

    async def scenario() -> None:
        now = 1_700_000_000.0
        async with _camera(photos.append, clock=lambda: now) as (_, camera, port):
            ticket = await _request(camera)
            request = _http(_form(ticket))
            if uploaded:
                assert await _post(port, request) == 200
            old = camera.writer
            assert old
            try:
                await camera.authenticate()
                assert await camera.connect() == codec.CONNACK_ACCEPTED
                assert await _post(port, request) == 403
                await _send(camera, REPORT, 1, json.dumps(ALARM), 1)
                assert not photos
            finally:
                old.close()
            now += 1
            file_id = await _next_motion(camera, port, ticket)
            assert [p.file_id for p in photos] == [file_id]

    asyncio.run(scenario())


@asynccontextmanager
async def _interrupt_upload(
    port: int, packet: bytes, upload: _pictures.PictureUpload, fault: str
) -> AsyncIterator[None]:
    """Pause at a known upload stage while the test retires the link or server."""
    if fault in ("unclaimed", "before-report"):
        if fault == "before-report":
            assert await _post(port, packet) == 200
        assert upload.active
        yield
        return

    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        # Keep the declared length intact. Wait for the claim, not just a socket write.
        split = len(packet) // 2
        writer.write(packet[:split])
        await writer.drain()
        await _until(lambda: not upload._ticket)  # noqa: SLF001
        assert upload.active
        if fault == "early-eof":
            writer.write_eof()
            assert await _upload_status(reader) == 400
        yield
        if fault == "claimed":
            # Stopping the whole receiver must also close the half-written POST.
            assert not await reader.read()
        elif fault == "late-eof":
            writer.write_eof()
            assert await _upload_status(reader) == 400
        elif fault == "late-complete":
            writer.write(packet[split:])
            await writer.drain()
            assert await _upload_status(reader) == 409
    finally:
        writer.close()
        await writer.wait_closed()


async def _reconnect_camera(server: SelfHostedServer, camera: FakePlug, login: str) -> None:
    """Wait for retirement rather than replacing a still-connected peer."""
    old_key = camera.session_key
    assert camera.reader is not None
    assert not await camera.reader.read()
    await camera.close()
    await _until(lambda: not server.state(SERIAL).connected)
    if login == "full":
        camera.device_id = camera.master = None
    await camera.authenticate()
    assert camera.lbs_log == ["full", login]
    assert camera.session_key != old_key
    assert await camera.connect() == codec.CONNACK_ACCEPTED
    assert server.state(SERIAL).connected


@pytest.mark.parametrize(
    ("login", "fault"),
    [
        ("same", "early-eof"),
        *product(
            ("refresh", "full"),
            ("unclaimed", "early-eof", "late-eof", "late-complete", "before-report"),
        ),
    ],
)
def test_alarm_picture_recovery(login: str, fault: str) -> None:
    """A retired POST or alarm must neither release nor displace the next photo."""
    photos: list[AlarmPicture] = []
    old_ref = REF.replace("1320", "1321")
    new_ref = REF.replace("1320", "1322")
    # Equal lengths and dimensions; only the JPEG comments distinguish the bytes.
    old_jpeg = _jpeg(len(JPEG), comment=b"aborted")
    new_jpeg = _jpeg(len(JPEG), comment=b"renewed")
    assert len({JPEG, old_jpeg, new_jpeg}) == 3

    async def scenario() -> None:
        now = 1_700_000_000.0
        async with _camera(photos.append, clock=lambda: now) as (server, camera, port):
            first = await _request(camera, 21)
            assert await _post(port, _motion_post(first, REF)) == 200
            assert not photos
            await _motion_report(camera, 22, REF)
            assert [p.jpeg for p in photos] == [JPEG]

            now += 1
            old = await _request(camera, 31, old_ref)
            packet = _motion_post(old, old_ref, old_jpeg + ALIGNMENT)
            link = server._sessions[SERIAL].connection  # noqa: SLF001
            assert link and link.upload
            upload = link.upload
            async with _interrupt_upload(port, packet, upload, fault):
                if login != "same":
                    link.writer.close()
                    await _reconnect_camera(server, camera, login)
                assert not upload.active
                assert upload._picture is None  # noqa: SLF001
                # A new sequence in the same second must not get another 4104.
                await _send(camera, REQUEST, 32, json.dumps(EARLY), 1)
                now += 1
                new = await _request(camera, 33, new_ref)
                assert len({first, old, new}) == 3
                assert await _post(port, packet) == 403
                await _motion_report(camera, 34, old_ref)
                fresh = _motion_post(new, new_ref, new_jpeg + ALIGNMENT)
                assert await _post(port, fresh) == 200

            await _motion_report(camera, 35, old_ref)
            await _motion_report(camera, 36, REF)
            assert len(photos) == 1
            await _motion_report(camera, 37, new_ref)
            assert len(photos) == 2
            await _motion_report(camera, 38, new_ref)
            await _motion_report(camera, 39, old_ref)
            assert await _post(port, fresh) == 403
            assert await _post(port, packet) == 403

        assert [(p.event.alarm_ref, p.file_id, p.jpeg, p.alignment_bytes) for p in photos] == [
            (REF, FILE_ID, JPEG, 3),
            (new_ref, new_ref + "-2-1", new_jpeg, 3),
        ]
        assert not server._writers and not server._servers  # noqa: SLF001

    asyncio.run(scenario())


async def _stop_with_pending_upload(
    server: SelfHostedServer, camera: FakePlug, port: int, state: str, ref: str
) -> tuple[str, bytes]:
    """Return the old ticket and POST for replay checks against the replacement."""
    ticket = await _request(camera, 3, ref)
    jpeg = _jpeg(len(JPEG), comment=b"pending")
    packet = _motion_post(ticket, ref, jpeg + ALIGNMENT)
    link = server._sessions[SERIAL].connection  # noqa: SLF001
    assert link and link.upload
    upload = link.upload
    async with _interrupt_upload(port, packet, upload, state):
        if state == "before-report":
            picture = upload._picture  # noqa: SLF001
            assert picture and picture.jpeg == jpeg
        await server.stop()
    assert not upload.active and upload._picture is None  # noqa: SLF001
    return ticket, packet


@asynccontextmanager
async def _cold_receiver(
    server: SelfHostedServer, camera: FakePlug, entry: str
) -> AsyncIterator[None]:
    """Keep the peer's cached login. Only the receiver lost its state."""
    session = server._sessions[SERIAL]  # noqa: SLF001
    assert session.master is session.device_id is session.connection is None
    assert not session.pending_keys and session.last_picture_id is None
    key, master = camera.session_key, camera.master
    assert key and master and camera.device_id
    await server.start()
    try:
        if entry == "das":
            assert await camera.connect() == codec.CONNACK_REAUTHENTICATE
            await camera.close()
        assert not server.state(SERIAL).connected
        await camera.authenticate()
        assert camera.lbs_log == [
            "full",
            "refresh",
            f"rejected:{codec.REFRESH_REJECT_UNKNOWN_KEY}",
            "full",
        ]
        assert camera.session_key != key and camera.master != master
        assert await camera.connect() == codec.CONNACK_ACCEPTED
        assert server.state(SERIAL).connected
        assert session.connection and session.connection.upload is None
        yield
    finally:
        await camera.close()
        await server.stop()
    await _until(lambda: not server._writers)  # noqa: SLF001
    assert not server._servers and not server.state(SERIAL).connected  # noqa: SLF001


@pytest.mark.parametrize("entry", ["das", "lbs"])
@pytest.mark.parametrize("state", ["idle", "unclaimed", "claimed", "before-report"])
def test_alarm_picture_cold_restart(entry: str, state: str) -> None:
    """Replace the receiver on the same ports, not just its DAS connection."""
    photos: list[AlarmPicture] = []
    pending_ref = REF.replace("1320", "1321")
    next_ref = REF.replace("1320", "1322")
    next_jpeg = _jpeg(len(JPEG), comment=b"renewed")

    async def scenario() -> None:
        now = 1_700_000_000.0
        async with _camera(photos.append, clock=lambda: now) as (old, camera, port):
            first = await _request(camera, 1)
            stale = _motion_post(first, REF)
            assert await _post(port, stale) == 200
            assert not photos
            await _motion_report(camera, 2, REF)
            assert [p.jpeg for p in photos] == [JPEG]
            tickets = {first}
            now += 1
            if state == "idle":
                await old.stop()
            else:
                ticket, stale = await _stop_with_pending_upload(
                    old, camera, port, state, pending_ref
                )
                assert ticket not in tickets
                tickets.add(ticket)
            assert camera.reader and not await camera.reader.read()
            await _until(lambda: not old._writers)  # noqa: SLF001
            assert not old._servers and not old.state(SERIAL).connected  # noqa: SLF001

        fresh = _picture_server(
            photos.append,
            lbs_port=camera.lbs_port,
            das_port=old.das_port,
            upload_port=port,
            clock=lambda: now,
        )
        async with _cold_receiver(fresh, camera, entry):
            await _motion_report(camera, 4, pending_ref)
            assert len(photos) == 1
            # Use a distinct event second, not a same-second ID collision.
            now += 1
            new = await _request(camera, 5, next_ref)
            assert new not in tickets
            assert await _post(port, stale) == 403
            packet = _motion_post(new, next_ref, next_jpeg + ALIGNMENT)
            assert await _post(port, packet) == 200
            await _motion_report(camera, 6, pending_ref)
            await _motion_report(camera, 7, REF)
            assert len(photos) == 1
            await _motion_report(camera, 8, next_ref)
            assert len(photos) == 2
            await _motion_report(camera, 9, next_ref)
            assert await _post(port, stale) == 403
            assert await _post(port, packet) == 403
        assert [(p.event.alarm_ref, p.file_id, p.jpeg, p.alignment_bytes) for p in photos] == [
            (REF, FILE_ID, JPEG, 3),
            (next_ref, next_ref + "-2-1", next_jpeg, 3),
        ]

    asyncio.run(asyncio.wait_for(scenario(), timeout=8))


@pytest.mark.parametrize("uploaded", [True, False])
def test_deadlines_drop_unused_tickets_and_unconfirmed_pictures(
    monkeypatch: pytest.MonkeyPatch, uploaded: bool
) -> None:
    photos: list[AlarmPicture] = []

    async def scenario() -> None:
        now = 1_700_000_000.0
        async with _camera(photos.append, clock=lambda: now) as (_, camera, port):
            with monkeypatch.context() as patch:
                patch.setattr(_pictures, "REPORT_TIMEOUT" if uploaded else "UPLOAD_TIMEOUT", 0.0)
                ticket = await _request(camera)
                assert await _post(port, _http(_form(ticket))) == (200 if uploaded else 403)
            await _send(camera, REPORT, 1, json.dumps(ALARM), 1)
            assert not photos
            now += 1
            file_id = await _next_motion(camera, port, ticket)
            assert [p.file_id for p in photos] == [file_id]

    asyncio.run(scenario())


def test_cancellation_during_claimed_body_read_releases_slot() -> None:
    async def scenario() -> None:
        async with _camera(lambda _: pytest.fail("unexpected picture")) as (server, camera, _):
            ticket = await _request(camera)
            claimed = server._claim_picture(ticket.encode())  # noqa: SLF001
            assert claimed is not None
            upload, password = claimed
            reading = asyncio.Event()

            class WaitingReader(asyncio.StreamReader):
                async def readexactly(self, n: int) -> bytes:
                    reading.set()
                    return await super().readexactly(n)

            task = asyncio.create_task(upload.accept(WaitingReader(), 100, b"test", password))
            await reading.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert not upload.active
            assert not upload.claim(ticket.encode())

    asyncio.run(scenario())


def test_off_loop_validation_cannot_outlive_session(monkeypatch: pytest.MonkeyPatch) -> None:
    entered, release = threading.Event(), threading.Event()
    decrypt = _pictures.decrypt_image_block

    def slow(blob: bytes, password: str) -> bytes:
        entered.set()
        assert release.wait(4)
        return decrypt(blob, password)

    monkeypatch.setattr(_pictures, "decrypt_image_block", slow)

    async def scenario() -> None:
        async with _camera(lambda _: pytest.fail("unexpected picture")) as (server, camera, port):
            ticket = await _request(camera)
            request = _http(_form(ticket))
            task = asyncio.create_task(_post(port, request))
            try:
                assert await asyncio.to_thread(entered.wait, 2)
                assert await _post(port, request) == 403
                await _send(camera, REPORT, 1, json.dumps(ALARM), 1)
                server.remove_device(SERIAL)
            finally:
                release.set()
            assert await task == 409

    asyncio.run(scenario())


def test_callback_failure_is_private_and_das_survives(caplog: pytest.LogCaptureFixture) -> None:
    def fail(picture: AlarmPicture) -> None:
        raise RuntimeError("private error", picture.jpeg, PASSWORD, picture.file_id)

    async def scenario() -> None:
        async with _camera(fail) as (server, camera, port):
            ticket = await _request(camera)
            assert await _post(port, _http(_form(ticket))) == 200
            await _send(camera, REPORT, 5, json.dumps(ALARM), 1)
            assert server.state(SERIAL).connected
            assert "on_picture callback failed" in caplog.text
            for value in (ticket, REF, PASSWORD, "private"):
                assert value not in caplog.text

    asyncio.run(scenario())


@pytest.mark.parametrize("span", [30, 60, 120])
def test_reported_alarm_span_does_not_throttle_motion_or_pictures(span: int) -> None:
    """A camera's own repeat check is not a server-side cooldown."""
    events: list[CameraEvent] = []
    photos: list[AlarmPicture] = []

    async def scenario() -> None:
        now = 1_700_000_000.0
        async with _camera(photos.append, clock=lambda: now, on_event=events.append) as (
            server,
            camera,
            port,
        ):
            report = json.loads(SPAN)
            report["Value"][0]["span"] = str(span)
            await _send(camera, "/1002/10", 34, json.dumps(report), 1)
            assert server.state(SERIAL).reported_settings[2000, "AlarmSpan"] == span
            ticket = await _request(camera)
            assert await _post(port, _http(_form(ticket))) == 200
            await _send(camera, REPORT, 36, json.dumps(ALARM), 1)
            assert [p.file_id for p in photos] == [FILE_ID]

            # Same second: a new indication, but no reuse of the picture ID.
            await _send(camera, REQUEST, 37, json.dumps(EARLY), 1)
            assert events[-1] == HINT
            now += 1
            ref = REF.replace("1320", "1321")
            second = await _request(camera, 38, ref)
            assert second != ticket
            assert await _post(port, _motion_post(second, ref)) == 200
            await _send(camera, REPORT, 39, json.dumps(ALARM).replace(REF, ref), 1)
            assert [p.file_id for p in photos] == [FILE_ID, ref + "-2-1"]
            assert [e.provisional for e in events] == [True, False, True, True, False]

    asyncio.run(scenario())


def test_successive_motions_release_each_picture_once() -> None:
    photos: list[AlarmPicture] = []
    tickets: set[str] = set()

    async def scenario() -> None:
        now = 1_700_000_000.0
        async with _camera(photos.append, clock=lambda: now) as (_, camera, port):
            # Cross both a minute boundary and the recent-observation window.
            for i in range(41):
                stamp = datetime.fromtimestamp(now, timezone(timedelta(hours=2)))
                ref = f"{stamp:%Y%m%d%H%M%S}-{SERIAL}-1-10002"
                seq = 100 + 3 * i
                ticket = await _request(camera, seq, ref)
                assert ticket not in tickets
                tickets.add(ticket)
                raw = JPEG if i % 2 else ALIGNED
                assert await _post(port, _motion_post(ticket, ref, raw)) == 200
                now += 1
                # An overlapping request cannot displace the pending image.
                await _send(camera, REQUEST, seq + 1, json.dumps(EARLY), 1)
                report = json.dumps(ALARM).replace(REF, ref)
                await _send(camera, REPORT, seq + 2, report, 1)
                await _send(camera, REPORT, seq + 2, report, 1)
                await _send(camera, REQUEST, seq, json.dumps(EARLY), 1)
                assert len(photos) == i + 1
                assert photos[-1].file_id == ref + "-2-1"
                assert photos[-1].jpeg == JPEG
                assert photos[-1].alignment_bytes == len(raw) - len(JPEG)

    asyncio.run(scenario())


def test_stop_closes_incomplete_post_and_listener() -> None:
    async def scenario() -> None:
        async with _camera(lambda _: pytest.fail("unexpected picture")) as (server, camera, port):
            ticket = await _request(camera)
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                writer.write(_http(_form(ticket))[:-50])
                await writer.drain()
                await _send(camera, REQUEST, 35, json.dumps(EARLY), 1)
                await server.stop()
                assert not await reader.read()
                with pytest.raises(OSError):
                    await asyncio.open_connection("127.0.0.1", port)
            finally:
                writer.close()

    asyncio.run(scenario())
