"""Invented native upload messages; no production identifiers or captured media."""

from __future__ import annotations

import asyncio
import base64
import json
import ssl
import struct
import time
import zlib

from pyezvizapi.push.longlink import codec as client
from pyezvizapi.selfhosted import (
    DeviceCapability,
    DeviceCategory,
    DevicePolicy,
    NativeRecordingServer,
    _native_upload as native,
    codec,
)
from pyezvizapi.selfhosted._native_upload import CALLBACK, UploadWindow

from ._ecdh_peer import DEVICE_ID, authenticate, connect
from ._peer import CODE, SERIAL, FakePlug, _mqtt_string, _read, _start_server

NOW = 1_700_000_000_000
BUCKET = NOW // 5000
BOUNDARY = b"synthetic-boundary"
ORIGIN = "https://relay.fixture.invalid"
HEADER = struct.pack("<4sIHHHBBII16x", b"IMKH", 0x101, 2, 5, 0x2001, 1, 16, 16000, 32000)
BLOB = HEADER + b"synthetic, not playable"


def request(**changes):
    return {
        "devId": SERIAL,
        "checksum": "synthetic",
        "requestTime": NOW,
        "storageMode": 0,
        "returnMode": 1,
        "version": 1,
        "sliceLength": 5,
        "sliceNum": 7,
        "channel": 1,
        "tzoffset": 0,
        **changes,
    }


def new_window(parent, **kwargs):
    parent.chmod(0o700)
    return UploadWindow(parent, SERIAL, DEVICE_ID, ORIGIN, wall=lambda: NOW / 1000, **kwargs)


def grant(window, sequence=1, **changes):
    return json.loads(json.loads(window.request(sequence, request(**changes)))["responseJson"])


def metadata(window, bucket, blob=BLOB, **changes):
    return {
        "segid": window.seg,
        "storagemode": 0,
        "index": bucket % 720,
        "crypt": 1,
        "begintime": bucket * 5000,
        "endtime": bucket * 5000 + 4000,
        "eventtime": -1,
        "slicelength": 5,
        "filesize": len(blob),
        "checksum": "synthetic",
        "tzoffset": 0,
        **changes,
    }


def form(ticket, meta, blob=BLOB, *, boundary=BOUNDARY):
    fields = [("ticket", ticket), *(("x:" + k, meta[k]) for k in CALLBACK)]
    result = b""
    for key, value in fields:
        result += (
            b"--"
            + boundary
            + f'\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode()
        )
    return (
        result
        + b"--"
        + boundary
        + b'\r\nContent-Disposition: form-data; name="file"; filename="record"\r\n'
        + b"Content-Type: application/octet-stream\r\n\r\n"
        + blob
        + b"\r\n--"
        + boundary
        + b"--\r\n"
    )


def report(meta, **changes):
    return {**meta, "devid": SERIAL, "channel": 1, "cloudtype": 4, "extjson": "{}", **changes}


async def fill(window, bucket, *, sequence=2, blob=BLOB, **changes):
    meta = metadata(window, bucket, blob, **changes)
    body = form(window.slots[bucket].ticket, meta, blob)
    await window.ingest(body, BOUNDARY)
    normalized = dict(meta)
    normalized["eventtime"] = max(normalized["eventtime"], -1)
    window.confirm(sequence, report(normalized))
    return meta


def publish(topic, data, *, sequence=1, **metadata_changes):
    return codec.DevicePublish(
        topic,
        0,
        None,
        sequence,
        {"CmdVer": "v1.0.0", "MsgType": 1, **metadata_changes},
        json.dumps(data).encode(),
    )


async def send(camera: FakePlug, topic, data, *, sequence=1):
    """Independent MQTT client envelope, not the receiver's reply encoder."""
    assert camera.writer and camera.session_key
    meta = json.dumps({"CmdVer": "v1.0.0", "MsgType": 1, "Seq": sequence}).encode()
    raw = struct.pack(">H", len(meta)) + meta + json.dumps(data).encode()
    body = _mqtt_string(topic.encode()) + client.encrypt(camera.session_key, raw)
    camera.writer.write(client.header(3, len(body)) + body)
    await camera.writer.drain()


async def barrier(camera: FakePlug):
    """A PINGRESP proves all prior MQTT reports on this link were processed."""
    assert camera.writer and camera.reader
    camera.writer.write(b"\xc0\x00")
    await camera.writer.drain()
    assert await asyncio.wait_for(_read(camera.reader), 2) == (0xD0, b"")


def http(body, *, host=b"relay.fixture.invalid", extra=b""):
    return (
        b"POST / HTTP/1.1\r\nHost: "
        + host
        + b"\r\nContent-Type: multipart/form-data; boundary="
        + BOUNDARY
        + b"\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n"
        + extra
        + b"\r\n"
        + body
    )


RECEIVE = DevicePolicy(DeviceCategory.CAMERA, {DeviceCapability.RECEIVE_NATIVE_RECORDINGS})


def server_for(tls, **changes):
    if tls.minimum_version == ssl.TLSVersion.MINIMUM_SUPPORTED:
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
    kwargs = dict(
        host="127.0.0.1",
        peer_address="127.0.0.1",
        upload_origin=ORIGIN,
        ssl_context=tls,
        http_port=0,
        lbs_port=0,
        das_port=0,
        policy=RECEIVE,
        c1c_ecdh=True,
    )
    kwargs.update(changes)
    return NativeRecordingServer(SERIAL, CODE, **kwargs)


async def camera_for(server):
    await _start_server(server)
    camera = FakePlug(server.lbs_port)
    await authenticate(camera)
    assert await connect(camera) == 0
    return camera


async def post(server, client, packet, *, local_addr=None):
    reader, writer = await asyncio.open_connection(
        "127.0.0.1",
        server.http_port,
        ssl=client,
        server_hostname="relay.fixture.invalid",
        local_addr=local_addr,
    )
    try:
        writer.write(packet)
        await writer.drain()
        return await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
    finally:
        writer.close()
        await writer.wait_closed()


async def offer(server, camera, *, now=None, sequence=1, **changes):
    if now is None:
        now = int(time.time() * 1000)
        # Keep a full seven-slot synthetic grant even in the last seconds of an hour.
        if now // 5000 % 720 > 713:
            now -= 35000
    await send(camera, native.QUERY, request(requestTime=now, **changes), sequence=sequence)
    assert camera.reader and camera.session_key
    first, body = await asyncio.wait_for(_read(camera.reader), 2)
    pub = codec.decode_publish(first, body, camera.session_key)
    assert pub.topic == f"/{SERIAL}/3000/20752" and pub.sequence == sequence
    answer = json.loads(zlib.decompress(base64.b64decode(pub.body)))
    assert answer["resultCode"] == 10000
    return json.loads(answer["responseJson"]), now // 5000


def cloud_report(*bits: int, version: int = 0) -> str:
    return json.dumps(
        {
            "BusiID": 3000,
            "Version": version,
            "Flag": 1,
            "SPV": 2,
            "Type": "Cloud",
            "Value": [{"status": bit, "channel": ch} for ch, bit in enumerate(bits)],
        }
    )


async def recording_command(device: FakePlug, bit: int) -> int:
    assert device.reader and device.session_key
    first, payload = await _read(device.reader)
    assert first == 0x30
    prefix = _mqtt_string(f"/{SERIAL}/1002/20288".encode())
    assert payload.startswith(prefix)
    plain = client.decrypt(device.session_key, payload[len(prefix) :])
    size = int.from_bytes(plain[:2], "big")
    meta = json.loads(plain[2 : 2 + size])
    seq = meta.pop("Seq")
    assert type(seq) is int
    assert meta == {"CmdVer": "2.0", "isCrypto": 0, "Compress": ""}
    assert json.loads(plain[2 + size :]) == {
        "BusiID": 3000,
        "Data": {
            "Cloud": [
                {
                    "recordPlan": {"items": [{"off": "00:00", "on": "00:00"}]},
                    "channel": 1,
                    "planStatus": 3,
                    "status": bit,
                }
            ],
            "TypeList": [],
        },
    }
    return seq
