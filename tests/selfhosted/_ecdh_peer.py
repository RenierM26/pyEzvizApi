"""Synthetic, client-side EZIoT P-384 renewal. No camera or internet needed."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
import hashlib
import hmac
import json

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pyezvizapi.push.longlink import codec as client

from ._peer import SERIAL, SHARED, FakePlug, _mqtt_string, _read

DEVICE_ID = b"Z001" * 8
NONCE = bytes([48, 49, 50, 51, 52, 53, 0, 0, 0, 0, 0, 0])
LABEL_KEY = (
    hashlib.pbkdf2_hmac("sha256", SHARED, b"www.88075998.com", 3)[5:13].hex().upper().encode()
)


def make_hello(private: ec.EllipticCurvePrivateKey, *, point: bytes | None = None) -> bytes:
    if point is None:
        point = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    wrapped = AESGCM(LABEL_KEY).encrypt(NONCE, point, None)
    return bytes([1, 1, 1, 1, 2, 0, 0, 9]) + SERIAL.encode() + wrapped[97:] + wrapped[:97]


async def start_renewal(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> tuple[bytes, bytes]:
    private = ec.generate_private_key(ec.SECP384R1())
    w.write(bytes([0x1A, 130, 1]) + make_hello(private))
    tag, body = await _read(r)
    assert tag == 0x2A and body[:5] == bytes([1, 1, 1, 0, 0])
    assert len(body) == 118
    point = AESGCM(LABEL_KEY).decrypt(NONCE, body[21:] + body[5:21], None)
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), point)
    secret = private.exchange(ec.ECDH(), peer)
    master = hashlib.md5(secret, usedforsecurity=False).digest()[:8].hex().upper().encode()
    proof = hmac.new(master, hashlib.sha384(SERIAL.encode()).digest(), hashlib.sha384).digest()
    return master, proof


async def authenticate(camera: FakePlug) -> None:
    """Offer stale keys first, then prove a new exchange and read the DAS redirect."""
    r, w = await asyncio.open_connection("127.0.0.1", camera.lbs_port)
    try:
        w.write(client.refresh_i(SERIAL.encode(), DEVICE_ID, b"A" * 16, 3))
        assert await _read(r) == (0x80, bytes([1, 1, 0, 10]))
        assert not await r.read(1)
    finally:
        w.close()
        await w.wait_closed()
    r, w = await asyncio.open_connection("127.0.0.1", camera.lbs_port)
    try:
        master, proof = await start_renewal(r, w)
        w.write(bytes([0x42, 84, 1, 1, 0, 32]) + DEVICE_ID + proof)
        tag, body = await _read(r)
        assert tag == 0x62 and len(body) == 134 and body[:4] == bytes([1, 1, 0, 0])
        assert body[20] == 32 and body[69] == 16 and body[86:] == proof
        cipher = AESGCM(master)
        camera.device_id = cipher.decrypt(NONCE, body[21:53] + body[4:20], None)
        assert camera.device_id == DEVICE_ID
        key = cipher.decrypt(NONCE, body[70:86] + body[53:69], None)
        camera.master, camera.session_key = master, key
        request = json.dumps({"Type": "DAS", "DevSerial": SERIAL, "Mode": 0}).encode()
        req = bytes([1, 1, 0]) + client.encrypt(key, request)
        w.write(client.header(10, len(req)) + req)
        tag, body = await _read(r)
        assert tag == 0xB0
        info = client.das_response(body, key)
        camera.das = (info["Address"], info["Port"])
    finally:
        w.close()
        await w.wait_closed()


async def connect(
    camera: FakePlug,
    *,
    client_id: bytes = b"",
    identity: Mapping[str, object] | None = None,
    topic: str = f"/Basic/pu2cenplt/{SERIAL}/firstconnect",
    username: str = SERIAL,
    key: bytes | None = None,
) -> int:
    """EZIoT MQTT CONNECT with both identity fields inside the encrypted Will."""
    assert camera.das and camera.session_key and camera.device_id
    camera.reader, camera.writer = await asyncio.open_connection(*camera.das)
    if identity is None:
        identity = {
            "SubSerial": SERIAL,
            "DeviceID": camera.device_id.decode(),
            "DevType": "Synthetic",
        }
    will = client.encrypt(key or camera.session_key, json.dumps(identity).encode())
    body = _mqtt_string(b"MQTT") + bytes([4, 0xEE, 0, 30])
    body += _mqtt_string(client_id) + _mqtt_string(topic.encode().ljust(128, bytes(1)))
    body += _mqtt_string(will) + _mqtt_string(username.encode()) + _mqtt_string(b"test")
    camera.connect_frame = client.header(1, len(body)) + body
    camera.writer.write(camera.connect_frame)
    command, payload = await _read(camera.reader)
    assert command == 0x20
    return payload[1]
