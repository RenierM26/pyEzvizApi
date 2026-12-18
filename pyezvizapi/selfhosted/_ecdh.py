"""Opt-in EZIoT device login for already provisioned cameras, not TLS.

Wire compatibility: ez_iot_os e2efc021, eziot/core/link/{lbs_transport,
ezdev_ecdh_support,ase_support}.c. The fixed GCM IV and legacy KDF are
firmware requirements. Only use this on a trusted, isolated LAN. Do not
use these primitives as a general-purpose secure transport.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ..push.longlink.codec import header

AUTH_I = 0x1A
# ezdev_sdk_kernel_access.c: unlike status 4 (ID mismatch), this requests
# a new master key without discarding the existing device identity.
MASTER_INVALID = 10
_NEGOTIATION = bytes((1, 1, 1))  # selected, count, only offered algorithm
_LICENSE = bytes((1, 2, 0))
_VERSION = bytes((1, 1, 0))
_NONCE = b"012345" + bytes(6)
_POINT_LENGTH = 97  # uncompressed P-384, SEC1
_TAG_LENGTH = 16
_ID_LENGTH = 32
_KEY_LENGTH = 16
_SERIAL_OFFSET = 8
_MAX_SERIAL = 32
_UNCOMPRESSED = 4
_UPDATE = 0x42


@dataclass(frozen=True)
class Hello:
    """Framing alone does not authenticate either endpoint."""

    subserial: str
    wrapped_point: bytes = field(repr=False)


def parse_hello(body: bytes) -> Hello:
    """Accept only a single ECDH offer with the standard mode/serial framing."""
    if len(body) < _SERIAL_OFFSET or body[:3] != _NEGOTIATION:
        raise ValueError("Invalid ECDH negotiation")
    if body[3:6] != _LICENSE or body[6] not in (0, 1):
        raise ValueError("Invalid ECDH version or mode")
    size = body[7]
    end = _SERIAL_OFFSET + size
    serial = body[_SERIAL_OFFSET:end]
    if not serial.isalnum() or size > _MAX_SERIAL or len(body) != end + _TAG_LENGTH + _POINT_LENGTH:
        raise ValueError("Invalid ECDH framing")
    return Hello(serial.decode("ascii"), body[end:])


def _wire_frame(first: int, body: bytes) -> bytes:
    return bytes([first]) + header(first >> 4, len(body))[1:] + body


def _wrap(cipher: AESGCM, data: bytes, *, sized: bool) -> bytes:
    wrapped = cipher.encrypt(_NONCE, data, None)
    size = bytes([len(data)]) if sized else b""
    return wrapped[-_TAG_LENGTH:] + size + wrapped[:-_TAG_LENGTH]


def exchange(hello: Hello, shared: bytes) -> tuple[bytes, bytes]:
    """Validate the registered label's GCM tag and curve point before answering."""
    raw = hashlib.pbkdf2_hmac("sha256", shared, b"www.88075998.com", 3, dklen=32)
    cipher = AESGCM(raw.hex().upper()[10:26].encode("ascii"))
    wrapped = hello.wrapped_point
    try:
        point = cipher.decrypt(_NONCE, wrapped[_TAG_LENGTH:] + wrapped[:_TAG_LENGTH], None)
    except InvalidTag:
        raise ValueError("Invalid ECDH authentication tag") from None
    if len(point) != _POINT_LENGTH or point[0] != _UNCOMPRESSED:
        raise ValueError("Invalid ECDH point")
    curve = ec.SECP384R1()
    try:
        peer = ec.EllipticCurvePublicKey.from_encoded_point(curve, point)
    except ValueError:
        raise ValueError("Invalid ECDH point") from None
    private = ec.generate_private_key(curve)
    public = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    secret = private.exchange(ec.ECDH(), peer)
    master = hashlib.md5(secret, usedforsecurity=False).hexdigest()[:16].upper().encode("ascii")
    reply = bytes([1]) + _VERSION + bytes([0]) + _wrap(cipher, public, sized=False)
    return _wire_frame(0x2A, reply), master


def _proof(serial: str, master: bytes) -> bytes:
    return hmac.digest(master, hashlib.sha384(serial.encode("ascii")).digest(), "sha384")


def verify_update(first: int, body: bytes, serial: str, master: bytes) -> bytes:
    """Verify the peer knows this exchange's secret before trusting its existing ID."""
    if first != _UPDATE or not body.startswith(_VERSION + bytes([_ID_LENGTH])):
        raise ValueError("Invalid ECDH renewal request")
    end = 4 + _ID_LENGTH
    if not hmac.compare_digest(body[end:], _proof(serial, master)):
        raise ValueError("Invalid ECDH renewal proof")
    return body[4:end]


def renewal(serial: str, master: bytes, device_id: bytes, session_key: bytes) -> bytes:
    """Return the existing identity and a fresh single-use DAS key."""
    if len(device_id) != _ID_LENGTH or len(session_key) != _KEY_LENGTH:
        raise ValueError("Invalid ECDH renewal fields")
    cipher = AESGCM(master)
    body = _VERSION + bytes([0])
    body += _wrap(cipher, device_id, sized=True) + _wrap(cipher, session_key, sized=True)
    return _wire_frame(0x62, body + _proof(serial, master))


def matches_identity(
    topic: str | None, info: dict[str, object], serial: str, device_id: bytes
) -> bool:
    """Match the username's registered subserial and the renewed ID in the decrypted Will."""
    base = f"/Basic/pu2cenplt/{serial}/"
    if topic not in (base + "firstconnect", base + "breakconnect", base + "devinfo"):
        return False
    inner_id = info.get("DeviceID")
    return (
        info.get("SubSerial") == serial
        and isinstance(inner_id, str)
        and inner_id.isascii()
        and hmac.compare_digest(inner_id.encode("ascii"), device_id)
    )
