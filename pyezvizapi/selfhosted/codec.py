"""Server-side codec for EZVIZ device LBS/DAS links (self-hosted, no cloud).

EZVIZ ``ezDevSDK`` devices (for example the CS-T30 smart plug) authenticate to an
LBS on TCP 8666, obtain a session key and a DAS address, then open an encrypted
MQTT 3.1.1 session to that DAS. :mod:`pyezvizapi.push.longlink.codec` implements
the *client* half of the same handshake for the mobile channel-99 transport;
this module implements the mirrored *server* half so a LAN host can stand in
for the vendor cloud. Only the device serial and its printed verification code
are needed: every key is derived or generated locally.

Pure functions only: no sockets, threads or persistence.
"""

# Wire field widths and command numbers are intentionally literal here.
from __future__ import annotations

import base64
from dataclasses import dataclass
import hmac
import json
import os
import struct
from typing import Any
from xml.etree import ElementTree

from pyezvizapi.push.longlink.codec import (
    decrypt,
    encrypt,
    header,
    master_key,
    share_key,
    signature,
)

__all__ = [
    "CONNACK_ACCEPTED",
    "CONNACK_REAUTHENTICATE",
    "MAX_SWITCH_ID",
    "REFRESH_REJECT_UNKNOWN_KEY",
    "AuthRequest",
    "ConnectPacket",
    "DevicePublish",
    "RefreshRequest",
    "connack",
    "das_redirect_request",
    "das_redirect_response",
    "decode_publish",
    "encode_publish",
    "full_auth_ii",
    "full_auth_iv",
    "new_device_id",
    "new_session_key",
    "parse_attributes",
    "parse_connect",
    "parse_full_auth_i",
    "parse_full_auth_iii",
    "parse_refresh_i",
    "parse_refresh_iii",
    "parse_result",
    "parse_switch_report",
    "pingresp",
    "puback",
    "refresh_ii",
    "refresh_reject",
    "share_key_for",
    "suback",
    "switch_request",
    "time_sync_response",
]

# LBS (``0x80`` refresh rejection) status that makes a device fall back to a
# full authentication immediately. Verified on CS-T30 firmware V1.0.1 build
# 200806; status 5 is *not* accepted as a fallback trigger by that firmware.
REFRESH_REJECT_UNKNOWN_KEY = 4

CONNACK_ACCEPTED = 0
# DAS CONNACK return code that makes the device drop the session and go back
# to the LBS (used when the session key is unknown, e.g. after a restart).
CONNACK_REAUTHENTICATE = 0x0B

_OK_HEADERS = (b"\x01\x01\x00", b"\x01\x00\x00", b"\x01\x03\x00")
_AUTH_I_MODE_LENGTH_HEADER_0102 = b"\x01\x02\x00"
_SIGNATURE_LENGTH = 32
_DEVICE_ID_LENGTH = 32


def share_key_for(subserial: str, verification_code: str) -> bytes:
    """Return the 32-byte ASCII shared key for a device label pair."""
    return share_key(verification_code.encode("ascii"), subserial.encode("ascii"))


def new_device_id() -> bytes:
    """Return a fresh 32-character device identity (base64 text, like the cloud)."""
    return base64.b64encode(os.urandom(24))


def new_session_key() -> bytes:
    """Return a fresh 16-byte ASCII hex session key, like the cloud issues."""
    return os.urandom(8).hex().upper().encode()


def _check_header(payload: bytes) -> None:
    if len(payload) < 4 or payload[:3] not in _OK_HEADERS:
        raise ValueError("Unexpected LBS protocol header")


# --------------------------------------------------------------------------- LBS


@dataclass(frozen=True)
class AuthRequest:
    """Decoded AUTH-I (command 1) from a device."""

    subserial: str
    random_1: int
    signature: bytes

    def verify(self, shared: bytes) -> bool:
        expected = signature(self.subserial.encode() + bytes([self.random_1]), shared)
        return hmac.compare_digest(self.signature, expected)


def parse_full_auth_i(payload: bytes) -> AuthRequest:
    """Parse AUTH-I.

    Devices send ``01 01 00 <len> <sn> <r1> <sig>``; the mobile client variant
    adds an auth-mode byte (``01 03 00 <mode> <len> ...``). The Husky
    uses the same layout with marker ``01 02 00`` in AUTH-I only.
    """
    mode_length_variant = payload[:3] == _AUTH_I_MODE_LENGTH_HEADER_0102
    if not mode_length_variant:
        _check_header(payload)
    offset = 4 if mode_length_variant or payload[1] == 3 else 3
    if len(payload) <= offset:
        raise ValueError("Truncated AUTH-I")
    size = payload[offset]
    start = offset + 1
    end = start + size
    if not 0 < size <= 127 or len(payload) != end + 1 + _SIGNATURE_LENGTH:
        raise ValueError("Invalid AUTH-I length")
    subserial = payload[start:end].decode("ascii")
    return AuthRequest(subserial, payload[end], payload[end + 1 :])


def full_auth_ii(subserial: str, shared: bytes, random_1: int, random_2: int) -> bytes:
    """Build the AUTH-II frame (command 2)."""
    body = b"\x01\x00\x00\x00" + bytes([random_2])
    body += signature(subserial.encode() + bytes([random_1, random_2]), shared)
    return header(2, len(body)) + body


def parse_full_auth_iii(payload: bytes, subserial: str, shared: bytes, random_2: int) -> int:
    """Validate AUTH-III (command 4, ``create``) and return random 3."""
    _check_header(payload)
    if len(payload) != 4 + _SIGNATURE_LENGTH:
        raise ValueError("Invalid AUTH-III length")
    random_3 = payload[3]
    expected = signature(subserial.encode() + bytes([random_2, random_3]), shared)
    if not hmac.compare_digest(payload[4:], expected):
        raise ValueError("AUTH-III signature mismatch")
    return random_3


def full_auth_iv(
    subserial: str,
    shared: bytes,
    randoms: bytes,
    device_id: bytes,
    session_key: bytes,
) -> tuple[bytes, bytes]:
    """Build AUTH-IV (command 6); return ``(frame, master_key)``.

    ``randoms`` is ``r1 r2 r3 r4``. The master key is derived exactly as the
    device derives it, so it never travels on the wire.
    """
    if len(randoms) != 4 or len(device_id) != _DEVICE_ID_LENGTH or len(session_key) != 16:
        raise ValueError("Invalid AUTH-IV input")
    master = master_key(randoms, shared)
    enc_id = encrypt(master, device_id)
    enc_session = encrypt(master, session_key)
    body = b"\x01\x00\x00\x00" + bytes([randoms[3], len(enc_id)]) + enc_id
    body += bytes([len(enc_session)]) + enc_session
    body += signature(subserial.encode() + randoms[2:4], shared)
    return header(6, len(body)) + body, master


@dataclass(frozen=True)
class RefreshRequest:
    """Decoded fast re-authentication (command 7) from a device with saved keys."""

    subserial: str
    device_id: bytes
    encrypted_random: bytes


def parse_refresh_i(payload: bytes) -> RefreshRequest:
    """Parse ``01 01 00 <len> <sn> 0x20 <device_id> <AES(mk, ra)>``."""
    _check_header(payload)
    size = payload[3]
    start = 4
    end = start + size
    if not 0 < size <= 127 or len(payload) < end + 1 + _DEVICE_ID_LENGTH + 16:
        raise ValueError("Invalid refresh length")
    if payload[end] != _DEVICE_ID_LENGTH:
        raise ValueError("Invalid device identity length")
    id_end = end + 1 + _DEVICE_ID_LENGTH
    return RefreshRequest(
        payload[start:end].decode("ascii"),
        payload[end + 1 : id_end],
        payload[id_end:],
    )


def refresh_reject(status: int = REFRESH_REJECT_UNKNOWN_KEY) -> bytes:
    """Build a rejecting refresh response (command 8)."""
    body = bytes([1, 1, 0, status])
    return header(8, len(body)) + body


def refresh_ii(master: bytes, random_a: int, random_b: int, session_key: bytes) -> bytes:
    """Build the accepting refresh response (command 8)."""
    body = b"\x01\x01\x00\x00" + encrypt(master, bytes([random_a, random_b]) + session_key)
    return header(8, len(body)) + body


def parse_refresh_iii(payload: bytes, master: bytes, random_b: int) -> None:
    """Validate the refresh confirmation (command 9)."""
    _check_header(payload)
    if decrypt(master, payload[3:]) != bytes([random_b]):
        raise ValueError("Refresh challenge mismatch")


def das_redirect_request(payload: bytes, session_key: bytes) -> dict[str, Any]:
    """Decode a device DAS lookup (command 10)."""
    _check_header(payload)
    obj = json.loads(decrypt(session_key, payload[3:]))
    if not isinstance(obj, dict) or obj.get("Type") != "DAS":
        raise ValueError("Unexpected redirect request")
    return obj


def das_redirect_response(
    session_key: bytes,
    address: str,
    port: int,
    *,
    server_id: str = "pyezvizapi_local_das",
    udp_port: int = 6800,
) -> bytes:
    """Build the DAS redirect (command 11) pointing the device at ``address:port``."""
    info = {
        "Type": "DAS",
        "Result": 0,
        "DasInfo": {
            "Address": address,
            "Domain": "local",
            "ServerID": server_id,
            "Port": port,
            "UdpPort": udp_port,
        },
    }
    body = b"\x01\x01\x00\x00" + encrypt(
        session_key, json.dumps(info, separators=(",", ":")).encode()
    )
    return header(11, len(body)) + body


# --------------------------------------------------------------------- DAS (MQTT)


@dataclass(frozen=True)
class ConnectPacket:
    """Fields of a device MQTT CONNECT."""

    client_id: bytes
    username: str | None
    will_topic: str | None
    will_payload: bytes | None
    keepalive: int


def _string(body: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 2 > len(body):
        raise ValueError("Truncated MQTT string")
    (size,) = struct.unpack_from(">H", body, offset)
    end = offset + 2 + size
    if end > len(body):
        raise ValueError("Truncated MQTT string")
    return body[offset + 2 : end], end


def parse_connect(body: bytes) -> ConnectPacket:
    """Parse a MQTT 3.1.1 CONNECT variable header and payload."""
    _name, offset = _string(body, 0)
    if offset + 4 > len(body):
        raise ValueError("Truncated CONNECT")
    flags = body[offset + 1]
    (keepalive,) = struct.unpack_from(">H", body, offset + 2)
    offset += 4
    client_id, offset = _string(body, offset)
    will_topic = will_payload = None
    if flags & 0x04:
        topic, offset = _string(body, offset)
        will_topic = topic.rstrip(b"\0").decode("utf-8", "replace")
        will_payload, offset = _string(body, offset)
    username = None
    if flags & 0x80:
        raw, offset = _string(body, offset)
        username = raw.decode("ascii")
    return ConnectPacket(client_id, username, will_topic, will_payload, keepalive)


def connack(return_code: int) -> bytes:
    """Build a CONNACK (session-present flag set, as the vendor DAS does)."""
    return bytes([0x20, 2, 1, return_code])


def suback(message_id: int, qos: int = 1) -> bytes:
    """Build a single-topic SUBACK."""
    return struct.pack(">BBHB", 0x90, 3, message_id, qos)


def puback(message_id: int) -> bytes:
    """Build a PUBACK."""
    return struct.pack(">BBH", 0x40, 2, message_id)


def pingresp() -> bytes:
    """Build a PINGRESP."""
    return b"\xd0\x00"


def encode_publish(
    topic: str,
    session_key: bytes,
    sequence: int,
    body: str | bytes,
    *,
    version: str = "1.7",
) -> bytes:
    """Build a QoS 0 PUBLISH whose payload is the encrypted DAS envelope."""
    meta = json.dumps(
        {"CmdVer": version, "Seq": sequence, "isCrypto": 0, "Compress": ""},
        separators=(",", ":"),
    ).encode()
    raw = body.encode() if isinstance(body, str) else body
    cipher = encrypt(session_key, struct.pack(">H", len(meta)) + meta + raw)
    encoded_topic = topic.encode()
    variable = struct.pack(">H", len(encoded_topic)) + encoded_topic
    length = len(variable) + len(cipher)
    return header(3, length) + variable + cipher


@dataclass(frozen=True)
class DevicePublish:
    """A decrypted device PUBLISH."""

    topic: str
    qos: int
    message_id: int | None
    sequence: int | None
    metadata: dict[str, Any]
    body: bytes

    @property
    def command(self) -> tuple[int, int] | None:
        """Return ``(domain, command)`` for topics like ``/1100/12355``."""
        parts = self.topic.strip("/").split("/")
        if len(parts) >= 2 and parts[-1].isdigit() and parts[-2].isdigit():
            return int(parts[-2]), int(parts[-1])
        return None


def decode_publish(first_byte: int, body: bytes, session_key: bytes) -> DevicePublish:
    """Decode and decrypt a PUBLISH packet body."""
    qos = (first_byte >> 1) & 3
    raw_topic, offset = _string(body, 0)
    message_id = None
    if qos:
        if offset + 2 > len(body):
            raise ValueError("Truncated PUBLISH")
        (message_id,) = struct.unpack_from(">H", body, offset)
        offset += 2
    plain = decrypt(session_key, body[offset:])
    if len(plain) < 2:
        raise ValueError("Truncated DAS envelope")
    size = int.from_bytes(plain[:2], "big")
    if size == 0 or size > len(plain) - 2:
        raise ValueError("Invalid DAS metadata length")
    meta = json.loads(plain[2 : 2 + size].rstrip(b"\0"))
    if not isinstance(meta, dict):
        raise ValueError("Invalid DAS metadata")
    sequence = meta.get("Seq")
    return DevicePublish(
        raw_topic.decode("utf-8", "replace"),
        qos,
        message_id,
        sequence if type(sequence) is int else None,
        meta,
        plain[2 + size :],
    )


# ------------------------------------------------------------- device XML bodies


# Same decimal bound as Channel-99 DeviceStatusEvent.switch_id. This is a
# parsing limit, not a list of device capabilities.
MAX_SWITCH_ID = 9_999_999_999


def switch_request(subserial: str, switch_type: int, enabled: bool) -> str:
    """XML body for setting one switch."""
    return (
        '<?xml version="1.0" encoding="utf-8" ?><Request>'
        f"<DevSerial>{subserial}</DevSerial><Authorization></Authorization>"
        f'<Switch Channel="0" Enable="{int(enabled)}" Type="{int(switch_type)}"/>'
        "</Request>"
    )


def time_sync_response(timestamp: int) -> str:
    """XML body for ``/<sn>/1100/12320`` (answer to a ``12319`` time query)."""
    return (
        '<?xml version="1.0" encoding="utf-8" ?><Response><Result>0</Result>'
        f"<TimeStamp>{int(timestamp)}</TimeStamp></Response>"
    )


def _xml(body: bytes) -> ElementTree.Element:
    # Device bodies are small, NUL-padded and come from an authenticated peer;
    # the stdlib expat parser does not resolve external entities.
    return ElementTree.fromstring(body.rstrip(b"\0"))


def parse_switch_report(body: bytes, *, channel: int | None = None) -> dict[int, bool]:
    """Parse a switch report, optionally requiring an explicit matching channel."""
    root = _xml(body)
    result: dict[int, bool] = {}
    for item in root.iter("Switch"):
        kind = item.get("Type", "")
        enable = item.get("Enable")
        if not kind.isdigit() or enable not in ("0", "1"):
            continue
        if channel is not None and (
            item.get("Channel") != str(channel)
            or not kind.isascii()
            or kind.startswith("0")
            or len(kind) > len(str(MAX_SWITCH_ID))
        ):
            continue
        result[int(kind)] = enable == "1"
    return result


def parse_result(body: bytes) -> int:
    """Return ``<Result>`` from a switch response on command 18700."""
    node = _xml(body).find("Result")
    if node is None or node.text is None or not node.text.strip().lstrip("-").isdigit():
        raise ValueError("Missing device result")
    return int(node.text.strip())


def parse_attributes(body: bytes, tag: str) -> dict[str, str]:
    """Return the attributes of the first ``<tag>`` element (e.g. ``Adapter`` in ``NETSTATUS``)."""
    node = next(_xml(body).iter(tag), None)
    return dict(node.attrib) if node is not None else {}
