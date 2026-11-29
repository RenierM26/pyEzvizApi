"""Private native-compatible ordinary Talk envelopes, NOT secure authentication.

The CRC-text MAC can omit ciphertext and keys lack directional separation.
The opt-in legacy route uses these bytes for compatibility, not secure media.
Offline callers may require explicit peer keys. Legacy negotiation may accept
an unbound device public key only when explicitly requested; it never pins it,
infers vendor identity, or enables the unrelated P2P/DTLS route.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
import hashlib
import hmac
import re
import secrets

from Crypto.Cipher import AES, ChaCha20
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import TtsStartReply
from pyezvizapi.streaming.local.ecdh import (
    _ezviz_local_sdk_ecdh_verification_input,
    _verify_ezviz_local_sdk_ecdh_packet,
    decrypt_ezviz_local_sdk_ecdh_data_packet,
    derive_ezviz_local_sdk_ecdh_chacha20_key,
    derive_ezviz_local_sdk_ecdh_shared_secret,
    ezviz_local_sdk_ecdh_chacha20_nonce,
    parse_ezviz_local_sdk_ecdh_data_packet,
    parse_ezviz_local_sdk_ecdh_handshake_packet,
)

MAX_BODY = 65471
_MAX_EMBEDDED_B64 = 340
_DEVICE_REQUEST_FIELD = b"ecdh"
_MAX_SEQUENCE = 0xFFFFFFFF
_REQUEST_PREFIX = b"$\x01\x00"
_DATA_PREFIX = b"$\x02\x00"
_REQUEST_NONCE = b"\x00\x00\x00\x01"
_DATA_MARKERS = b"\x00\x00"
_FIELD = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")


def _invalid() -> PyEzvizError:
    return PyEzvizError("Invalid ordinary Talk legacy protection state or record")


def _public_der(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _check_peer(peer: bytes) -> None:
    try:
        key = serialization.load_der_public_key(peer)
    except (ValueError, TypeError) as err:
        raise _invalid() from err
    if not (
        len(peer) == 91
        and isinstance(key, ec.EllipticCurvePublicKey)
        and isinstance(key.curve, ec.SECP256R1)
        and key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        == peer
    ):
        raise _invalid()


def _version(version: int) -> None:
    if type(version) is not int or not 1 <= version <= 255:
        raise _invalid()


def _mac(key: bytes, header: bytes, ciphertext: bytes) -> bytes:
    """Native wire checksum MAC; deliberately NOT full-ciphertext authentication."""
    return hmac.digest(
        key, _ezviz_local_sdk_ecdh_verification_input(header, ciphertext), hashlib.sha256
    )


def _encode_request(
    private_key: ec.EllipticCurvePrivateKey,
    peer: bytes,
    version: int,
    session_key: bytes,
    body: bytes,
) -> bytes:
    _check_peer(peer)
    _version(version)
    if len(session_key) != 32 or len(body) > MAX_BODY:
        raise _invalid()
    master = derive_ezviz_local_sdk_ecdh_shared_secret(private_key, peer)
    # Native request format wraps exactly 32 session-key bytes with AES-256-ECB.
    # Changing the mode breaks the peer; this is accepted legacy compatibility,
    # not secure key wrapping. See docs/codeql-triage.md (ordinary Talk).
    header = (
        b"$\x01\x00"
        + len(body).to_bytes(2, "big")
        + bytes((1, version))
        + (1).to_bytes(4, "big")
        + AES.new(master, AES.MODE_ECB).encrypt(session_key)
        + _public_der(private_key)
    )
    ciphertext = ChaCha20.new(key=session_key, nonce=b"\x01" + b"\x00" * 11).encrypt(body)
    return header + ciphertext + _mac(master, header, ciphertext)


def _decode_request(
    private_key: ec.EllipticCurvePrivateKey,
    peer: bytes,
    version: int,
    wire: bytes,
) -> tuple[bytes, bytes]:
    _check_peer(peer)
    _version(version)
    if not 166 <= len(wire) <= MAX_BODY + 166 or wire[:3] != _REQUEST_PREFIX:
        raise _invalid()
    packet = parse_ezviz_local_sdk_ecdh_handshake_packet(wire)
    if (
        packet is None
        or packet.header_length
        or packet.outer_prefix
        or packet.subtype != version
        or packet.nonce_raw != _REQUEST_NONCE
        or not hmac.compare_digest(packet.peer_public_key_der, peer)
    ):
        raise _invalid()
    master = derive_ezviz_local_sdk_ecdh_shared_secret(private_key, peer)
    _verify_ezviz_local_sdk_ecdh_packet(
        master, packet.authenticated_header, packet.ciphertext, packet.trailer
    )
    key = derive_ezviz_local_sdk_ecdh_chacha20_key(master, packet.encrypted_key)
    return key, ChaCha20.new(
        key=key, nonce=ezviz_local_sdk_ecdh_chacha20_nonce(packet.nonce_raw)
    ).decrypt(packet.ciphertext)


def _encode_data(key: bytes, sequence: int, body: bytes) -> bytes:
    if (
        len(key) != 32
        or type(sequence) is not int
        or not 1 <= sequence <= _MAX_SEQUENCE
        or not 1 <= len(body) <= MAX_BODY
    ):
        raise _invalid()
    header = b"$\x02\x00" + len(body).to_bytes(2, "big") + b"\x00\x00" + sequence.to_bytes(4, "big")
    ciphertext = ChaCha20.new(key=key, nonce=sequence.to_bytes(4, "little") + b"\x00" * 8).encrypt(
        body
    )
    return header + ciphertext + _mac(key, header, ciphertext)


def _decode_data(key: bytes, last_sequence: int, wire: bytes) -> tuple[int, bytes]:
    if not 44 <= len(wire) <= MAX_BODY + 43 or wire[:3] != _DATA_PREFIX:
        raise _invalid()
    packet = parse_ezviz_local_sdk_ecdh_data_packet(wire)
    if packet is None or packet.outer_prefix or packet.header_length or wire[5:7] != _DATA_MARKERS:
        raise _invalid()
    sequence = int.from_bytes(packet.nonce_raw, "big")
    if sequence <= last_sequence:
        raise _invalid()
    return sequence, decrypt_ezviz_local_sdk_ecdh_data_packet(key, packet)


@dataclass(repr=False)
class _Context:
    key: bytes = field(repr=False)
    # Request consumes nonce 1; native createSession initializes sent to 1.
    sent: int = 1
    received: int = 0

    def encode(self, body: bytes) -> bytes:
        result = _encode_data(self.key, self.sent + 1, body)
        self.sent += 1
        return result

    def decode(self, wire: bytes) -> bytes:
        sequence, body = _decode_data(self.key, self.received, wire)
        self.received = sequence
        return body


class TtsLegacyProtection:
    """One-shot native transition with separate command and device contexts.

    Default callers supply expected peer keys; only explicit legacy policy may
    accept an unbound peer-provided device key. Neither is vendor identity proof.
    media_active means negotiation succeeded, NOT secure or audible media.
    All parse/state failures poison the model. close drops references; immutable
    Python bytes cannot promise key zeroization. This object is single-owner.
    """

    def __init__(
        self,
        private_key: ec.EllipticCurvePrivateKey,
        command_peer: bytes,
        device_peer: bytes | None,
        command_version: int,
        device_version: int,
        *,
        allow_unbound_device_key: bool = False,
    ) -> None:
        if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(
            private_key.curve, ec.SECP256R1
        ):
            raise _invalid()
        _check_peer(command_peer)
        if device_peer is None:
            if allow_unbound_device_key is not True:
                raise _invalid()
        else:
            _check_peer(device_peer)
        _version(command_version)
        _version(device_version)
        self._private_key: ec.EllipticCurvePrivateKey | None = private_key
        self._command_peer, self._device_peer = command_peer, device_peer
        self._command_version, self._device_version = command_version, device_version
        self._legacy_metadata = allow_unbound_device_key is True
        self._command: _Context | None = None
        self._device: _Context | None = None
        self._state = "new"
        self._device_negotiation_missing = False

    @property
    def device_negotiation_missing(self) -> bool:
        """Report an omitted field, not proof of device or account capability."""
        return self._device_negotiation_missing

    @property
    def media_active(self) -> bool:
        """Report model activation only; native MAC is not a secure integrity layer."""
        return self._state == "active" and self._device is not None

    def close(self) -> None:
        """Drop key references and permanently end this model."""
        self._command = self._device = None
        self._private_key = None
        self._state = "closed"

    def start_request(
        self, body: bytes, *, session_key: bytes | None = None, selector: int = 4
    ) -> bytes:
        """Build an inner request; injected keys are for deterministic offline tests."""
        try:
            if (
                self._state != "new"
                or self._private_key is None
                or type(selector) is not int
                or selector not in (1, 4)
            ):
                raise _invalid()
            key = secrets.token_bytes(32) if session_key is None else session_key
            wire = _encode_request(
                self._private_key, self._command_peer, self._command_version, key, body
            )
            self._command = _Context(key)
            self._state = "waiting"
            return wire
        except Exception:
            self.close()
            raise

    def accept_start(self, reply: TtsStartReply) -> bytes:
        """Check native MAC, canonical metadata and the selected device-key policy.

        Returns plain metadata without ecdh. Does NOT label it cryptographically
        authenticated: the native MAC construction demonstrably misses tampering.
        """
        try:
            if (
                self._state != "waiting"
                or self._command is None
                or self._private_key is None
                or reply.kind != 6
                # Extended request selector 4 still expects response selector 1.
                or reply.selector != 1
                or reply.status != 0
            ):
                raise _invalid()
            plain = self._command.decode(reply.body)
            fields = _metadata(plain, legacy=self._legacy_metadata)
            self._device_negotiation_missing = (
                self._legacy_metadata and _DEVICE_REQUEST_FIELD not in fields
            )
            encoded = fields.pop(_DEVICE_REQUEST_FIELD, b"")
            if not 1 <= len(encoded) <= _MAX_EMBEDDED_B64:
                raise _invalid()
            try:
                embedded = base64.b64decode(encoded, validate=True)
            except (ValueError, binascii.Error) as err:
                raise _invalid() from err
            if base64.b64encode(embedded) != encoded:
                raise _invalid()
            peer, version = self._device_peer, self._device_version
            if peer is None:
                # Legacy compatibility ONLY: this key is peer-provided, not an
                # authenticated mapping to the selected camera. Never persist it.
                packet = parse_ezviz_local_sdk_ecdh_handshake_packet(embedded)
                if packet is None:
                    raise _invalid()
                peer, version = packet.peer_public_key_der, packet.subtype
            key, _ = _decode_request(self._private_key, peer, version, embedded)
            if hmac.compare_digest(key, self._command.key):
                raise _invalid()
            self._device = _Context(key, received=1)
            self._state = "active"
            return b"".join(k + b"=" + v + b";" for k, v in fields.items())
        except Exception:
            self.close()
            raise

    def encode_command_data(self, body: bytes) -> bytes:
        """Wrap a command under the original command session, never the device key."""
        try:
            if self._state != "active" or self._command is None:
                raise _invalid()
            return self._command.encode(body)
        except Exception:
            self.close()
            raise

    def decode_command_data(self, wire: bytes) -> bytes:
        """Check native compatibility and ordering, not full-payload authenticity."""
        try:
            if self._state != "active" or self._command is None:
                raise _invalid()
            return self._command.decode(wire)
        except Exception:
            self.close()
            raise

    def encode_device_data(self, body: bytes) -> bytes:
        """Encode one inner device record (outer framing is separate)."""
        try:
            if not self.media_active or self._device is None:
                raise _invalid()
            return self._device.encode(body)
        except Exception:
            self.close()
            raise

    def decode_device_data(self, wire: bytes) -> bytes:
        """Decode one strictly ordered inner device record, without authenticity claims."""
        try:
            if not self.media_active or self._device is None:
                raise _invalid()
            return self._device.decode(wire)
        except Exception:
            self.close()
            raise


# Retain the existing private research import; its default still requires a key.
OfflineTtsProtection = TtsLegacyProtection


def _metadata(body: bytes, *, legacy: bool = False) -> dict[bytes, bytes]:
    if (
        not body
        or len(body) > MAX_BODY
        or (not legacy and not body.endswith(b";"))
        or any(c < 32 or c > 126 for c in body)
    ):
        raise _invalid()
    result: dict[bytes, bytes] = {}
    fields = body[:-1] if body.endswith(b";") else body
    for field_bytes in fields.split(b";"):
        key, separator, value = field_bytes.partition(b"=")
        if legacy and not separator:
            # Observed native START preamble; "restult" is the wire spelling.
            # Neither field authorizes media. ECDH and the explicit numeric
            # codec still require their original equals-delimited fields.
            key, separator, value = field_bytes.partition(b":")
            if key not in (b"restult", b"audio_code_type") or not value.startswith(b" "):
                raise _invalid()
            value = value[1:]
        if not separator or not _FIELD.fullmatch(key) or key in result:
            raise _invalid()
        result[key] = value
    return result
