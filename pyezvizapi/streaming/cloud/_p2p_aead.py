"""Offline P2P v3 AEAD packet subset; no handshake, discovery or Talk transport.

Layout follows the retained A64 CDtlsAead trace. Use only synthetic exporter
material until authenticated DTLS, selected-device binding and hardware are
qualified. This is not ordinary Talk ECDH, SRTP, or legacy V2.
"""

from __future__ import annotations

import hmac
import struct
from threading import Lock
from typing import Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from pyezvizapi.exceptions import PyEzvizError

_HEADER = struct.Struct("!IQ")
_TAG_SIZE = 16
_MAX_PLAINTEXT = 1600
_MAX_COUNTER = (1 << 64) - 1
_WINDOW = 64
_BITMAP = (1 << _WINDOW) - 1


def _uint(value: int, limit: int) -> bool:
    return type(value) is int and 0 <= value <= limit


class P2PAeadPackets:
    """Single-key-epoch, fixed-peer-salt packet protector for offline tests.

    The caller must obtain fresh 64-byte exporter material from a verified,
    device-bound DTLS session, using EXPORTER-devp2p-p2p-aead. Passing bytes
    here does not prove their provenance. Do not construct two senders with
    the same directional key/salt or restart this object with reused keys.

    Deliberately stricter than native: one explicitly pinned receive salt,
    finite packet budgets, no counter wrap, distinct directional keys and no
    plaintext fallback. Retain a 64-packet reorder window for the entire epoch;
    salt changes require a NEW authenticated key epoch, not replay eviction.
    This subset is not yet a claim about every camera's salt behavior.

    One lock serializes crypto and state updates; no callbacks or I/O occur.
    close drops key-object references but cannot promise Python memory wiping.
    """

    def __init__(
        self,
        exporter: bytes,
        *,
        role: Literal["client", "server"],
        send_salt: int,
        receive_salt: int,
        max_packets: int,
    ) -> None:
        if (
            not isinstance(exporter, bytes)
            or len(exporter) != 64
            or role not in {"client", "server"}
            or not _uint(send_salt, (1 << 32) - 1)
            or not _uint(receive_salt, (1 << 32) - 1)
            or type(max_packets) is not int
            or not 1 <= max_packets <= _MAX_COUNTER
            or hmac.compare_digest(exporter[:32], exporter[32:])
        ):
            raise ValueError("Invalid offline P2P AEAD key epoch or limits")
        client, server = exporter[:32], exporter[32:]
        self._send: ChaCha20Poly1305 | None = ChaCha20Poly1305(
            client if role == "client" else server
        )
        self._receive: ChaCha20Poly1305 | None = ChaCha20Poly1305(
            server if role == "client" else client
        )
        self._send_salt = send_salt
        self._receive_salt = receive_salt
        self._max_packets = max_packets
        self._counter = 0
        self._received = 0
        self._highest = -1
        self._seen = 0
        self._lock = Lock()

    def seal(self, plaintext: bytes) -> bytes:
        """Protect one complete 1..1600-byte inner packet, never concatenate."""
        with self._lock:
            if self._send is None:
                raise PyEzvizError("Offline P2P AEAD epoch is closed")
            if not isinstance(plaintext, bytes) or not 1 <= len(plaintext) <= _MAX_PLAINTEXT:
                raise PyEzvizError("Invalid offline P2P AEAD plaintext size")
            if self._counter >= min(self._max_packets, _MAX_COUNTER):
                raise PyEzvizError("Offline P2P AEAD send budget exhausted; new keys required")
            header = _HEADER.pack(self._send_salt, self._counter)
            # Consume this nonce even if the crypto backend raises unexpectedly.
            self._counter += 1
            try:
                return header + self._send.encrypt(header, plaintext, header)
            except Exception:
                self._send = self._receive = None
                raise PyEzvizError("Offline P2P AEAD seal failed") from None

    def open(self, packet: bytes) -> bytes:
        """Authenticate before updating replay state or returning plaintext."""
        with self._lock:
            if self._receive is None:
                raise PyEzvizError("Offline P2P AEAD epoch is closed")
            if (
                not isinstance(packet, bytes)
                or not _HEADER.size + _TAG_SIZE
                < len(packet)
                <= _HEADER.size + _TAG_SIZE + _MAX_PLAINTEXT
                or self._received >= self._max_packets
            ):
                raise PyEzvizError("Invalid or over-budget offline P2P AEAD packet")
            salt, counter = _HEADER.unpack_from(packet)
            if salt != self._receive_salt:
                raise PyEzvizError("Offline P2P AEAD peer salt changed")
            behind = self._highest - counter
            if behind >= _WINDOW or (behind >= 0 and self._seen & (1 << behind)):
                raise PyEzvizError("Offline P2P AEAD replay rejected")
            header = packet[: _HEADER.size]
            try:
                plaintext = self._receive.decrypt(header, packet[_HEADER.size :], header)
            except InvalidTag:
                raise PyEzvizError("Offline P2P AEAD authentication failed") from None
            except Exception:
                self._send = self._receive = None
                raise PyEzvizError("Offline P2P AEAD open failed") from None
            if counter > self._highest:
                advance = counter - self._highest
                self._seen = 1 if advance >= _WINDOW else ((self._seen << advance) | 1) & _BITMAP
                self._highest = counter
            else:
                self._seen |= 1 << behind
            self._received += 1
            return plaintext

    def close(self) -> None:
        """Drop cipher references; no key reuse, rekey or remote close implied."""
        with self._lock:
            self._send = self._receive = None
