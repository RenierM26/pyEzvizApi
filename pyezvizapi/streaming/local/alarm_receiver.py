"""Bounded, passive IPv4 TCP observations; no EZVIZ framing or acknowledgments."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address
import socket
import time
from typing import Literal, Self

type EndReason = Literal["eof", "limit", "timeout", "reset"]

_MAX_BYTES = 1024 * 1024
_MAX_TIMEOUT = 300.0


@dataclass(frozen=True, slots=True)
class LanAlarmCapture:
    """Bytes from one TCP connection, not necessarily one complete alarm."""

    peer: str
    end_reason: EndReason
    payload: bytes = field(repr=False)


def _ipv4(value: str) -> IPv4Address:
    address = IPv4Address(value)
    if address.is_unspecified or address.is_multicast or int(address) == 0xFFFFFFFF:
        raise ValueError("use a specific unicast IPv4 address")
    return address


def validate_capture_timeout(timeout: float) -> None:
    """Reject invalid total timeouts before opening or waiting on a socket."""
    if isinstance(timeout, bool) or not 0 < timeout <= _MAX_TIMEOUT:
        raise ValueError(f"timeout must be positive and at most {_MAX_TIMEOUT:g} seconds")


class LanAlarmReceiver:
    """A synchronous listener for a trusted test LAN. Use as a context manager."""

    def __init__(
        self,
        *,
        bind_host: str = "127.0.0.1",
        port: int = 0,
        expected_peer: str | None = None,
        max_bytes: int = 65536,
    ) -> None:
        host = _ipv4(bind_host)
        if not host.is_loopback and expected_peer is None:
            raise ValueError("a LAN bind requires an expected_peer IPv4 address")
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("port must be an integer from 0 to 65535")
        if type(max_bytes) is not int or not 1 <= max_bytes <= _MAX_BYTES:
            raise ValueError(f"max_bytes must be an integer from 1 to {_MAX_BYTES}")
        self._bind = (str(host), port)
        self._peer = str(_ipv4(expected_peer)) if expected_peer is not None else None
        self._max_bytes = max_bytes
        self._server: socket.socket | None = None

    def __enter__(self) -> Self:
        if self._server is not None:
            raise RuntimeError("receiver is already listening")
        self._server = socket.create_server(self._bind, family=socket.AF_INET, backlog=4)
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None

    @property
    def address(self) -> tuple[str, int]:
        """Bound IPv4 and port (including the OS-assigned port when given zero)."""
        if self._server is None:
            raise RuntimeError("receiver is not listening")
        host, port = self._server.getsockname()
        return host, port

    def receive(self, *, timeout: float = 30.0) -> LanAlarmCapture:
        """Wait for one matching connection and collect a bounded stream prefix.

        One deadline covers accepting, rejecting other peers and reading. Raises
        TimeoutError if no matching peer connects. After accept, returns any
        prefix collected, including an empty prefix, with its stop reason.
        """
        server = self._server
        if server is None:
            raise RuntimeError("receiver is not listening")
        validate_capture_timeout(timeout)
        deadline = time.monotonic() + timeout
        while (remaining := deadline - time.monotonic()) > 0:
            server.settimeout(remaining)
            try:
                conn, (peer, _) = server.accept()
            except (ConnectionAbortedError, ConnectionResetError):
                # A pending connection disappeared before accept returned a peer.
                continue
            with conn:
                if self._peer is None or peer == self._peer:
                    return self._capture(conn, peer, deadline)
        raise TimeoutError("no matching connection before timeout")

    def _capture(self, conn: socket.socket, peer: str, deadline: float) -> LanAlarmCapture:
        data = bytearray()
        reason: EndReason = "timeout"
        while (remaining := deadline - time.monotonic()) > 0:
            conn.settimeout(remaining)
            try:
                chunk = conn.recv(min(16384, self._max_bytes - len(data)))
            except TimeoutError:
                break
            except (ConnectionAbortedError, ConnectionResetError):
                reason = "reset"
                break
            if not chunk:
                reason = "eof"
                break
            data.extend(chunk)
            if len(data) == self._max_bytes:
                reason = "limit"
                break
        return LanAlarmCapture(peer, reason, bytes(data))


_HUSKY_SECTION_MARKER = b"\xff\x00\x02\x3f"
_HUSKY_MANUFACTURER = b"EZVIZ"


def husky_upload_section_sizes(payload: bytes) -> tuple[int, int] | None:
    """Recognize one complete observed two-section upload; not an event classifier."""
    if len(payload) not in (267, 391, 515) or payload[4:8] != _HUSKY_SECTION_MARKER:
        return None
    first = int.from_bytes(payload[:4], "little")
    if first not in (35, 59, 83):
        return None
    second = int.from_bytes(payload[first : first + 4], "little")
    if (first, second) not in ((35, 232), (59, 332), (83, 432)) or first + second != len(payload):
        return None
    return first, second


def husky_upload_matches_serial(payload: bytes, expected_serial: str) -> bool:
    """Compare the observed serial field; a match does not authenticate the peer."""
    if not (
        isinstance(expected_serial, str)
        and len(expected_serial) == 9
        and expected_serial.isascii()
        and expected_serial.isalnum()
    ):
        raise ValueError("expected_serial must be nine ASCII letters or digits")
    sizes = husky_upload_section_sizes(payload)
    if sizes is None or sizes not in ((35, 232), (83, 432)):
        return False
    # Offsets are relative to the second section, including its length field.
    second = sizes[0]
    return payload[second + 12 : second + 17] == _HUSKY_MANUFACTURER and payload[
        second + 44 : second + 53
    ] == expected_serial.encode("ascii")


def husky_channel_one_motion_records(payload: bytes) -> int | None:
    """Count native-confirmed channel-1 motion records, not distinct incidents.

    Return None for unknown shapes, mixed records, or other alarm signatures.
    No event time, start/end state, sender identity or delivery ID is inferred.
    """
    sizes = husky_upload_section_sizes(payload)
    if sizes not in ((35, 232), (83, 432)):
        return None
    first, _ = sizes
    count = (first - 11) // 24
    if payload[first + 12 : first + 17] != _HUSKY_MANUFACTURER:
        return None
    # Match both complete repeated blocks, not isolated bytes or the TCP size.
    # These signatures were qualified together against the native alarm listener.
    short = b"\x03" + bytes(15) + b"\x02" + bytes(7)
    long = b"\x00\x00\x00\x03" + bytes(64) + b"\x01" + bytes(31)
    if payload[11:first] != short * count or payload[first + 132 :] != long * count:
        return None
    return count
