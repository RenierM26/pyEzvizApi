"""A single empty-response POST, either over TLS or behind a local TLS proxy."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, tzinfo
from http import HTTPStatus
from ipaddress import ip_address
import re
import ssl

from ._pictures import MAX_FORM_BYTES, AlarmPicture, PictureUpload

_POST = b"POST / HTTP/1.1"
HEADER_LIMIT = 8192
HEADER_TIMEOUT = 4.0
type Claim = Callable[[bytes], tuple[PictureUpload, str] | None]


@dataclass(frozen=True, slots=True, kw_only=True)
class AlarmPictureListener:
    """Advertise https://hostname on port 443. Without TLS, bind only to loopback.

    Use a dedicated hostname pointing at this listener or a local TLS terminator.
    The synchronous callback runs on the server loop after a matching alarm.
    """

    hostname: str
    on_picture: Callable[[AlarmPicture], None] = field(repr=False)
    host: str = "127.0.0.1"
    port: int = 8443
    ssl_context: ssl.SSLContext | None = field(default=None, repr=False)
    timezone: tzinfo = UTC

    def __post_init__(self) -> None:
        # The observed picture workers store the authority in a 128-byte field.
        if len(self.hostname) > 127 or not all(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in self.hostname.split(".")
        ):
            raise ValueError("Expected a bare upload hostname")
        address = ip_address(self.host)
        if address.is_unspecified or address.is_multicast or not 0 <= self.port <= 65535:
            raise ValueError("Expected a specific local picture listener address and port")
        if self.ssl_context is None:
            if not address.is_loopback:
                raise ValueError("A picture listener outside loopback requires TLS")
        elif self.ssl_context.protocol != ssl.PROTOCOL_TLS_SERVER:
            raise ValueError("Expected a TLS server context")
        if not callable(self.on_picture) or not isinstance(self.timezone, tzinfo):
            raise ValueError("Expected a picture callback and timezone")


def _headers(packet: bytes, hostname: str) -> tuple[bytes, int]:
    """Only HTTP/1.1 POST / with one explicit length. Never reuse the connection."""
    line, *headers = packet[:-4].split(b"\r\n")
    if line != _POST or len(packet) > HEADER_LIMIT:
        raise ValueError("Invalid picture request")
    fields: dict[bytes, bytes] = {}
    for header in headers:
        name, sep, value = header.partition(b":")
        name = name.lower()
        if (
            not sep
            or name in fields
            or not re.fullmatch(rb"[a-z0-9-]+", name)
            or not re.fullmatch(rb"[\x20-\x7e\t]*", value)
        ):
            raise ValueError("Invalid picture header")
        fields[name] = value.strip()
    host = hostname.lower().encode("ascii")
    if fields.get(b"host", b"").lower() not in (host, host + b":443") or fields.keys() & {
        b"transfer-encoding",
        b"content-encoding",
        b"expect",
        b"authorization",
        b"cookie",
    }:
        raise ValueError("Unsupported picture request")
    size = fields.get(b"content-length", b"")
    content = re.fullmatch(
        rb"multipart/form-data; *boundary=([0-9A-Za-z._-]{1,70})",
        fields.get(b"content-type", b""),
    )
    if not content or not re.fullmatch(rb"[1-9][0-9]{0,7}", size):
        raise ValueError("Expected a sized multipart form")
    return content[1], int(size)


async def receive(reader: asyncio.StreamReader, hostname: str, claim: Claim) -> HTTPStatus:
    """Check the small first part before reading a potentially large file."""
    try:
        async with asyncio.timeout(HEADER_TIMEOUT):
            boundary, size = _headers(await reader.readuntil(b"\r\n\r\n"), hostname)
            if size > MAX_FORM_BYTES:
                return HTTPStatus.REQUEST_ENTITY_TOO_LARGE
            prefix = b"--" + boundary + b'\r\nContent-Disposition: form-data; name="key"\r\n\r\n'
            remaining = size - len(prefix) - 32
            if remaining <= 0 or await reader.readexactly(len(prefix)) != prefix:
                return HTTPStatus.BAD_REQUEST
            match = claim(await reader.readexactly(32))
            if match is None:
                return HTTPStatus.FORBIDDEN
        upload, password = match
        if await upload.accept(reader, remaining, boundary, password):
            return HTTPStatus.OK
        return HTTPStatus.CONFLICT
    except (TimeoutError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        return HTTPStatus.BAD_REQUEST
