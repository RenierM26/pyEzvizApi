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

from pyezvizapi.devices.camera_events import CameraEventType, validate_event_types

from ._pictures import MAX_FORM_BYTES, AlarmPicture, PictureUpload
from ._upload_http import multipart_headers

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
    event_types: frozenset[CameraEventType] = frozenset({"motion"})

    def __post_init__(self) -> None:
        validate_event_types(self.event_types)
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


async def receive(reader: asyncio.StreamReader, hostname: str, claim: Claim) -> HTTPStatus:
    """Check the small first part before reading a potentially large file."""
    try:
        async with asyncio.timeout(HEADER_TIMEOUT):
            boundary, size = multipart_headers(await reader.readuntil(b"\r\n\r\n"), hostname)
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
