"""Shared strict HTTP request framing for picture and native media uploads."""

from __future__ import annotations

import re

_POST = b"POST / HTTP/1.1"
HEADER_LIMIT = 8192


class HeaderRefusal(ValueError):
    """A fixed check identifier, never an HTTP field or its value."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def multipart_headers(packet: bytes, authority: str) -> tuple[bytes, int]:
    """Parse one HTTP/1.1 POST /; leave body limits and connection reuse to the listener."""
    line, *headers = packet[:-4].split(b"\r\n")
    if line != _POST or len(packet) > HEADER_LIMIT:
        code = "http_header_limit" if len(packet) > HEADER_LIMIT else "http_request"
        raise HeaderRefusal(code, "Invalid upload request")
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
            raise HeaderRefusal("http_header", "Invalid upload header")
        fields[name] = value.strip()
    # A bare HTTPS name can include its default port. An explicitly
    # advertised port must match exactly, including an explicit :443.
    host = fields.get(b"host", b"").lower()
    expected = authority.lower().encode("ascii")
    if host != expected and (":" in authority or host != expected + b":443"):
        raise HeaderRefusal("http_host", "Unexpected upload authority")
    if fields.keys() & {
        b"transfer-encoding",
        b"content-encoding",
        b"expect",
        b"authorization",
        b"cookie",
    }:
        raise HeaderRefusal("http_unsupported", "Unsupported upload request")
    size = fields.get(b"content-length", b"")
    content = re.fullmatch(
        rb"multipart/form-data; *boundary=([0-9A-Za-z._-]{1,70})",
        fields.get(b"content-type", b""),
    )
    if not content or not re.fullmatch(rb"[1-9][0-9]{0,7}", size):
        raise HeaderRefusal("http_multipart", "Expected a sized multipart form")
    return content[1], int(size)
