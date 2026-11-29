"""Private, offline ordinary Talk control-reply framing; not a teardown API.

Only the plain control subset shared by inspected native TCP/TLS workers is
accepted. Wrapped controls and audio require different processing. Receiving a
stop-shaped header does not establish camera cleanup or media drain.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import struct
from typing import Literal

from pyezvizapi.exceptions import PyEzvizError

_HEADER = struct.Struct("!IIII")
_MAX_CONTROL_BODY = 0x2C00
_PLAIN_RESPONSE = 2
_PLAIN_NOTIFICATION = 4
_STOP = 2
_NOTIFICATION = 3
_MICROPHONE = 5


@dataclass(frozen=True)
class TtsControlReply:
    """A complete plain control record, with uninterpreted native status."""

    event: Literal["stop_response", "notification", "microphone_response"]
    kind: int
    selector: int
    status: int
    body: bytes = field(repr=False)


def _read_exact(
    recv: Callable[[int], bytes], size: int, *, allow_eof: bool = False
) -> bytes | None:
    data = bytearray()
    while len(data) < size:
        remaining = size - len(data)
        chunk = recv(remaining)
        if not chunk:
            if allow_eof and not data:
                return None
            raise PyEzvizError("Truncated ordinary Talk control reply")
        if len(chunk) > remaining:
            raise PyEzvizError("Ordinary Talk reader exceeded the requested size")
        data.extend(chunk)
    return bytes(data)


def read_tts_control_reply(recv: Callable[[int], bytes]) -> TtsControlReply | None:
    """Read one bounded plain control reply from a caller-time-bounded reader.

    Native STOP and notification branches exit on the header without consuming
    a declared body or validating status. This helper deliberately refuses
    nonempty terminal records rather than leaving ambiguous trailing bytes.
    It never treats EOF, status zero, or a matching STOP as proof of remote
    cleanup. It does not correlate requests, wait for STOP, or consume media.
    Malformed/unsupported headers are terminal; do not resynchronize afterward.
    """

    header = _read_exact(recv, _HEADER.size, allow_eof=True)
    if header is None:
        return None
    kind, selector, status, size = _HEADER.unpack(header)
    if kind not in {_PLAIN_RESPONSE, _PLAIN_NOTIFICATION}:
        raise PyEzvizError("Unsupported ordinary Talk control reply kind")
    event: Literal["stop_response", "notification", "microphone_response"]
    # Notifications precede STOP in both native dispatchers.
    if kind == _PLAIN_NOTIFICATION or selector == _NOTIFICATION:
        event = "notification"
    elif selector == _STOP:
        event = "stop_response"
    elif selector == _MICROPHONE:
        event = "microphone_response"
    else:
        raise PyEzvizError("Unsupported ordinary Talk control reply selector")
    if size > _MAX_CONTROL_BODY:
        raise PyEzvizError("Ordinary Talk control reply exceeds the SDK size limit")
    if event != "microphone_response" and size:
        raise PyEzvizError("Nonempty terminal ordinary Talk control reply is unsupported")
    body = _read_exact(recv, size)
    assert body is not None
    return TtsControlReply(event, kind, selector, status, body)
