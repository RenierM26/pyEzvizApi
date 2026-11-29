"""Bounded post-start ordinary Talk demux; no transport or crypto.

Create one owner after the synchronous start reader relinquishes the stream.
TLS mode requires caller-established verified TLS. ECDH-envelope mode returns
opaque envelopes for separate command/device processing. Legacy mode accepts
only an upstream legacy adapter\'s decoded records, without authentication
claims. This parser never decrypts or establishes remote STOP completion.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import struct
from threading import Lock
from typing import Literal

from pyezvizapi.exceptions import PyEzvizError

_HEADER = struct.Struct("!IIII")
_MAX_BODY = 0x2C00
TtsReceiveMode = Literal["tls_plain", "device_ecdh_envelopes", "legacy_compatibility"]
TtsRecordEvent = Literal[
    "audio",
    "notification",
    "stop_response",
    "microphone_response",
    "device_envelope",
    "command_envelope",
]


@dataclass(frozen=True)
class TtsReceivedRecord:
    """One complete outer record; sequence is local, not a peer sequence ID."""

    sequence: int
    mode: TtsReceiveMode
    event: TtsRecordEvent
    kind: int
    selector: int
    status: int
    body: bytes = field(repr=False)


def _classify(mode: TtsReceiveMode, kind: int, selector: int, size: int) -> TtsRecordEvent:
    if size > _MAX_BODY:
        raise PyEzvizError("Ordinary Talk record exceeds the receive body limit")
    if mode == "device_ecdh_envelopes":
        # Device media and command envelopes need DIFFERENT verification owners.
        # Their visible headers are not authenticated dispatch instructions.
        if not size:
            raise PyEzvizError("Empty ordinary Talk protected envelope")
        if kind == 7 and selector != 3:
            return "device_envelope"
        if kind == 8 or (kind == 6 and selector == 2) or (kind == 9 and selector == 5):
            return "command_envelope"
        raise PyEzvizError("Unexpected or downgraded ordinary Talk protected record")
    if kind == 3 and selector != 3:
        if not size:
            raise PyEzvizError("Empty ordinary Talk audio record")
        return "audio"
    return _classify_plain_control(kind, selector, size, legacy=mode == "legacy_compatibility")


def _classify_plain_control(
    kind: int, selector: int, size: int, *, legacy: bool = False
) -> TtsRecordEvent:
    if kind not in {2, 4}:
        raise PyEzvizError("Unexpected or wrapped ordinary Talk TLS record")
    if kind == 4 or selector == 3:
        event: TtsRecordEvent = "notification"
    elif selector == 2:
        event = "stop_response"
    elif selector == 5:
        event = "microphone_response"
    else:
        raise PyEzvizError("Unexpected post-start ordinary Talk control selector")
    if event != "microphone_response" and size and not legacy:
        raise PyEzvizError("Nonempty terminal ordinary Talk control record")
    return event


class TtsRecordDemux:
    """Single-reader, finite post-start record owner for injected input.

    The caller chooses a fixed protection profile and explicit record/wire-byte
    budgets, bounds each recv call in time, and never reads the same stream
    elsewhere. This lock rejects overlapping/reentrant calls on this owner; it
    cannot prevent external readers. No start negotiation or security proof is
    inferred from construction or the profile name.

    device_ecdh_envelopes requires BOTH device-media and command-envelope
    processing downstream. It rejects clear records, including plain controls,
    and returns ciphertext only. Neither a protected-looking header nor status
    zero is authenticated success. legacy_compatibility preserves a distinct
    label on decoded records; it must not be mistaken for verified TLS.
    """

    def __init__(
        self,
        recv: Callable[[int], bytes],
        *,
        mode: TtsReceiveMode,
        max_records: int,
        max_wire_bytes: int,
    ) -> None:
        if mode not in {"tls_plain", "device_ecdh_envelopes", "legacy_compatibility"}:
            raise ValueError("Explicit ordinary Talk receive protection profile required")
        if type(max_records) is not int or max_records < 1:
            raise ValueError("Positive ordinary Talk record budget required")
        if type(max_wire_bytes) is not int or max_wire_bytes < _HEADER.size:
            raise ValueError("Ordinary Talk byte budget must cover a header")
        self._recv = recv
        self._mode: TtsReceiveMode = mode
        self._records_left = max_records
        self._bytes_left = max_wire_bytes
        self._sequence = 0
        self._closed = False
        self._reading = Lock()

    def _read_exact(self, size: int, *, allow_eof: bool = False) -> bytes | None:
        data = bytearray()
        while len(data) < size:
            remaining = size - len(data)
            chunk = self._recv(remaining)
            if not chunk:
                if allow_eof and not data:
                    return None
                raise PyEzvizError("Truncated ordinary Talk record")
            if len(chunk) > remaining:
                raise PyEzvizError("Ordinary Talk reader exceeded the requested size")
            data.extend(chunk)
        return bytes(data)

    def read_next(self) -> TtsReceivedRecord | None:
        """Read exactly one record, without read-ahead, callbacks or fallback.

        None is clean between-record EOF only. EOF, a plain terminal record,
        exhaustion or any read/parsing failure permanently ends this owner.
        Exceptions propagate; no retry/resynchronization is attempted. A plain
        STOP result retains uninterpreted status and is never an acknowledgement.
        """
        if not self._reading.acquire(blocking=False):
            raise PyEzvizError("Ordinary Talk receive owner already reading")
        try:
            if self._closed:
                raise PyEzvizError("Ordinary Talk receive owner is closed")
            if self._records_left == 0 or self._bytes_left < _HEADER.size:
                raise PyEzvizError("Ordinary Talk receive budget exhausted")
            header = self._read_exact(_HEADER.size, allow_eof=True)
            if header is None:
                self._closed = True
                return None
            self._bytes_left -= _HEADER.size
            kind, selector, status, size = _HEADER.unpack(header)
            event = _classify(self._mode, kind, selector, size)
            if size > self._bytes_left:
                raise PyEzvizError("Ordinary Talk receive byte budget exhausted")
            body = self._read_exact(size)
            assert body is not None
            self._bytes_left -= size
            self._records_left -= 1
            record = TtsReceivedRecord(
                self._sequence, self._mode, event, kind, selector, status, body
            )
            self._sequence += 1
            if event in {"notification", "stop_response"}:
                self._closed = True
            return record
        except BaseException:
            self._closed = True
            raise
        finally:
            self._reading.release()
