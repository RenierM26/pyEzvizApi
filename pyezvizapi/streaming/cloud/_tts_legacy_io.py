"""Opt-in legacy relay envelope adapter. No TLS or camera-authentication claims.

One exclusive owner; bounded raw reads; no clear-record fallback. The native
MAC is weak even when it verifies. Never use this adapter for P2P/DTLS.
"""

from __future__ import annotations

from dataclasses import dataclass
import selectors
import socket
from threading import Event
import time

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import TtsStartReply
from pyezvizapi.streaming.cloud._tts_demux import _HEADER
from pyezvizapi.streaming.cloud._tts_protection import MAX_BODY, TtsLegacyProtection
from pyezvizapi.streaming.cloud._tts_session import TtsSessionCancelled
from pyezvizapi.streaming.cloud._tts_tls_io import _linger_disabled


def _remaining(deadline: float, cancelled: Event) -> float:
    if cancelled.is_set():
        raise TtsSessionCancelled("Legacy relay Talk cancelled")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Legacy relay Talk deadline elapsed")
    return remaining


@dataclass(frozen=True, slots=True)
class TtsStartResponseHeader:
    """Numeric first reply only; untrusted peer data, not authenticated status."""

    kind: int
    selector: int
    status: int
    body_length: int


class LegacyTtsIO:
    """Translate native envelopes for the session engine, under its owner lock.

    Adopts the connected socket, including constructor failure. Every I/O
    failure closes locally and discards the key references. Header/status
    interpretation is protocol compatibility, not authenticated peer evidence.
    The decoded buffer holds at most one record. Wire budgets include headers,
    envelopes and START, not merely the smaller decoded bodies.
    """

    def __init__(
        self,
        tcp: socket.socket,
        protection: TtsLegacyProtection,
        *,
        max_records: int,
        max_wire_bytes: int,
    ) -> None:
        self._tcp: socket.socket | None = tcp
        self._protection = protection
        self._buffer = bytearray()
        self._started = False
        self._accepted = False
        self._records_left = max_records
        self._bytes_left = max_wire_bytes
        self._close_failed = False
        self._start_response_header: TtsStartResponseHeader | None = None
        try:
            if type(max_records) is not int or max_records < 1:
                raise ValueError("Positive relay record budget required")
            if type(max_wire_bytes) is not int or max_wire_bytes < _HEADER.size:
                raise ValueError("Positive relay wire budget required")
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _linger_disabled())
            tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            tcp.setblocking(False)
        except BaseException:
            self.close(time.monotonic())
            raise

    @property
    def start_response_header(self) -> TtsStartResponseHeader | None:
        """Preserve the first complete header through cleanup, never its body."""
        return self._start_response_header

    @property
    def device_negotiation_missing(self) -> bool:
        """Retain only the fixed startup diagnostic after dropping key references."""
        return self._protection.device_negotiation_missing

    def _socket(self) -> socket.socket:
        if self._tcp is None:
            raise PyEzvizError("Legacy relay Talk transport is closed")
        return self._tcp

    def _wait(self, event: int, deadline: float, cancelled: Event) -> None:
        with selectors.DefaultSelector() as selector:
            selector.register(self._socket(), event)
            while True:
                ready = selector.select(min(0.05, _remaining(deadline, cancelled)))
                _remaining(deadline, cancelled)
                if ready:
                    return

    def _read_exact(self, size: int, deadline: float, cancelled: Event) -> bytes:
        result = bytearray()
        while len(result) < size:
            _remaining(deadline, cancelled)
            try:
                chunk = self._socket().recv(size - len(result))
            except BlockingIOError:
                self._wait(selectors.EVENT_READ, deadline, cancelled)
                continue
            if not chunk:
                raise PyEzvizError("Legacy relay Talk ended before the next complete record")
            result.extend(chunk)
        _remaining(deadline, cancelled)
        return bytes(result)

    def _decode_record(self, deadline: float, cancelled: Event) -> bytes:
        if not self._started or self._records_left <= 0 or self._bytes_left < _HEADER.size:
            raise PyEzvizError("Legacy relay Talk state or receive budget exhausted")
        header = self._read_exact(_HEADER.size, deadline, cancelled)
        self._bytes_left -= _HEADER.size
        kind, selector, status, size = _HEADER.unpack(header)
        if self._start_response_header is None:
            self._start_response_header = TtsStartResponseHeader(kind, selector, status, size)
        limit = MAX_BODY + 43 if not self._accepted else 0x2C00
        if not 1 <= size <= min(limit, self._bytes_left):
            raise PyEzvizError("Invalid legacy relay Talk record length")
        if not self._accepted:
            if (kind, selector, status) != (6, 1, 0):
                raise PyEzvizError("Legacy relay Talk START rejected or downgraded")
        elif not (
            (kind == 7 and selector != 3)
            or kind == 8
            or (kind == 6 and selector == 2)
            or (kind == 9 and selector == 5)
        ):
            raise PyEzvizError("Unexpected or downgraded legacy relay Talk record")
        body = self._read_exact(size, deadline, cancelled)
        self._bytes_left -= size
        self._records_left -= 1
        if not self._accepted:
            plain = self._protection.accept_start(TtsStartReply(kind, selector, status, body))
            self._accepted = True
            kind = 2
        elif kind == 7:
            plain = self._protection.decode_device_data(body)
            kind = 3
        else:
            plain = self._protection.decode_command_data(body)
            kind = 4 if kind == 8 else 2
        return _HEADER.pack(kind, selector, status, len(plain)) + plain

    def recv(self, size: int, deadline: float, cancelled: Event) -> bytes:
        """Return decoded protocol bytes, never label them verified TLS."""
        try:
            _remaining(deadline, cancelled)
            if type(size) is not int or size <= 0:
                raise ValueError("Positive relay read size required")
            if not self._buffer:
                self._buffer.extend(self._decode_record(deadline, cancelled))
            result = bytes(self._buffer[:size])
            del self._buffer[:size]
            _remaining(deadline, cancelled)
            return result
        except BaseException:
            self.close(time.monotonic())
            raise

    def sendall(self, data: bytes, deadline: float, cancelled: Event) -> None:
        """Wrap one complete control/audio record; never retry as plaintext."""
        try:
            _remaining(deadline, cancelled)
            if len(data) < _HEADER.size:
                raise PyEzvizError("Invalid relay Talk outbound frame")
            kind, selector, status, size = _HEADER.unpack_from(data)
            body = data[_HEADER.size :]
            if status != 0 or size != len(body):
                raise PyEzvizError("Invalid relay Talk outbound length")
            if not self._started and (kind, selector) == (1, 4):
                body = self._protection.start_request(body)
                self._started = True
                kind = 5
            elif self._accepted and (kind, selector) == (1, 2):
                body = self._protection.encode_command_data(body)
                kind = 5
            elif self._accepted and (kind, selector) == (3, 0x4100):
                body = self._protection.encode_device_data(body)
                kind = 7
            else:
                raise PyEzvizError("Invalid relay Talk outbound transition")
            wire = _HEADER.pack(kind, selector, 0, len(body)) + body
            offset = 0
            while offset < len(wire):
                _remaining(deadline, cancelled)
                try:
                    sent = self._socket().send(wire[offset:])
                except BlockingIOError:
                    self._wait(selectors.EVENT_WRITE, deadline, cancelled)
                    continue
                if not sent:
                    raise PyEzvizError("Legacy relay Talk write ended early")
                offset += sent
            _remaining(deadline, cancelled)
        except BaseException:
            self.close(time.monotonic())
            raise

    def close(self, deadline: float) -> None:
        """Local release only; even an expired deadline must drop owned resources."""
        del deadline
        tcp, self._tcp = self._tcp, None
        self._buffer.clear()
        self._protection.close()
        if tcp is not None:
            try:
                tcp.close()
            except BaseException:
                self._close_failed = True
                raise
        if self._close_failed:
            raise PyEzvizError("Legacy relay Talk local close remains unconfirmed")
