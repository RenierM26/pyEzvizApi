"""Inner STS records for cloud QoS/BAV Talk.

This handles the ordinary start/join/stop record family and single-AU AAC
RTP, not VTM bootstrap, codec negotiation, SRTP or the outer BAV transport.
These helpers do not authenticate, encrypt or send anything.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from struct import Struct
from typing import Self

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.media.rtp import parse_rtp_packet

_STS_PREFIX = b"\x24\x01\x00\x00"
_STS_HEADER = Struct("!4sHHI")
_STS_ATTRIBUTE = Struct("!BH")
_MAX_STS_BODY = 0xFFFF
_RTP = Struct("!BBHII")
_AU = Struct("!HH")
_EXTENSION_ID = 0xBEDE
_EXTENSION_PADDING = b"\x00\x00"
_EXTENSION_HEAD = b"\xbe\xde\x00\x01\x20"
_MAX_AU = 0x1FFF
_MAX_PACKET = _RTP.size + 8 + _AU.size + _MAX_AU
_RTP_V2 = 0x80
_RTP_V2_EXTENSION = 0x90


class BavStsError(PyEzvizError):
    """A control record is outside the supported QoS/BAV Talk subset."""


class BavStsCommand(IntEnum):
    """Ordinary BAV handshake and teardown commands."""

    START = 1
    START_REPLY = 2
    JOIN = 3
    JOIN_REPLY = 4
    STOP = 5
    STOP_REPLY = 6


def _check_uint(value: int, bits: int) -> None:
    """Validate an unsigned protocol field before serializing it."""

    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < (1 << bits):
        raise ValueError(f"Expected an unsigned {bits}-bit BAV field")


def _command(value: int) -> BavStsCommand:
    try:
        return BavStsCommand(value)
    except ValueError:
        raise BavStsError("Unsupported QoS/BAV control command") from None


@dataclass(frozen=True, slots=True)
class BavStsFrame:
    """One plain inner control record, preserving TLV order and duplicates."""

    command: BavStsCommand
    word: int
    fields: tuple[tuple[int, bytes], ...] = field(repr=False)

    def encode(self) -> bytes:
        """Serialize the observed ordinary STS layout, omitting empty values."""

        command = _command(self.command)
        _check_uint(self.word, 32)
        body = bytearray()
        for kind, value in self.fields:
            _check_uint(kind, 8)
            if not isinstance(value, bytes):
                raise ValueError("BAV attribute values must be bytes")
            if not value:
                continue
            if len(body) + _STS_ATTRIBUTE.size + len(value) > _MAX_STS_BODY:
                raise BavStsError("BAV control body exceeds the wire length")
            body.extend(_STS_ATTRIBUTE.pack(kind, len(value)))
            body.extend(value)
        return _STS_HEADER.pack(_STS_PREFIX, command, len(body), self.word) + body

    def require_one(self, kind: int, *, size: int | None = None) -> bytes:
        """Require exactly one TLV when a later handshake step needs it."""

        values = [value for field_kind, value in self.fields if field_kind == kind]
        if len(values) != 1 or not values[0] or (size is not None and len(values[0]) != size):
            raise BavStsError("Missing, duplicate or wrong-sized BAV control attribute")
        return values[0]


def _parse_attributes(body: bytearray) -> tuple[tuple[int, bytes], ...]:
    fields = []
    offset = 0
    while offset < len(body):
        if len(body) - offset < _STS_ATTRIBUTE.size:
            raise BavStsError("Truncated BAV control attribute header")
        kind, width = _STS_ATTRIBUTE.unpack_from(body, offset)
        offset += _STS_ATTRIBUTE.size
        if not 1 <= width <= len(body) - offset:
            raise BavStsError("Invalid BAV control attribute length")
        fields.append((kind, bytes(body[offset : offset + width])))
        offset += width
    return tuple(fields)


class BavStsReader:
    """Read fragmented or coalesced STS records, holding at most one partial record."""

    def __init__(self, *, max_body: int = _MAX_STS_BODY) -> None:
        _check_uint(max_body, 16)
        self._max_body = max_body
        self._header = bytearray()
        self._body = bytearray()
        self._pending: tuple[BavStsCommand, int, int] | None = None
        self._closed = False

    def _read_header(self) -> None:
        prefix, command, size, word = _STS_HEADER.unpack(self._header)
        if prefix != _STS_PREFIX:
            raise BavStsError("Unsupported QoS/BAV control header")
        if size > self._max_body:
            raise BavStsError("BAV control body exceeds reader limit")
        self._pending = _command(command), size, word
        self._header.clear()

    def _close(self) -> None:
        self._closed = True
        self._header.clear()
        self._body.clear()
        self._pending = None

    def feed(self, chunk: bytes) -> list[BavStsFrame]:
        """Decode supported records. A malformed record closes the reader."""

        if self._closed:
            raise BavStsError("BAV control reader is closed")
        frames = []
        data = memoryview(chunk)
        offset = 0
        try:
            while offset < len(data):
                if self._pending is None:
                    count = min(_STS_HEADER.size - len(self._header), len(data) - offset)
                    self._header.extend(data[offset : offset + count])
                    offset += count
                    if len(self._header) < _STS_HEADER.size:
                        break
                    self._read_header()
                assert self._pending is not None
                command, size, word = self._pending
                count = min(size - len(self._body), len(data) - offset)
                self._body.extend(data[offset : offset + count])
                offset += count
                if len(self._body) == size:
                    frames.append(BavStsFrame(command, word, _parse_attributes(self._body)))
                    self._body.clear()
                    self._pending = None
        except BavStsError:
            self._close()
            raise
        return frames

    def finish(self) -> None:
        """Close and check that EOF occurred exactly on a record boundary."""

        if self._closed:
            raise BavStsError("BAV control reader is closed")
        truncated = bool(self._header) or self._pending is not None
        self._close()
        if truncated:
            raise BavStsError("Incomplete BAV control record at end of stream")


@dataclass(frozen=True, slots=True)
class BavAacRtp:
    """One already-encoded AAC access unit with caller-selected RTP metadata."""

    payload_type: int
    marker: bool
    sequence: int
    timestamp: int
    ssrc: int
    au: bytes = field(repr=False)
    extension: int | None = None

    def encode(self) -> bytes:
        """Write the observed RFC 3640 single-AU profile without ADTS."""

        _check_uint(self.payload_type, 7)
        _check_uint(self.sequence, 16)
        _check_uint(self.timestamp, 32)
        _check_uint(self.ssrc, 32)
        if not isinstance(self.marker, bool):
            raise ValueError("BAV RTP marker must be a bool")
        if not isinstance(self.au, bytes) or not 1 <= len(self.au) <= _MAX_AU:
            raise ValueError("BAV AAC access unit exceeds the supported RTP size")
        extension = b""
        if self.extension is not None:
            _check_uint(self.extension, 8)
            extension = _EXTENSION_HEAD + bytes((self.extension, 0, 0))
        return (
            _RTP.pack(
                _RTP_V2_EXTENSION if extension else _RTP_V2,
                int(self.marker) << 7 | self.payload_type,
                self.sequence,
                self.timestamp,
                self.ssrc,
            )
            + extension
            + _AU.pack(16, len(self.au) << 3)
            + self.au
        )

    @classmethod
    def decode(cls, packet: bytes, *, payload_type: int) -> Self:
        """Read a decrypted inner RTP packet of the negotiated payload type."""

        _check_uint(payload_type, 7)
        if not _RTP.size + _AU.size + 1 <= len(packet) <= _MAX_PACKET:
            raise PyEzvizError("BAV AAC RTP packet outside supported size")
        if packet[0] not in (_RTP_V2, _RTP_V2_EXTENSION):
            raise PyEzvizError("Unsupported BAV AAC RTP header")
        header = parse_rtp_packet(packet)
        if header.payload_type != payload_type:
            raise PyEzvizError("Unexpected BAV AAC RTP payload type")

        extension = None
        if header.extension_profile is not None:
            data = header.extension_data
            if (
                header.extension_profile != _EXTENSION_ID
                or len(data) != 4
                or data[0] != 0x20
                or data[2:] != _EXTENSION_PADDING
            ):
                raise PyEzvizError("Unsupported BAV AAC RTP extension")
            extension = data[1]
        if len(header.payload) <= _AU.size:
            raise PyEzvizError("Missing BAV AAC access unit")
        bit_count, descriptor = _AU.unpack_from(header.payload)
        au = header.payload[_AU.size :]
        if bit_count != 16 or len(au) > _MAX_AU or descriptor != len(au) << 3:
            raise PyEzvizError("Unsupported BAV AAC access-unit header")
        return cls(
            header.payload_type,
            header.marker,
            header.sequence,
            header.timestamp,
            header.ssrc,
            au,
            extension,
        )
