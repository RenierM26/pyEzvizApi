"""Wire codecs for EZVIZ Android 7.4.1's legacy V2 Talk.

TCP carries V2 signaling and a separate encoded-audio record kind. UDP
uses a different envelope with RTP. These codecs do not authenticate a
peer, open sockets, negotiate a route, or perform audio I/O.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import IntEnum
from ipaddress import IPv4Address
import re
from struct import Struct
import xml.etree.ElementTree as ET

from pyezvizapi.exceptions import PyEzvizError

_HEADER = Struct("!BBHHH")
_MAGIC = 0x24
_CONTROL = 0
_TCP_AUDIO = 2
_MAX_BODY = 4096
_U32_MAX = (1 << 32) - 1
_I32_MAX = (1 << 31) - 1
_I32_NEGATIVE_MIN = (1 << 64) - (1 << 31)
_DECIMAL_U32 = re.compile(r"[0-9]{1,10}", re.ASCII)
_UNSUPPORTED_XML = (b"<!", b"\0")

_V2_UDP_ROUTE_BYTES = 3
_V2_UDP_PREFIX_SIZE = _V2_UDP_ROUTE_BYTES + 1
_V2_UDP_PRIMARY_RTP = 1
_V2_UDP_RTP = Struct("!BBHII")
_V2_UDP_RTP_VERSION = 0x80
_V2_UDP_RTP_MARKER = 0x80
_V2_UDP_RTP_LENGTH = Struct("<I")
_V2_UDP_BODY_OFFSET = _V2_UDP_PREFIX_SIZE + _V2_UDP_RTP.size + _V2_UDP_RTP_LENGTH.size
_V2_UDP_MAX_AUDIO = 0x568  # Retained ARMv7 transmit limit.
_V2_UDP_BINDING = 0
_V2_UDP_TRANSPORT = 2
_V2_UDP_ADDRESS_TYPES = frozenset({1, 3})
_V2_UDP_STUN = Struct("!HHI12s")
_V2_UDP_STUN_ATTR = Struct("!HH")
_V2_UDP_STUN_ADDRESS = Struct("!BBHI")
_V2_UDP_BIND_REQUEST = 0x0001
_V2_UDP_BIND_SUCCESS = 0x0101
_V2_UDP_STUN_COOKIE = 0x2112A442
_V2_UDP_STUN_TRANSACTION = b"okxjj34567ed"  # Fixed by the reference writer, not a nonce.
_V2_UDP_STUN_ROUTE_LABEL = 0x8022
_V2_UDP_STUN_MAPPED_ADDRESS = 0x0020
_V2_UDP_MAX_LABEL = 128
_V2_UDP_MAX_ROUTE = (1 << 24) - 1


class V2TalkError(PyEzvizError):
    """A legacy V2 Talk record is malformed or outside the supported subset."""


class V2Control(IntEnum):
    """Verified client and server signal selectors, independent of ordinary TTS."""

    STOP = 0x194
    STOP_REPLY = 0x195
    KEEPALIVE = 0x196
    KEEPALIVE_REPLY = 0x197
    START = 0x1F4
    START_REPLY = 0x1F5
    PROVISIONAL_REPLY = 0x1F6
    START_ACK = 0x1F7


def _check_uint(value: int, bits: int) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 1 << bits:
        raise ValueError(f"Expected an unsigned {bits}-bit V2 Talk field")


def _check_header(kind: int, size: int, selector: int) -> None:
    if not 1 <= size <= _MAX_BODY:
        raise V2TalkError("Invalid V2 Talk body size")
    if kind == _CONTROL:
        try:
            V2Control(selector)
        except ValueError:
            raise V2TalkError("Unsupported V2 Talk command") from None
    elif kind != _TCP_AUDIO:
        raise V2TalkError("Unsupported V2 Talk channel")


@dataclass(frozen=True, slots=True)
class V2TalkFrame:
    """One signal or opaque encoded-audio record in the V2 TCP envelope."""

    kind: int
    sequence: int
    selector: int
    body: bytes = field(repr=False)

    def encode(self) -> bytes:
        """Return the record before any enclosing transport protection."""

        _check_uint(self.kind, 8)
        _check_uint(self.sequence, 16)
        _check_uint(self.selector, 16)
        if not isinstance(self.body, bytes):
            raise ValueError("V2 Talk body must be bytes")
        _check_header(self.kind, len(self.body), self.selector)
        return (
            _HEADER.pack(_MAGIC, self.kind, len(self.body), self.sequence, self.selector)
            + self.body
        )


@dataclass(frozen=True, slots=True)
class V2TcpAudio:
    """A V2 TCP media record: one encoded frame and a 16-bit audio selector.

    Unlike UDP audio, the TCP record has no RTP header or timestamp. Check
    the selector from the accepted media description before delivering it;
    matching that selector does not authenticate the sender.
    """

    sequence: int
    selector: int
    payload: bytes = field(repr=False)

    def encode(self) -> bytes:
        """Wrap one opaque encoded frame for an independently selected TCP path."""

        return V2TalkFrame(_TCP_AUDIO, self.sequence, self.selector, self.payload).encode()

    @classmethod
    def from_frame(cls, frame: V2TalkFrame, *, expected_selector: int) -> V2TcpAudio:
        """Accept audio only for this session's expected V2 TCP selector."""

        _check_uint(expected_selector, 16)
        if frame.kind != _TCP_AUDIO:
            raise V2TalkError("Expected a V2 TCP audio record")
        _check_uint(frame.selector, 16)
        if frame.selector != expected_selector:
            raise V2TalkError("V2 TCP audio did not match the expected selector")
        _check_uint(frame.sequence, 16)
        if not isinstance(frame.body, bytes):
            raise V2TalkError("Invalid V2 TCP audio body")
        _check_header(frame.kind, len(frame.body), frame.selector)
        return cls(frame.sequence, expected_selector, frame.body)


@dataclass(frozen=True, slots=True)
class V2UdpAudio:
    """Primary legacy V2 UDP record with a fixed RTP header and opaque audio.

    The supplied route ID and payload type are consistency checks, not peer
    authentication. Use only within an independently verified media session.
    This subset does not handle NAT, RTCP, redundancy, FEC, or codec conversion.
    """

    payload_type: int
    sequence: int
    timestamp: int
    ssrc: int
    payload: bytes = field(repr=False)
    marker: bool = True

    def encode(self, *, route_id: int) -> bytes:
        """Build one datagram for the supplied 24-bit route ID without sending it."""

        _check_uint(route_id, 24)
        _check_uint(self.payload_type, 7)
        _check_uint(self.sequence, 16)
        _check_uint(self.timestamp, 32)
        _check_uint(self.ssrc, 32)
        if not isinstance(self.marker, bool):
            raise ValueError("V2 UDP RTP marker must be bool")
        if not isinstance(self.payload, bytes) or not 1 <= len(self.payload) <= _V2_UDP_MAX_AUDIO:
            raise V2TalkError("Invalid V2 UDP audio size")
        return b"".join(
            (
                route_id.to_bytes(_V2_UDP_ROUTE_BYTES, "big"),
                bytes((_V2_UDP_PRIMARY_RTP,)),
                _V2_UDP_RTP.pack(
                    _V2_UDP_RTP_VERSION,
                    self.payload_type | (_V2_UDP_RTP_MARKER if self.marker else 0),
                    self.sequence,
                    self.timestamp,
                    self.ssrc,
                ),
                # The length covers RTP + this word + audio, excluding the route prefix.
                _V2_UDP_RTP_LENGTH.pack(
                    _V2_UDP_RTP.size + _V2_UDP_RTP_LENGTH.size + len(self.payload)
                ),
                self.payload,
            )
        )

    @classmethod
    def decode(cls, datagram: bytes, *, route_id: int, payload_type: int) -> V2UdpAudio:
        """Parse only the primary app-shaped subset for the expected route and codec selector."""

        _check_uint(route_id, 24)
        _check_uint(payload_type, 7)
        if (
            not isinstance(datagram, bytes)
            or not _V2_UDP_BODY_OFFSET < len(datagram) <= _V2_UDP_BODY_OFFSET + _V2_UDP_MAX_AUDIO
        ):
            raise V2TalkError("Invalid V2 UDP audio size")
        if datagram[_V2_UDP_ROUTE_BYTES] != _V2_UDP_PRIMARY_RTP:
            raise V2TalkError("Unsupported V2 UDP channel")
        if int.from_bytes(datagram[:_V2_UDP_ROUTE_BYTES], "big") != route_id:
            raise V2TalkError("V2 UDP audio did not match the expected route")
        flags, marker_type, sequence, timestamp, ssrc = _V2_UDP_RTP.unpack_from(
            datagram, _V2_UDP_PREFIX_SIZE
        )
        if flags != _V2_UDP_RTP_VERSION:
            raise V2TalkError("Unsupported V2 UDP RTP header")
        if marker_type & 0x7F != payload_type:
            raise V2TalkError("V2 UDP audio did not match the expected RTP payload type")
        (size,) = _V2_UDP_RTP_LENGTH.unpack_from(
            datagram, _V2_UDP_BODY_OFFSET - _V2_UDP_RTP_LENGTH.size
        )
        if size != len(datagram) - _V2_UDP_PREFIX_SIZE:
            raise V2TalkError("Invalid V2 UDP RTP length")
        return cls(
            payload_type,
            sequence,
            timestamp,
            ssrc,
            datagram[_V2_UDP_BODY_OFFSET:],
            marker=bool(marker_type & _V2_UDP_RTP_MARKER),
        )


def _receive_exact(
    recv: Callable[[int], bytes], size: int, *, between_records: bool
) -> bytes | None:
    data = bytearray()
    while len(data) < size:
        remaining = size - len(data)
        chunk = recv(remaining)
        if len(chunk) > remaining:
            raise V2TalkError("V2 Talk reader returned more bytes than requested")
        if not chunk:
            if between_records and not data:
                return None
            raise V2TalkError("Truncated V2 Talk record")
        data.extend(chunk)
    return bytes(data)


def read_v2_talk_frame(recv: Callable[[int], bytes]) -> V2TalkFrame | None:
    """Read one record with a caller-bounded reader, or None for clean EOF."""

    header = _receive_exact(recv, _HEADER.size, between_records=True)
    if header is None:
        return None
    magic, kind, size, sequence, selector = _HEADER.unpack(header)
    if magic != _MAGIC:
        raise V2TalkError("Invalid V2 Talk record magic")
    _check_header(kind, size, selector)
    body = _receive_exact(recv, size, between_records=False)
    assert body is not None
    return V2TalkFrame(kind, sequence, selector, body)


def _varint(value: int) -> bytes:
    encoded = bytearray()
    while value >= 0x80:
        encoded.append((value & 0x7F) | 0x80)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def _read_varint(body: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 64, 7):
        if offset >= len(body):
            break
        byte = body[offset]
        offset += 1
        if shift == 63 and byte > 1:
            break
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
    raise V2TalkError("Invalid V2 Talk protobuf varint")


def _bytes_field(tag: int, value: bytes, *, required: bool = True) -> bytes:
    if not isinstance(value, bytes) or len(value) > _MAX_BODY or (required and not value):
        raise V2TalkError("Invalid V2 Talk protobuf bytes field")
    return _varint(tag << 3 | 2) + _varint(len(value)) + value if value else b""


def _uint_field(tag: int, value: int) -> bytes:
    _check_uint(value, 32)
    return _varint(tag << 3) + _varint(value)


def _nonnegative_int32_field(tag: int, value: int) -> bytes:
    _check_uint(value, 31)
    return _uint_field(tag, value)


def _control(sequence: int, command: V2Control, *fields: bytes) -> bytes:
    return V2TalkFrame(_CONTROL, sequence, command, b"".join(fields)).encode()


def build_v2_talk_start(
    sequence: int,
    talk_url: bytes,
    media_info: bytes,
    *,
    request_stamp: int,
    media_description: int = 1,
    client_info: bytes = b"ezstream sdk v1.0.0",
) -> bytes:
    """Build Start with the caller's app-compatible offer; never open the URL."""

    return _control(
        sequence,
        V2Control.START,
        _bytes_field(1, talk_url),
        _bytes_field(2, client_info, required=False),
        _nonnegative_int32_field(3, media_description),
        _bytes_field(4, media_info),
        _uint_field(5, request_stamp),
    )


def build_v2_talk_start_ack(sequence: int, session_id: bytes, *, delay: int) -> bytes:
    """Acknowledge a start or provisional reply using its sequence and session ID."""

    return _control(
        sequence,
        V2Control.START_ACK,
        _bytes_field(1, session_id),
        _uint_field(2, delay),
    )


def build_v2_talk_keepalive(
    sequence: int, session_id: bytes, client_info: bytes, *, request_stamp: int
) -> bytes:
    """Build the V2 session keepalive (not a preview or TLS-layer keepalive)."""

    return _control(
        sequence,
        V2Control.KEEPALIVE,
        _bytes_field(1, session_id),
        _bytes_field(2, client_info, required=False),
        _uint_field(3, request_stamp),
    )


def build_v2_talk_stop(
    sequence: int, session_id: bytes, client_info: bytes, *, reason: int, request_stamp: int
) -> bytes:
    """Stop the V2 Talk session by its returned ID, not the original URL."""

    return _control(
        sequence,
        V2Control.STOP,
        _bytes_field(1, session_id),
        _bytes_field(2, client_info, required=False),
        _nonnegative_int32_field(3, reason),
        _uint_field(4, request_stamp),
    )


def _read_message_fields(body: bytes, schema: tuple[bool, ...]) -> dict[int, int | bytes]:
    """Decode only the message's defined varint and length-delimited fields."""

    fields: dict[int, int | bytes] = {}
    offset = 0
    while offset < len(body):
        key, offset = _read_varint(body, offset)
        tag, wire = key >> 3, key & 7
        if not 1 <= tag <= len(schema) or wire != (2 if schema[tag - 1] else 0) or tag in fields:
            raise V2TalkError("Unexpected or duplicate V2 Talk protobuf field")
        value, offset = _read_varint(body, offset)
        if wire == 0:
            fields[tag] = value
        else:
            end = offset + value
            if end > len(body):
                raise V2TalkError("Truncated V2 Talk protobuf field")
            fields[tag] = body[offset:end]
            offset = end
    return fields


def _reply_u32(value: int | bytes) -> int:
    if not isinstance(value, int) or value > _U32_MAX:
        raise V2TalkError("Invalid V2 Talk protobuf unsigned integer")
    return value


def _reply_i32(value: int | bytes) -> int:
    if isinstance(value, int):
        if value <= _I32_MAX:
            return value
        if value >= _I32_NEGATIVE_MIN:
            return value - (1 << 64)
    raise V2TalkError("Invalid V2 Talk protobuf signed integer")


@dataclass(frozen=True, slots=True)
class V2TalkReply:
    """Wire result, not evidence of authenticated startup or usable audio."""

    command: V2Control
    status: int
    session_id: bytes = field(repr=False)
    media_description: int | None = None
    media_info: bytes = field(default=b"", repr=False)
    request_stamp: int | None = None
    delay: int | None = None


_START_REPLY_SCHEMA = (False, True, True, False, True, False, False)
_OTHER_REPLY_SCHEMA = (False, True, True, False, False)


def parse_v2_talk_reply(
    frame: V2TalkFrame,
    *,
    expected_command: V2Control,
    expected_sequence: int,
    expected_session_id: bytes | None = None,
) -> V2TalkReply:
    """Correlate a V2 reply before use; never act on the server-info field."""

    _check_uint(expected_sequence, 16)
    if expected_command not in (
        V2Control.START_REPLY,
        V2Control.KEEPALIVE_REPLY,
        V2Control.STOP_REPLY,
    ):
        raise ValueError("Expected a V2 Talk reply command")
    if (
        frame.kind != _CONTROL
        or frame.selector != expected_command
        or frame.sequence != expected_sequence
    ):
        raise V2TalkError("Unmatched V2 Talk reply")
    _check_header(frame.kind, len(frame.body), frame.selector)

    start = expected_command == V2Control.START_REPLY
    fields = _read_message_fields(frame.body, _START_REPLY_SCHEMA if start else _OTHER_REPLY_SCHEMA)
    if 1 not in fields:
        raise V2TalkError("Missing V2 Talk response status")
    status = _reply_i32(fields[1])
    session = fields.get(2, b"")
    media_info = fields.get(5, b"") if start else b""
    assert isinstance(session, bytes) and isinstance(media_info, bytes)
    if expected_session_id is not None and session != expected_session_id:
        raise V2TalkError("Unmatched V2 Talk session ID")
    media_description = _reply_i32(fields[4]) if start and 4 in fields else None
    stamp, delay = (6, 7) if start else (4, 5)
    if status == 0 and (not session or (start and (media_description is None or not media_info))):
        raise V2TalkError("Incomplete successful V2 Talk reply")
    return V2TalkReply(
        expected_command,
        status,
        session,
        media_description,
        media_info,
        _reply_u32(fields[stamp]) if stamp in fields else None,
        _reply_u32(fields[delay]) if delay in fields else None,
    )


@dataclass(frozen=True, slots=True)
class V2TalkPeerControl:
    """A matched peer-initiated control and its unsent reply."""

    command: V2Control
    stop_reason: int | None
    reply: bytes = field(repr=False)


_KEEPALIVE_REQUEST_SCHEMA = (True, True, False)
_STOP_REQUEST_SCHEMA = (True, True, False, False)


def answer_v2_talk_peer_control(
    frame: V2TalkFrame,
    *,
    expected_session_id: bytes,
    local_info: bytes = b"",
) -> V2TalkPeerControl:
    """Build a reply to a peer keepalive or stop on an already authenticated session.

    This checks the session ID but does not authenticate the channel, send
    the reply, or stop the session. Peer-supplied client info is not echoed.
    """

    if not isinstance(expected_session_id, bytes) or not expected_session_id:
        raise ValueError("Expected a nonempty V2 Talk session ID")
    if frame.kind != _CONTROL or frame.selector not in (V2Control.KEEPALIVE, V2Control.STOP):
        raise V2TalkError("Expected a V2 Talk peer keepalive or stop")
    _check_header(frame.kind, len(frame.body), frame.selector)
    stop = frame.selector == V2Control.STOP
    fields = _read_message_fields(
        frame.body,
        _STOP_REQUEST_SCHEMA if stop else _KEEPALIVE_REQUEST_SCHEMA,
    )
    if fields.get(1) != expected_session_id:
        raise V2TalkError("Unmatched V2 Talk session ID")
    stamp_field = 4 if stop else 3
    if stamp_field not in fields or (stop and 3 not in fields):
        raise V2TalkError("Incomplete V2 Talk peer control")
    reason = _reply_i32(fields[3]) if stop else None
    reply = _control(
        frame.sequence,
        V2Control.STOP_REPLY if stop else V2Control.KEEPALIVE_REPLY,
        _uint_field(1, 0),  # Matched request: explicit success.
        _bytes_field(2, expected_session_id),
        _bytes_field(3, local_info, required=False),
        _uint_field(4, _reply_u32(fields[stamp_field])),
        _uint_field(5, 1),  # The native client passes 1 in both peer reply paths.
    )
    return V2TalkPeerControl(V2Control(frame.selector), reason, reply)


@dataclass(frozen=True, slots=True)
class V2AudioOffer:
    """Raw app-negotiated codes, not fixed assumptions about an audio codec."""

    encode: int
    sample: int
    bitrate: int
    tracks: int
    payload: int


def _xml_uint(value: str | None, *, kind: str = "audio") -> int:
    if value is not None and _DECIMAL_U32.fullmatch(value.strip()):
        number = int(value)
        if number <= _U32_MAX:
            return number
    raise V2TalkError(f"Invalid V2 Talk {kind} metadata value")


def _media_xml(media_info: bytes, *, kind: str) -> ET.Element:
    # Reject DTDs/entity declarations up front, including alternate encodings.
    if not 1 <= len(media_info) <= _MAX_BODY or any(
        marker in media_info for marker in _UNSUPPORTED_XML
    ):
        raise V2TalkError(f"Invalid V2 Talk {kind} metadata document")
    try:
        return ET.fromstring(media_info.decode("utf-8"))
    except (ET.ParseError, UnicodeError, ValueError):
        raise V2TalkError(f"Invalid V2 Talk {kind} metadata document") from None


def parse_v2_audio_offer(media_info: bytes) -> V2AudioOffer:
    """Read one audio description from the Android V2 callback's XML format."""

    root = _media_xml(media_info, kind="audio")
    counts = root.findall("media_num")
    descriptions = root.findall("media_des")
    if (
        root.tag != "audio"
        or len(counts) != 1
        or len(descriptions) != 1
        or len(counts[0])
        or _xml_uint(counts[0].text) != 1
        or len(descriptions[0]) != 1
    ):
        raise V2TalkError("Expected one V2 Talk audio description")
    row = descriptions[0][0]
    return V2AudioOffer(
        *(_xml_uint(row.get(attr)) for attr in ("encode", "sample", "bitrate", "tracks", "payload"))
    )


@dataclass(frozen=True, slots=True)
class V2UdpOffer:
    """Advertised routing metadata, never a trusted destination."""

    route_id: int
    route_label: bytes = field(repr=False)
    address_type: int
    advertised_address: str = field(repr=False)
    rtp_port: int

    @property
    def rtcp_port(self) -> int:
        return self.rtp_port + 1


@dataclass(frozen=True, slots=True)
class V2ProvisionalReply:
    """Intermediate UDP offer; it does not accept the call or authenticate a peer."""

    sequence: int
    session_id: bytes = field(repr=False)
    request_stamp: int
    delay: int
    udp: V2UdpOffer


def _valid_route_label(label: bytes) -> bool:
    return 1 <= len(label) <= _V2_UDP_MAX_LABEL and all(0x21 <= byte <= 0x7E for byte in label)


def _v2_udp_offer(media_info: bytes) -> V2UdpOffer:
    root = _media_xml(media_info, kind="UDP")
    session, transport = root.findall("session_info"), root.findall("transport_info")
    if root.tag != "session" or len(session) != 1 or len(transport) != 1:
        raise V2TalkError("Expected one V2 UDP session and transport")
    session_fields, transport_fields = session[0], transport[0]
    route_id = _xml_uint(session_fields.get("session_id"), kind="UDP")
    port = _xml_uint(transport_fields.get("port"), kind="UDP")
    address_type = _xml_uint(transport_fields.get("addr_type"), kind="UDP")
    route_label = session_fields.get("ssn_des", "").encode("utf-8")
    address = transport_fields.get("addr", "")
    if (
        _xml_uint(transport_fields.get("transport"), kind="UDP") != _V2_UDP_TRANSPORT
        or address_type not in _V2_UDP_ADDRESS_TYPES
        or route_id > _V2_UDP_MAX_ROUTE
        or not 1 <= port < 65535
        or not _valid_route_label(route_label)
        or (address_type == 1 and not address)
        or len(address) > 253
        or any(not 0x21 <= ord(char) <= 0x7E for char in address)
    ):
        raise V2TalkError("Unsupported V2 UDP session offer")
    return V2UdpOffer(route_id, route_label, address_type, address, port)


_PROVISIONAL_REPLY_SCHEMA = (True, True, False, True, False, False)


def parse_v2_talk_provisional(
    frame: V2TalkFrame, *, expected_sequence: int, expected_request_stamp: int
) -> V2ProvisionalReply:
    """Read the provisional reply for one outstanding start, without acting on its route.

    The native reply is a different protobuf from the final accept. Unknown
    endpoint metadata is left inert; there is no resolver or socket in this codec.
    """

    _check_uint(expected_sequence, 16)
    _check_uint(expected_request_stamp, 32)
    if (
        frame.kind != _CONTROL
        or frame.selector != V2Control.PROVISIONAL_REPLY
        or frame.sequence != expected_sequence
    ):
        raise V2TalkError("Unmatched V2 Talk provisional reply")
    _check_header(frame.kind, len(frame.body), frame.selector)
    fields = _read_message_fields(frame.body, _PROVISIONAL_REPLY_SCHEMA)
    if not {1, 3, 4, 5, 6} <= fields.keys():
        raise V2TalkError("Incomplete V2 Talk provisional reply")
    session, media = fields[1], fields[4]
    assert isinstance(session, bytes) and isinstance(media, bytes)
    if not session or _reply_i32(fields[3]) != 1:
        raise V2TalkError("Unsupported V2 Talk provisional reply")
    stamp = _reply_u32(fields[5])
    if stamp != expected_request_stamp:
        raise V2TalkError("Unmatched V2 Talk provisional request timestamp")
    return V2ProvisionalReply(
        frame.sequence, session, stamp, _reply_u32(fields[6]), _v2_udp_offer(media)
    )


def build_v2_udp_binding_probe(offer: V2UdpOffer) -> bytes:
    """Encode a V2 reachability probe (same bytes on both UDP sockets).

    The app's STUN-style attribute has no alignment padding. Neither the
    route label nor the fixed transaction identifier provides authentication.
    """

    _check_uint(offer.route_id, 24)
    label = offer.route_label
    if not isinstance(label, bytes) or not _valid_route_label(label):
        raise V2TalkError("Invalid V2 UDP route label")
    return b"".join(
        (
            offer.route_id.to_bytes(_V2_UDP_ROUTE_BYTES, "big"),
            bytes((_V2_UDP_BINDING,)),
            _V2_UDP_STUN.pack(
                _V2_UDP_BIND_REQUEST,
                _V2_UDP_STUN_ATTR.size + len(label),
                _V2_UDP_STUN_COOKIE,
                _V2_UDP_STUN_TRANSACTION,
            ),
            _V2_UDP_STUN_ATTR.pack(_V2_UDP_STUN_ROUTE_LABEL, len(label)),
            label,
        )
    )


@dataclass(frozen=True, slots=True)
class V2UdpMapping:
    """Reported IPv4 mapping, not the relay address or a verified peer."""

    address: IPv4Address = field(repr=False)
    port: int


def parse_v2_udp_binding_reply(datagram: bytes, *, route_id: int) -> V2UdpMapping:
    """Read one matching, IPv4-only reachability reply, not proof of identity.

    This strict subset accepts the success message with exactly one mapped
    address. It does not open sockets, select a route, or trust that address.
    """

    _check_uint(route_id, 24)
    attributes = _V2_UDP_STUN_ATTR.size + _V2_UDP_STUN_ADDRESS.size
    if (
        not isinstance(datagram, bytes)
        or len(datagram) != _V2_UDP_PREFIX_SIZE + _V2_UDP_STUN.size + attributes
        or datagram[_V2_UDP_ROUTE_BYTES] != _V2_UDP_BINDING
        or int.from_bytes(datagram[:_V2_UDP_ROUTE_BYTES], "big") != route_id
    ):
        raise V2TalkError("Unmatched V2 UDP binding reply")
    if _V2_UDP_STUN.unpack_from(datagram, _V2_UDP_PREFIX_SIZE) != (
        _V2_UDP_BIND_SUCCESS,
        attributes,
        _V2_UDP_STUN_COOKIE,
        _V2_UDP_STUN_TRANSACTION,
    ):
        raise V2TalkError("Invalid V2 UDP binding reply")
    offset = _V2_UDP_PREFIX_SIZE + _V2_UDP_STUN.size
    if _V2_UDP_STUN_ATTR.unpack_from(datagram, offset) != (
        _V2_UDP_STUN_MAPPED_ADDRESS,
        _V2_UDP_STUN_ADDRESS.size,
    ):
        raise V2TalkError("Unsupported V2 UDP binding attribute")
    reserved, family, port, address = _V2_UDP_STUN_ADDRESS.unpack_from(
        datagram, offset + _V2_UDP_STUN_ATTR.size
    )
    port ^= _V2_UDP_STUN_COOKIE >> 16
    if reserved != 0 or family != 1 or port == 0:
        raise V2TalkError("Unsupported V2 UDP mapped address")
    return V2UdpMapping(IPv4Address(address ^ _V2_UDP_STUN_COOKIE), port)
