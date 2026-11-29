"""Offline legacy V2 UDP audio tests; the datagrams use synthetic data only."""

from __future__ import annotations

from dataclasses import replace
import json
from struct import pack

import pytest

from pyezvizapi.streaming.cloud._tts_v2 import V2TalkError, V2UdpAudio
from tests._paths import FIXTURES

# Created by the 7.4.1.0421 ARMv7 RTP writer and primary V2 UDP sender with
# the network sink replaced by a byte capture. No session or device data.
_NATIVE = json.loads((FIXTURES / "stream" / "tts_v2_udp_armv7_vectors.json").read_text("utf-8"))
_ROUTE = 0x123456
_PT = 104
_FRAME = V2UdpAudio(_PT, 0xABCD, 0x10203040, 0x50607080, b"synthetic-frame")
_WIRE = bytes.fromhex("12 34 56 01 80 e8 ab cd 10 20 30 40 50 60 70 80 1f 00 00 00") + _FRAME.payload


def _change(datagram: bytes, offset: int, data: bytes) -> bytes:
    return datagram[:offset] + data + datagram[offset + len(data):]


@pytest.mark.parametrize("case", _NATIVE, ids=[f"route-{x['route_id']:06x}" for x in _NATIVE])
def test_native_udp_writer_and_sdk_round_trip(case: dict) -> None:
    route = case["route_id"]
    raw = bytes.fromhex(case["wire"])
    packet = V2UdpAudio(
        payload_type=case["payload_type"],
        sequence=case["sequence"],
        timestamp=case["timestamp"],
        ssrc=case["ssrc"],
        payload=bytes.fromhex(case["payload"]),
        marker=case["marker"],
    )
    assert packet.encode(route_id=route) == raw
    assert V2UdpAudio.decode(raw, route_id=route, payload_type=packet.payload_type) == packet


def test_route_and_payload_type_must_match_expected_session_fields() -> None:
    assert _FRAME.encode(route_id=_ROUTE) == _WIRE
    with pytest.raises(V2TalkError, match="expected route"):
        V2UdpAudio.decode(_WIRE, route_id=_ROUTE + 1, payload_type=_PT)
    with pytest.raises(V2TalkError, match="expected RTP payload type"):
        V2UdpAudio.decode(_WIRE, route_id=_ROUTE, payload_type=_PT - 1)
    assert "synthetic-frame" not in repr(_FRAME)


@pytest.mark.parametrize("route", [-1, 1 << 24, False])
def test_route_argument_is_unsigned_24_bits(route: int) -> None:
    with pytest.raises(ValueError, match="unsigned 24-bit"):
        _FRAME.encode(route_id=route)
    with pytest.raises(ValueError, match="unsigned 24-bit"):
        V2UdpAudio.decode(_WIRE, route_id=route, payload_type=_PT)


@pytest.mark.parametrize("selector", [-1, 128, True])
def test_payload_type_argument_is_unsigned_7_bits(selector: int) -> None:
    with pytest.raises(ValueError, match="unsigned 7-bit"):
        replace(_FRAME, payload_type=selector).encode(route_id=_ROUTE)
    with pytest.raises(ValueError, match="unsigned 7-bit"):
        V2UdpAudio.decode(_WIRE, route_id=_ROUTE, payload_type=selector)


@pytest.mark.parametrize("kwargs", [
    {"sequence": -1}, {"sequence": 0x10000},
    {"timestamp": 0x100000000}, {"ssrc": 0x100000000}, {"marker": 1},
])
def test_builder_rejects_invalid_rtp_fields(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        replace(_FRAME, **kwargs).encode(route_id=_ROUTE)


@pytest.mark.parametrize("channel", [0, 2, 3, 4, 5, 6, 255])
def test_non_primary_udp_channel_is_not_audio(channel: int) -> None:
    with pytest.raises(V2TalkError, match="channel"):
        V2UdpAudio.decode(_change(_WIRE, 3, bytes([channel])), route_id=_ROUTE, payload_type=_PT)


@pytest.mark.parametrize("flags", [0x00, 0x40, 0x81, 0x90, 0xA0, 0xC0])
def test_non_fixed_rtp_header_rejected(flags: int) -> None:
    with pytest.raises(V2TalkError, match="RTP header"):
        V2UdpAudio.decode(_change(_WIRE, 4, bytes([flags])), route_id=_ROUTE, payload_type=_PT)


@pytest.mark.parametrize("bad_size", [0, 15, len(_WIRE), 0xFFFFFFFF])
def test_length_is_little_endian_and_counts_rtp_overhead(bad_size: int) -> None:
    for value in (pack("<I", bad_size), pack(">I", len(_WIRE) - 4)):
        with pytest.raises(V2TalkError, match="RTP length"):
            V2UdpAudio.decode(_change(_WIRE, 16, value), route_id=_ROUTE, payload_type=_PT)


@pytest.mark.parametrize("cut", [0, 1, 3, 4, 15, 16, 19, 20, len(_WIRE) - 1])
def test_truncation_is_not_delivered(cut: int) -> None:
    with pytest.raises(V2TalkError):
        V2UdpAudio.decode(_WIRE[:cut], route_id=_ROUTE, payload_type=_PT)


def test_trailing_bytes_are_not_another_packet() -> None:
    for wire in (_WIRE + b"\x00", _WIRE + _WIRE):
        with pytest.raises(V2TalkError, match="RTP length"):
            V2UdpAudio.decode(wire, route_id=_ROUTE, payload_type=_PT)


def test_opaque_audio_must_be_present_and_bounded() -> None:
    for value in (b"", b"\0" * 1385, bytearray(b"x")):
        with pytest.raises(V2TalkError, match="audio size"):
            replace(_FRAME, payload=value).encode(route_id=_ROUTE)  # type: ignore[arg-type]
    over_limit = _WIRE[:16] + pack("<I", 16 + 1385) + b"\0" * 1385
    with pytest.raises(V2TalkError, match="audio size"):
        V2UdpAudio.decode(over_limit, route_id=_ROUTE, payload_type=_PT)
