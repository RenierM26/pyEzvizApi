"""Synthetic legacy V2 TCP audio and signaling exchange (no camera I/O)."""

from __future__ import annotations

from dataclasses import replace
from io import BytesIO
import json

import pytest

from pyezvizapi.streaming.cloud._tts_v2 import (
    V2Control,
    V2TalkError,
    V2TalkFrame,
    V2TcpAudio,
    V2UdpAudio,
    answer_v2_talk_peer_control,
    build_v2_talk_keepalive,
    build_v2_talk_start,
    build_v2_talk_start_ack,
    build_v2_talk_stop,
    parse_v2_audio_offer,
    parse_v2_talk_reply,
    read_v2_talk_frame,
)
from tests._paths import FIXTURES

# ARMv7 7.4.1.0421 app writer with a socket-free sink and native RX callback check.
_NATIVE = json.loads((FIXTURES / "stream" / "tts_v2_tcp_armv7_vectors.json").read_text("utf-8"))
_SELECTOR = 104
_FRAME = V2TalkFrame(2, 0xFFFF, _SELECTOR, b"synthetic-frame")
_WIRE = b"\x24\x02\x00\x0f\xff\xff\x00\x68synthetic-frame"


@pytest.mark.parametrize(
    "case", _NATIVE["audio_vectors"],
    ids=[f"size-{v['payload_size']}" for v in _NATIVE["audio_vectors"]],
)
def test_native_tcp_writer_bytes_and_receive_fields(case: dict) -> None:
    payload = bytes((17 * i + 7) % 256 for i in range(case["payload_size"]))
    audio = V2TcpAudio(case["sequence"], case["selector"], payload)
    wire = bytes.fromhex(case["wire"])
    assert audio.encode() == wire
    stream = BytesIO(wire)
    frame = read_v2_talk_frame(stream.read)
    assert frame is not None
    assert V2TcpAudio.from_frame(frame, expected_selector=case["selector"]) == audio
    assert read_v2_talk_frame(stream.read) is None


def test_tcp_audio_and_udp_media_are_not_interchangeable() -> None:
    audio = V2TcpAudio.from_frame(_FRAME, expected_selector=_SELECTOR)
    assert audio.encode() == _WIRE
    udp = V2UdpAudio(_SELECTOR, audio.sequence, 0, 1, audio.payload)
    with pytest.raises(V2TalkError, match="magic"):
        read_v2_talk_frame(BytesIO(udp.encode(route_id=1)).read)
    with pytest.raises(V2TalkError, match="channel"):
        V2UdpAudio.decode(_WIRE, route_id=1, payload_type=_SELECTOR)
    assert "synthetic-frame" not in repr(audio)


@pytest.mark.parametrize("selector", [-1, 0x10000, True])
def test_invalid_selector_argument(selector: int) -> None:
    with pytest.raises(ValueError, match="16-bit"):
        V2TcpAudio(_FRAME.sequence, selector, _FRAME.body).encode()
    with pytest.raises(ValueError, match="16-bit"):
        V2TcpAudio.from_frame(_FRAME, expected_selector=selector)


@pytest.mark.parametrize("sequence", [-1, 0x10000, True])
def test_invalid_tcp_sequence(sequence: int) -> None:
    with pytest.raises(ValueError, match="16-bit"):
        V2TcpAudio(sequence, _SELECTOR, _FRAME.body).encode()
    with pytest.raises(ValueError, match="16-bit"):
        V2TcpAudio.from_frame(replace(_FRAME, sequence=sequence), expected_selector=_SELECTOR)


@pytest.mark.parametrize("payload", [b"", bytes(4097)])
def test_tcp_audio_body_limit(payload: bytes) -> None:
    with pytest.raises(V2TalkError, match="body size"):
        V2TcpAudio(_FRAME.sequence, _SELECTOR, payload).encode()
    with pytest.raises(V2TalkError, match="body size"):
        V2TcpAudio.from_frame(replace(_FRAME, body=payload), expected_selector=_SELECTOR)


def test_non_audio_and_unnegotiated_selector_are_not_delivered() -> None:
    signal = V2TalkFrame(0, 1, V2Control.KEEPALIVE_REPLY, b"\x08\x00")
    with pytest.raises(V2TalkError, match="audio record"):
        V2TcpAudio.from_frame(signal, expected_selector=_SELECTOR)
    with pytest.raises(V2TalkError, match="expected selector"):
        V2TcpAudio.from_frame(_FRAME, expected_selector=_SELECTOR + 1)


@pytest.mark.parametrize("read_size", [1, 2, 7, 8, 9, 31, 4096])
def test_bidirectional_tcp_audio_interleaves_with_v2_control(read_size: int) -> None:
    session = b"synthetic-v2-session"
    identity_field = b"\x12" + bytes((len(session),)) + session
    # Compact ASCII so this fixture uses the one-byte protobuf length form.
    offer = (
        b"<audio><media_num>1</media_num><media_des>"
        b'<a encode="7" sample="2" bitrate="32" tracks="1" payload="104"/>'
        b"</media_des></audio>"
    )
    start_seq, keepalive_seq, stop_seq = 9, 10, 11
    peer_keepalive_seq, peer_stamp = 14, 150
    relay = BytesIO(b"".join((
        V2TalkFrame(
            0, start_seq, V2Control.START_REPLY,
            b"\x08\x00" + identity_field + b"\x20\x01\x2a" + bytes((len(offer),)) + offer,
        ).encode(),
        _WIRE,
        build_v2_talk_keepalive(peer_keepalive_seq, session, b"relay-test", request_stamp=peer_stamp),
        V2TalkFrame(0, keepalive_seq, V2Control.KEEPALIVE_REPLY, b"\x08\x00" + identity_field).encode(),
        V2TcpAudio(0, _SELECTOR, b"second-downlink").encode(),
        V2TalkFrame(0, stop_seq, V2Control.STOP_REPLY, b"\x08\x00" + identity_field).encode(),
    )))
    client = BytesIO(build_v2_talk_start(
        start_seq, b"synthetic-offer-url", offer, request_stamp=100,
    ))

    def relay_frame() -> V2TalkFrame:
        frame = read_v2_talk_frame(lambda count: relay.read(min(count, read_size)))
        assert frame is not None
        return frame

    reply = parse_v2_talk_reply(
        relay_frame(), expected_command=V2Control.START_REPLY, expected_sequence=start_seq,
    )
    assert reply.status == 0
    selector = parse_v2_audio_offer(reply.media_info).payload
    assert selector == _SELECTOR
    client.seek(0, 2)
    client.write(build_v2_talk_start_ack(start_seq, reply.session_id, delay=4))
    assert V2TcpAudio.from_frame(relay_frame(), expected_selector=selector).payload == _FRAME.body
    client.write(V2TcpAudio(0xFFFF, selector, b"first-uplink").encode())
    peer = answer_v2_talk_peer_control(relay_frame(), expected_session_id=reply.session_id)
    client.write(peer.reply)
    client.write(build_v2_talk_keepalive(keepalive_seq, reply.session_id, b"", request_stamp=200))
    assert parse_v2_talk_reply(
        relay_frame(), expected_command=V2Control.KEEPALIVE_REPLY,
        expected_sequence=keepalive_seq, expected_session_id=reply.session_id,
    ).status == 0
    assert V2TcpAudio.from_frame(relay_frame(), expected_selector=selector) == V2TcpAudio(
        0, selector, b"second-downlink",
    )
    client.write(V2TcpAudio(0, selector, b"second-uplink").encode())
    client.write(build_v2_talk_stop(stop_seq, reply.session_id, b"", reason=0, request_stamp=300))
    assert parse_v2_talk_reply(
        relay_frame(), expected_command=V2Control.STOP_REPLY,
        expected_sequence=stop_seq, expected_session_id=reply.session_id,
    ).status == 0
    assert read_v2_talk_frame(relay.read) is None

    # Check client ordering independently, including sequence wrap for audio
    # and the unchanged control sequence for the start acknowledgement.
    client.seek(0)
    sent = tuple(read_v2_talk_frame(client.read) for _ in range(7))
    assert all(frame is not None for frame in sent)
    assert tuple((frame.kind, frame.sequence, frame.selector) for frame in sent if frame) == (
        (0, start_seq, 0x1F4),
        (0, start_seq, 0x1F7),
        (2, 0xFFFF, selector),
        (0, peer_keepalive_seq, 0x197),
        (0, keepalive_seq, 0x196),
        (2, 0, selector),
        (0, stop_seq, 0x194),
    )
    assert tuple(frame.body for frame in sent if frame and frame.kind == 2) == (
        b"first-uplink", b"second-uplink",
    )
    assert read_v2_talk_frame(client.read) is None
