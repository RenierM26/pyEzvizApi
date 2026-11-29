"""Legacy V2 Talk exercises only synthetic data and an in-memory transport."""

from __future__ import annotations

from dataclasses import replace
from io import BytesIO
import json
from struct import pack

import pytest

from pyezvizapi.streaming.cloud._tts_v2 import (
    V2AudioOffer,
    V2Control,
    V2TalkError,
    V2TalkFrame,
    build_v2_talk_keepalive,
    build_v2_talk_start,
    build_v2_talk_start_ack,
    build_v2_talk_stop,
    parse_v2_audio_offer,
    parse_v2_talk_reply,
    read_v2_talk_frame,
)
from tests._paths import FIXTURES

# Native 7.4.1.0421 ARMv7 wrappers and header writer + generated protobuf writers.
_NATIVE = json.loads((FIXTURES / "stream" / "tts_v2_armv7_vectors.json").read_text("utf-8"))

_SEQ = 0x1298
_SESSION = b"opaque-test-session"
_AUDIO = (
    b"<audio><media_num>1</media_num><media_des>"
    b'<stream encode="7" sample="2" bitrate="32" tracks="1" payload="104"/>'
    b"</media_des></audio>"
)
_AUDIO_FRAME = V2TalkFrame(2, 0xFFFF, 104, b"synthetic-frame")
_STOP_WIRE = bytes.fromhex("24 00 00 09 00 01 01 94 0a 03 73 69 64 18 00 20 7f")
_START_RESPONSE = V2TalkFrame(
    0,
    _SEQ,
    V2Control.START_REPLY,
    b"\x08\x00\x12"
    + bytes([len(_SESSION)])
    + _SESSION
    + b"\x1a\x10fixtures.invalid"  # server info must not be dereferenced or exposed
    + b"\x20\x01\x2a"
    + bytes([(len(_AUDIO) & 0x7F) | 0x80, len(_AUDIO) >> 7])
    + _AUDIO
    + b"\x30\x80\x01\x38\x00",  # request stamp 128, explicit zero delay
)


@pytest.mark.parametrize(
    "case", _NATIVE, ids=[f"{v['operation']}-{v['sequence']}" for v in _NATIVE]
)
def test_sdk_encodes_native_vectors(case: dict) -> None:
    sequence, identity = case["sequence"], case["identity"].encode()
    stamp = case.get("stamp", 0)
    client = case.get("client_info", "").encode()
    if case["operation"] == "start":
        result = build_v2_talk_start(
            sequence,
            identity,
            case["media"].encode(),
            request_stamp=stamp,
            media_description=case["descriptor"],
            client_info=client,
        )
    elif case["operation"] == "ack":
        result = build_v2_talk_start_ack(sequence, identity, delay=case["delay"])
    elif case["operation"] == "keepalive":
        result = build_v2_talk_keepalive(sequence, identity, client, request_stamp=stamp)
    else:
        result = build_v2_talk_stop(
            sequence, identity, client, reason=case["reason"], request_stamp=stamp
        )
    assert result == bytes.fromhex(case["wire"])
    frame = read_v2_talk_frame(BytesIO(result).read)
    assert frame is not None
    assert frame.sequence == sequence
    assert frame.encode() == result


def test_default_client_start_profile_matches_native() -> None:
    case = next(
        entry for entry in _NATIVE if entry["operation"] == "start" and not entry["sequence"]
    )
    app_client_field = b"\x12\x13ezstream sdk v1.0.0"
    assert app_client_field in build_v2_talk_start(
        0, case["identity"].encode(), case["media"].encode(), request_stamp=0
    )


@pytest.mark.parametrize("chunk_size", [1, 2, 7, 8, 9, 31, 4096])
def test_coalesced_fragmented_frame_stream(chunk_size: int) -> None:
    expected = (_START_RESPONSE, _AUDIO_FRAME, replace(_AUDIO_FRAME, sequence=0))
    stream = BytesIO(b"".join(frame.encode() for frame in expected))

    def recv(size: int) -> bytes:
        return stream.read(min(chunk_size, size))

    assert tuple(read_v2_talk_frame(recv) for _ in expected) == expected
    assert read_v2_talk_frame(recv) is None


@pytest.mark.parametrize("cut", range(1, len(_STOP_WIRE)))
def test_partial_header_or_body_is_not_clean_eof(cut: int) -> None:
    with pytest.raises(V2TalkError, match="Truncated"):
        read_v2_talk_frame(BytesIO(_STOP_WIRE[:cut]).read)


@pytest.mark.parametrize(
    "prefix",
    [
        b"\x01\x00\x00\x01\x00\x00\x01\xf5",
        b"\x24\xfe\x00\x01\x00\x00\x01\xf5",
        b"\x24\x00\x10\x01\x00\x00\x01\xf5",
        b"\x24\x00\x00\x00\x00\x00\x01\xf5",
        b"\x24\x00\x00\x01\x00\x00\x01\x3e",  # separate VTM command
        b"\x24\x01\x00\x00\x00\x01\x00\x01",  # BAV prefix
    ],
)
def test_bad_wire_header_does_not_consume_payload(prefix: bytes) -> None:
    pending = b"unread"
    recv = BytesIO(prefix + pending)
    with pytest.raises(V2TalkError):
        read_v2_talk_frame(recv.read)
    assert recv.read() == pending


def test_audio_frame_uses_channel_two_and_raw_body() -> None:
    frame = _AUDIO_FRAME
    assert frame.encode() == bytes.fromhex("24 02 00 0f ff ff 00 68") + frame.body
    maximum = replace(frame, body=b"\xff" * 4096)
    assert read_v2_talk_frame(BytesIO(maximum.encode()).read) == maximum
    assert "synthetic-frame" not in repr(frame)


def test_reader_rejects_overreturn() -> None:
    with pytest.raises(V2TalkError, match="more bytes"):
        read_v2_talk_frame(lambda size: bytes(size + 1))


@pytest.mark.parametrize("sequence", [-1, 65536, True])
def test_sequence_bounds(sequence: int) -> None:
    with pytest.raises(ValueError, match="16-bit"):
        replace(_AUDIO_FRAME, sequence=sequence).encode()


@pytest.mark.parametrize("stamp", [-1, 1 << 32, True])
def test_stamp_bounds(stamp: int) -> None:
    with pytest.raises(ValueError, match="32-bit"):
        build_v2_talk_keepalive(_SEQ, _SESSION, b"", request_stamp=stamp)


@pytest.mark.parametrize("reason", [-1, 1 << 31, True])
def test_stop_reason_bounds(reason: int) -> None:
    with pytest.raises(ValueError, match="31-bit"):
        build_v2_talk_stop(_SEQ, _SESSION, b"", reason=reason, request_stamp=0)


def test_builder_rejects_empty_or_oversized_fields_and_total() -> None:
    with pytest.raises(V2TalkError, match="protobuf bytes"):
        build_v2_talk_start_ack(_SEQ, b"", delay=0)
    with pytest.raises(V2TalkError, match="protobuf bytes"):
        build_v2_talk_start_ack(_SEQ, b"x" * 4097, delay=0)
    with pytest.raises(V2TalkError, match="body size"):
        build_v2_talk_start(_SEQ, b"x" * 4096, b"<audio/>", request_stamp=0)
    with pytest.raises(ValueError, match="bytes"):
        # Deliberately violate the bytes contract to exercise runtime rejection.
        replace(_AUDIO_FRAME, body=bytearray(b"a")).encode()  # type: ignore[arg-type]


def test_start_result_matches_sequence_and_yields_application_audio_codes() -> None:
    reply = parse_v2_talk_reply(
        _START_RESPONSE,
        expected_command=V2Control.START_REPLY,
        expected_sequence=_SEQ,
    )
    assert (reply.status, reply.session_id, reply.media_description) == (0, _SESSION, 1)
    assert (reply.request_stamp, reply.delay) == (128, 0)
    assert parse_v2_audio_offer(reply.media_info) == V2AudioOffer(7, 2, 32, 1, 104)
    assert "fixtures.invalid" not in repr(reply)
    assert "opaque-test-session" not in repr(reply)
    assert build_v2_talk_start_ack(_SEQ, reply.session_id, delay=1) == (
        pack("!BBHHH", 0x24, 0, len(_SESSION) + 4, _SEQ, 0x1F7)
        + b"\x0a"
        + bytes([len(_SESSION)])
        + _SESSION
        + b"\x10\x01"
    )


@pytest.mark.parametrize(
    "frame",
    [
        replace(_START_RESPONSE, kind=2),
        replace(_START_RESPONSE, sequence=0),
        replace(_START_RESPONSE, selector=V2Control.STOP_REPLY),
    ],
)
def test_unmatched_start_reply(frame: V2TalkFrame) -> None:
    with pytest.raises(V2TalkError, match="Unmatched"):
        parse_v2_talk_reply(frame, expected_command=V2Control.START_REPLY, expected_sequence=_SEQ)


@pytest.mark.parametrize("command", [V2Control.STOP_REPLY, V2Control.KEEPALIVE_REPLY])
def test_active_session_replies_require_correlation(command: V2Control) -> None:
    body = b"\x08\x00\x12\x03sid\x20\x01\x28\x7f"
    frame = V2TalkFrame(0, _SEQ, command, body)
    reply = parse_v2_talk_reply(
        frame, expected_command=command, expected_sequence=_SEQ, expected_session_id=b"sid"
    )
    assert (reply.status, reply.media_description, reply.request_stamp, reply.delay) == (
        0,
        None,
        1,
        127,
    )
    with pytest.raises(V2TalkError, match="session ID"):
        parse_v2_talk_reply(
            frame, expected_command=command, expected_sequence=_SEQ, expected_session_id=b"other"
        )


@pytest.mark.parametrize(("code_wire", "status"), [(b"\x05", 5), (b"\xff" * 9 + b"\x01", -1)])
def test_explicit_application_refusal_is_not_parse_success_for_a_call(
    code_wire: bytes,
    status: int,
) -> None:
    frame = replace(_START_RESPONSE, body=b"\x08" + code_wire)
    reply = parse_v2_talk_reply(
        frame, expected_command=V2Control.START_REPLY, expected_sequence=_SEQ
    )
    assert reply.status == status
    assert not reply.session_id and not reply.media_info
    assert reply.media_description is None


@pytest.mark.parametrize(
    "body",
    [
        b"\x12\x01a",  # no status
        b"\x08\x00",  # success missing session
        b"\x08\x00\x12\x01a\x20\x01",  # success missing media
        b"\x08\x00\x12\x01a\x2a\x01x",  # success missing media descriptor
        b"\x08\0\x08\x05",  # ambiguous status
        b"\x0a\x01x",  # wrong status wire type
        b"\x00\x00",  # illegal tag zero
        b"\x08\x80",  # truncated varint
        b"\x08" + b"\x80" * 9 + b"\x02",  # uint64 overflow
        b"\x08" + b"\x80" * 10 + b"\x00",  # continuation after ten bytes
        b"\x08\x80\x80\x80\x80\x08",  # signed int32 out of range
        b"\x08\x01\x12\x80\x01short",  # truncated length field
        b"\x08\x01\x30\x80\x80\x80\x80\x10",  # uint32 overflow
        b"\x08\x01\x40\x01",  # outside the verified schema
    ],
)
def test_malformed_start_reply_rejected(body: bytes) -> None:
    with pytest.raises(V2TalkError):
        parse_v2_talk_reply(
            replace(_START_RESPONSE, body=body),
            expected_command=V2Control.START_REPLY,
            expected_sequence=_SEQ,
        )


@pytest.mark.parametrize(
    "xml",
    [
        b"",
        b"x" * 4097,
        b"<audio",
        b"\xff",
        _AUDIO.decode().encode("utf-16"),
        b"<!DOCTYPE audio [<!ENTITY hidden 'any'>]>" + _AUDIO,
        _AUDIO.replace(b"audio", b"root"),
        _AUDIO.replace(b">1<", b">0<"),
        _AUDIO.replace(b">1<", b">2<"),
        _AUDIO.replace(b">1<", b"><sub/>1<"),
        _AUDIO.replace(b"</media_des>", b"<extra/></media_des>"),
        _AUDIO.replace(b"</audio>", b"<media_num>1</media_num></audio>"),
        _AUDIO.replace(b' tracks="1"', b""),
        _AUDIO.replace(b'"104"', b'"4294967296"'),
        _AUDIO.replace(b'"104"', b'"-1"'),
    ],
)
def test_invalid_audio_offer_rejected_without_returning_raw_metadata(xml: bytes) -> None:
    with pytest.raises(V2TalkError, match="V2 Talk audio"):
        parse_v2_audio_offer(xml)
