"""Peer-initiated V2 keepalive and stop use the existing session identity."""

from __future__ import annotations

from io import BytesIO
import json

import pytest

from pyezvizapi.streaming.cloud._tts_v2 import (
    V2Control,
    V2TalkError,
    V2TalkFrame,
    answer_v2_talk_peer_control,
    build_v2_talk_keepalive,
    build_v2_talk_stop,
    parse_v2_talk_reply,
    read_v2_talk_frame,
)
from tests._paths import FIXTURES

# Native stop and keepalive response wrappers + their protobuf and TCP header writers.
_NATIVE = json.loads((FIXTURES / "stream" / "tts_v2_peer_armv7_vectors.json").read_text("utf-8"))
_SESSION = b"sid"
_SESSION_FIELD = b"\x0a\x03sid"
_STAMP = b"\x18\x00"


@pytest.mark.parametrize(
    "case", _NATIVE, ids=[f"{v['operation']}-{v['sequence']}" for v in _NATIVE],
)
def test_matched_peer_response_matches_native_writer(case: dict) -> None:
    session = case["identity"].encode()
    sequence, stamp = case["sequence"], case["stamp"]
    stop = case["operation"] == "stop-reply"
    sender_info = b"peer-only-metadata"
    reason = 7
    request = (
        build_v2_talk_stop(sequence, session, sender_info, reason=reason, request_stamp=stamp)
        if stop
        else build_v2_talk_keepalive(sequence, session, sender_info, request_stamp=stamp)
    )
    frame = read_v2_talk_frame(BytesIO(request).read)
    assert frame is not None
    control = answer_v2_talk_peer_control(
        frame, expected_session_id=session, local_info=case["local_info"].encode(),
    )
    assert control.command == (V2Control.STOP if stop else V2Control.KEEPALIVE)
    assert control.stop_reason == (reason if stop else None)
    assert control.reply == bytes.fromhex(case["wire"])
    reply = read_v2_talk_frame(BytesIO(control.reply).read)
    assert reply is not None
    assert sender_info not in reply.body
    assert session.decode() not in repr(control)
    parsed = parse_v2_talk_reply(
        reply,
        expected_command=V2Control.STOP_REPLY if stop else V2Control.KEEPALIVE_REPLY,
        expected_sequence=sequence,
        expected_session_id=session,
    )
    assert (parsed.status, parsed.request_stamp, parsed.delay) == (0, stamp, 1)


@pytest.mark.parametrize("command", [V2Control.KEEPALIVE, V2Control.STOP])
def test_peer_controls_must_match_active_session(command: V2Control) -> None:
    body = _SESSION_FIELD + _STAMP
    if command == V2Control.STOP:
        body += b"\x20\x00"
    frame = V2TalkFrame(0, 1, command, body)
    with pytest.raises(V2TalkError, match="Unmatched V2 Talk session ID"):
        answer_v2_talk_peer_control(frame, expected_session_id=b"other")


@pytest.mark.parametrize("session", [b"", None, "sid"])
def test_no_reply_without_established_session_id(session: bytes) -> None:
    frame = V2TalkFrame(0, 1, V2Control.KEEPALIVE, _SESSION_FIELD + _STAMP)
    with pytest.raises(ValueError, match="nonempty V2 Talk session ID"):
        answer_v2_talk_peer_control(frame, expected_session_id=session)


@pytest.mark.parametrize(("command", "body", "error"), [
    (V2Control.KEEPALIVE, _STAMP, "Unmatched V2 Talk session ID"),
    (V2Control.KEEPALIVE, _SESSION_FIELD, "Incomplete"),
    (V2Control.STOP, _SESSION_FIELD + _STAMP, "Incomplete"),
    (V2Control.STOP, _SESSION_FIELD + b"\x20\x00", "Incomplete"),
    (V2Control.KEEPALIVE, _SESSION_FIELD + _SESSION_FIELD + _STAMP, "duplicate"),
    (V2Control.KEEPALIVE, _SESSION_FIELD + b"\x1a\x00", "protobuf field"),
    (V2Control.KEEPALIVE, _SESSION_FIELD + b"\x18\x80", "protobuf varint"),
    (V2Control.KEEPALIVE, _SESSION_FIELD + b"\x18\x80\x80\x80\x80\x10", "unsigned integer"),
    (V2Control.STOP, _SESSION_FIELD + b"\x18\x80\x80\x80\x80\x08\x20\x00", "signed integer"),
    (V2Control.STOP, _SESSION_FIELD + _STAMP + b"\x20\x00\x28\x01", "protobuf field"),
    (V2Control.STOP, b"x" * 4097, "body size"),
])
def test_invalid_peer_control_does_not_construct_reply(
    command: V2Control, body: bytes, error: str,
) -> None:
    with pytest.raises(V2TalkError, match=error):
        answer_v2_talk_peer_control(V2TalkFrame(0, 1, command, body), expected_session_id=_SESSION)


@pytest.mark.parametrize(("kind", "selector"), [(0, V2Control.STOP_REPLY), (2, V2Control.STOP)])
def test_reply_and_audio_are_never_peer_requests(kind: int, selector: int) -> None:
    frame = V2TalkFrame(kind, 1, selector, _SESSION_FIELD + _STAMP)
    with pytest.raises(V2TalkError, match="peer keepalive or stop"):
        answer_v2_talk_peer_control(frame, expected_session_id=_SESSION)
