"""Synthetic native references and stricter ordinary Talk metadata validation."""

from __future__ import annotations

from dataclasses import asdict
from io import BytesIO
import json
from pathlib import Path
import struct

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import TtsStartReply, read_tts_start_reply
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode, parse_tts_audio_code

_FIXTURE = Path(__file__).parents[1] / "fixtures/stream/tts_codec_native_vectors.json"
_CASES = json.loads(_FIXTURE.read_text())["cases"]


@pytest.mark.parametrize("case", _CASES, ids=[row["body"] or "empty" for row in _CASES])
def test_native_codec_references(case: dict) -> None:
    body = case["body"].encode("ascii")
    # Exercise the actual response reader, not just a manually built object.
    wire = struct.pack("!IIII", 2, 1, 0, len(body)) + body
    reply = read_tts_start_reply(BytesIO(wire).read)
    assert reply is not None
    assert case["armv7"] == case["arm64"]
    if case["sdk_value"] is None:
        with pytest.raises(PyEzvizError):
            parse_tts_audio_code(reply)
    else:
        code = parse_tts_audio_code(reply)
        assert asdict(code) == {"value": case["sdk_value"], "source": case["sdk_source"]}
        assert code.value == case["armv7"]


@pytest.mark.parametrize(
    "body",
    [
        b"audio_code_value=2147483648;",
        b"audio_code_value=" + b"1" * 1000 + b";",
        b"audio_code_value=-0;",
        b"audio_code_value=7.0;",
        b"audio_code_value=0x7;",
        b"audio_code_value=7\x00;",
        b"audio_code_value=7;\x00",
        b"audio_code_value=7;\n",
        b"audio_code_value=7;note=\xff;",
        b"audio_code_value=7;;",
        b";audio_code_value=7;",
        b"audio_code_value=7;bad;",
        b"audio_code_value=7;=empty;",
        b"audio_code_value=7;note=one;note=two;",
        b"audio_code_type=AAC;audio_code_type=AAC;",
        b"audio_code_type=aac;",
        b"audio_code_type= AAC;",
        b"audio_code_type=AAC_32;",
        b"audio_code_type=G729_A;",
        b"audio_code_type=AAC;note=audio_code_value=2;",
        b"audio_code_type=AAC;note=G722;",
        b"x_audio_code_value=2;audio_code_value=7;",
        b"audio_code_value=7;note=audio_code_type;",
        b"audio_code_type=OPUS_16;note=G726_32;",
        b"audio_code_value=7;note=" + b"x" * (64 * 1024) + b";",
    ],
)
def test_refuses_ambiguous_or_malformed_metadata(body: bytes) -> None:
    with pytest.raises(PyEzvizError):
        parse_tts_audio_code(TtsStartReply(2, 1, 0, body))


@pytest.mark.parametrize("header", [(2, 1, 6), (2, 1, 1), (2, 2, 0), (6, 1, 0), (3, 1, 0)])
def test_requires_accepted_plain_reply(header: tuple[int, int, int]) -> None:
    with pytest.raises(PyEzvizError):
        parse_tts_audio_code(TtsStartReply(*header, b"audio_code_value=7;"))


def test_numeric_precedence_is_not_name_validation_or_codec_support() -> None:
    code = parse_tts_audio_code(
        TtsStartReply(2, 1, 0, b"audio_code_type=FUTURE;audio_code_value=12345;")
    )
    assert code == TtsAudioCode(12345, "audio_code_value")
    assert not hasattr(code, "sample_rate")
    assert not hasattr(code, "payload_type")


def test_ordinary_enum_is_not_qos_enum() -> None:
    code = parse_tts_audio_code(TtsStartReply(2, 1, 0, b"audio_code_type=G729;"))
    assert code.value == 10  # QoS/BAV's 10 is Opus, not this protocol's G729.
    code = parse_tts_audio_code(TtsStartReply(2, 1, 0, b"audio_code_type=OPUS_16;"))
    assert code.value == 20


def test_zero_is_an_explicit_code_not_absence() -> None:
    assert parse_tts_audio_code(
        TtsStartReply(2, 1, 0, b"audio_code_value=0;")
    ) == TtsAudioCode(0, "audio_code_value")


def test_metadata_bound_is_inclusive() -> None:
    prefix = b"audio_code_value=7;note="
    body = prefix + b"x" * (64 * 1024 - len(prefix) - 1) + b";"
    assert parse_tts_audio_code(TtsStartReply(2, 1, 0, body)).value == 7


def test_errors_do_not_disclose_response_content() -> None:
    marker = b"private-synthetic-marker"
    with pytest.raises(PyEzvizError) as caught:
        parse_tts_audio_code(TtsStartReply(2, 1, 0, b"audio_code_value=" + marker + b";"))
    assert marker.decode() not in str(caught.value)


def test_result_does_not_retain_unrelated_response_metadata() -> None:
    code = parse_tts_audio_code(
        TtsStartReply(2, 1, 0, b"audio_code_value=7;private=synthetic-secret;")
    )
    assert "synthetic-secret" not in repr(code)
    assert asdict(code) == {"value": 7, "source": "audio_code_value"}
