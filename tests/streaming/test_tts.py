"""Offline vectors for the ordinary Talk path, without real credentials or I/O."""

from __future__ import annotations

from io import BytesIO
import struct

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import (
    TtsRelay,
    TtsStartParameters,
    TtsStartReply,
    build_tts_extended_start,
    build_tts_full_duplex_audio,
    build_tts_stop,
    build_tts_tls_url,
    device_tts_relay,
    parse_tts_single_token,
    read_tts_start_reply,
)


@pytest.fixture
def inventory() -> dict:
    return {
        "meta": {"code": 200},
        "deviceInfos": [
            {"deviceSerial": "CAM-OTHER", "supportExt": {"964": "3"}},
            {"deviceSerial": "CAM-FIXTURE", "supportExt": '{"287":"0","964":"6"}'},
        ],
        "TTS": {
            "CAM-OTHER": {"domain": "other.ezvizlife.com", "port": 4554, "tlsPort": 4553},
            "CAM-FIXTURE": {
                "domain": "Tts-Fixture.EzvizLife.Com",
                "externalIp": "192.0.2.10",
                "port": "8664",
                "tlsPort": 8663,
                "publicKey": "unused-fixture",
            },
        },
    }


def test_exact_device_does_not_borrow_ordinary_tls_mode(inventory: dict) -> None:
    relay = device_tts_relay(inventory, "CAM-FIXTURE")
    assert relay == TtsRelay("tts-fixture.ezvizlife.com", 8664, 8663, False, "CAM-FIXTURE")
    assert relay.tls_candidate is None


@pytest.mark.parametrize("support", [{"964": "1,3,6"}, '{"support_tls_media":"3"}'])
def test_only_explicit_mode_and_port_are_tls_candidates(inventory: dict, support: object) -> None:
    inventory["deviceInfos"][1]["supportExt"] = support
    relay = device_tts_relay(inventory, "CAM-FIXTURE")
    assert relay is not None
    assert relay.tls_candidate == ("tts-fixture.ezvizlife.com", 8663)
    inventory["TTS"]["CAM-FIXTURE"].pop("tlsPort")
    relay = device_tts_relay(inventory, "CAM-FIXTURE")
    assert relay is not None
    assert relay.tls_candidate is None


@pytest.mark.parametrize("support", [None, "{", 3, {"964": "13,6"}, {"964": "6, 3"}])
def test_missing_or_unrecognized_mode_is_not_tls_eligibility(
    inventory: dict,
    support: object,
) -> None:
    inventory["deviceInfos"][1]["supportExt"] = support
    relay = device_tts_relay(inventory, "CAM-FIXTURE")
    assert relay is not None
    assert relay.tls_candidate is None


@pytest.mark.parametrize("serial", ["unknown", "cam-fixture", ""])
def test_relay_requires_exact_device(inventory: dict, serial: str) -> None:
    assert device_tts_relay(inventory, serial) is None


def test_relay_does_not_choose_duplicate_or_unsuccessful_device(inventory: dict) -> None:
    row = inventory["deviceInfos"][1]
    inventory["deviceInfos"].append(row.copy())
    assert device_tts_relay(inventory, "CAM-FIXTURE") is None
    inventory["deviceInfos"].pop()
    inventory["meta"]["code"] = 401
    assert device_tts_relay(inventory, "CAM-FIXTURE") is None


@pytest.mark.parametrize(
    "domain",
    [
        None, "127.0.0.1", "192.0.2.10", "https://tts.ezvizlife.com",
        "tts.ezvizlife.com.evil.test", "evil.test@tts.ezvizlife.com",
        "tts..ezvizlife.com", "tts-.ezvizlife.com", "tts.ezvizlife.com:8663",
        "tts.ezvizlife.com/path",
    ],
)
def test_no_ip_or_other_hostname_fallback(inventory: dict, domain: object) -> None:
    inventory["TTS"]["CAM-FIXTURE"]["domain"] = domain
    assert device_tts_relay(inventory, "CAM-FIXTURE") is None


@pytest.mark.parametrize("port", [None, 0, True, 65536, 8663.0, "+8663", "8663 "])
def test_invalid_tls_port_cannot_fall_back(inventory: dict, port: object) -> None:
    inventory["deviceInfos"][1]["supportExt"] = {"964": "3"}
    inventory["TTS"]["CAM-FIXTURE"]["tlsPort"] = port
    relay = device_tts_relay(inventory, "CAM-FIXTURE")
    assert relay == TtsRelay("tts-fixture.ezvizlife.com", 8664, None, True, "CAM-FIXTURE")
    assert relay.tls_candidate is None


def test_extended_start_has_native_byte_layout() -> None:
    url = "tts://relay.invalid:8664/talk?dev=fixture"
    body = b'{\r\n"url":"tts://relay.invalid:8664/talk?dev=fixture",\r\n'
    body += b'"timestamp":"4294967296",\r\n"uuid":"fixture-client"\r\n}'
    assert build_tts_extended_start(
        url, timestamp=4294967296, uuid="fixture-client",
    ) == bytes.fromhex("0000000100000004000000000000006c") + body


@pytest.mark.parametrize(
    ("url", "timestamp", "uuid"),
    [
        ("https://relay.invalid", 1, "id"),
        ('tts://relay.invalid/?text="broken"', 1, "id"),
        ("tts://relay.invalid/\r\n", 1, "id"),
        ("tts://relay.invalid/" + "x" * 1024, 1, "id"),
        ("tts://relay.invalid", 1, "é"),
        ("tts://relay.invalid", 1, "a" * 129),
        ("tts://relay.invalid", 1, r"id\name"),
        ("tts://relay.invalid", 1, ""),
        ("tts://relay.invalid", 0, "id"),
        ("tts://relay.invalid", True, "id"),
        ("tts://relay.invalid", 1 << 64, "id"),
    ],
)
def test_start_rejects_non_native_or_unsafe_json_fields(
    url: str,
    timestamp: int,
    uuid: str,
) -> None:
    with pytest.raises(ValueError, match="ordinary Talk"):
        build_tts_extended_start(url, timestamp=timestamp, uuid=uuid)


def test_stop_and_full_duplex_audio_are_not_rtp() -> None:
    assert build_tts_stop("tts://relay.invalid/talk") == bytes.fromhex(
        "00000001000000020000000000000018",
    ) + b"tts://relay.invalid/talk"
    assert build_tts_full_duplex_audio(b"\x00\x88\xff") == bytes.fromhex(
        "00000003000041000000000000000003",
    ) + b"\x00\x88\xff"


@pytest.mark.parametrize("url", ["tts://", "tts://relay.invalid\0ignored", "tts://" + "x" * 1024])
def test_stop_url_does_not_use_c_string_truncation(url: str) -> None:
    with pytest.raises(ValueError, match="ordinary Talk URL"):
        build_tts_stop(url)


@pytest.mark.parametrize("size", [0, (1024 * 1024) + 1])
def test_audio_rejects_out_of_range_size(size: int) -> None:
    with pytest.raises(ValueError, match="audio size"):
        build_tts_full_duplex_audio(b"x" * size)


def test_reply_can_be_split_or_buffered_without_reading_following_message() -> None:
    stream = BytesIO(
        struct.pack("!IIII", 2, 1, 6, 3) + b"dst" + struct.pack("!IIII", 4, 4, 0, 0),
    )

    def fragmented(size: int) -> bytes:
        return stream.read(min(2, size))

    reply = read_tts_start_reply(fragmented)
    assert reply == TtsStartReply(2, 1, 6, b"dst")
    assert "dst" not in repr(reply)
    assert read_tts_start_reply(fragmented) == TtsStartReply(4, 4, 0, b"")
    assert read_tts_start_reply(fragmented) is None


@pytest.mark.parametrize("wire", [b"\x00", struct.pack("!IIII", 2, 4, 0, 2)])
def test_reply_eof_inside_frame_is_an_error(wire: bytes) -> None:
    with pytest.raises(PyEzvizError, match="Truncated"):
        read_tts_start_reply(BytesIO(wire).read)


@pytest.mark.parametrize(("kind", "size"), [(1, 4), (2, 0xFFFFFFFF)])
def test_invalid_header_does_not_read_body(kind: int, size: int) -> None:
    stream = BytesIO(struct.pack("!IIII", kind, 4, 0, size) + b"unused")
    with pytest.raises(PyEzvizError, match=r"kind|size"):
        read_tts_start_reply(stream.read)
    assert stream.tell() == 16


def test_faulty_reader_cannot_overrun_the_record() -> None:
    with pytest.raises(PyEzvizError, match="requested size"):
        read_tts_start_reply(lambda size: b"x" * (size + 1))


def test_ordinary_token_and_tls_url_follow_the_legacy_contract() -> None:
    token = parse_tts_single_token(
        {"resultCode": 0, "expiredTime": 300, "tokenArray": ["fixture+v/1=="]}
    )
    relay = TtsRelay("tts-fixture.ezvizlife.com", 8664, 8663, True, "CAM-FIXTURE")
    parameters = TtsStartParameters(1, 0, 3, 1700000000, "test-client")

    assert build_tts_tls_url(relay, parameters, token) == (
        "tts://tts-fixture.ezvizlife.com:8663/talk?dev=CAM-FIXTURE&chann=1"
        "&encodetype=0&authssn=fixture+v/1==&cln=1&talktype=3"
    )


@pytest.mark.parametrize(
    "response",
    [
        {"meta": {"code": 200}, "tokenArray": ["fixture"]},
        {"resultCode": 2, "resultDes": "private", "tokenArray": ["fixture"]},
        {"resultCode": False, "tokenArray": ["fixture"]},
        {"resultCode": 0, "tokenArray": []},
        {"resultCode": 0, "tokenArray": ["fixture", "extra"]},
        {"resultCode": 0, "tokenArray": ["fixture&unexpected=private"]},
        {"resultCode": 0, "tokenArray": ["private\n"]},
        {"resultCode": 0, "tokenArray": ["x" * 769]},
        {"resultCode": 0, "tokenArray": [123]},
    ],
)
def test_ordinary_token_rejects_wrong_envelopes_or_unsafe_values(response: dict) -> None:
    with pytest.raises(PyEzvizError) as exc:
        parse_tts_single_token(response)
    assert "private" not in str(exc.value)


@pytest.mark.parametrize(
    "values",
    [(-1, 0, 0, 123, "fixture"), (1, 1 << 31, 0, 123, "fixture"), (1, 0, 3, 0, "fixture")],
)
def test_ordinary_start_requires_explicit_valid_start_parameters(
    values: tuple[int, int, int, int, str],
) -> None:
    with pytest.raises(ValueError, match="Invalid ordinary Talk"):
        TtsStartParameters(*values)
