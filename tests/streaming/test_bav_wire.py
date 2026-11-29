"""Offline validation of the ordinary BAV STS and inner AAC wire subset."""

from __future__ import annotations

from struct import pack
from typing import cast

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._bav_wire import (
    BavAacRtp,
    BavStsCommand,
    BavStsError,
    BavStsFrame,
    BavStsReader,
)

_START_FIELD = b"test"
_START = BavStsFrame(BavStsCommand.START, 1, ((0x91, _START_FIELD), (0x92, b"\x01\x02")))
_EMPTY = BavStsFrame(BavStsCommand.STOP_REPLY, 1, ())
_LARGE = BavStsFrame(BavStsCommand.JOIN_REPLY, 0xA1B2C3D4, ((0x93, b"z" * 4093),))
_RTP = BavAacRtp(104, True, 65535, 0xFFFFFF00, 0x22334455, b"synthetic-au")
_PREFIX = b"$\x01\x00\x00"


@pytest.mark.parametrize(
    ("command", "hex_record", "last_field"),
    [
        (
            BavStsCommand.START,
            "240100000001005100000001010001020200010103000102040001030b000400002400"
            "0600040000200005000400001c00210004000038003c000212004800010041000400"
            "0040004b0004000044005d0004000000015f000400000001",
            (0x5F, b"\x00\x00\x00\x01"),
        ),
        (
            BavStsCommand.JOIN,
            "2401000000030051000000014800010001000102030001020400010305000400001c00"
            "0b00040000240006000400002000210004000038003c000212004100040000400053"
            "0001005c0004000000015d0004000000015f000400000001",
            (0x5F, b"\x00\x00\x00\x01"),
        ),
        (
            BavStsCommand.STOP,
            "240100000005002f0000000101000102020001010b00040000240005000400001c00"
            "06000400002000130004000034000d00040000280004000103",
            (0x04, b"\x03"),
        ),
    ],
)
def test_synthetic_native_sts_writer_vectors(
    command: BavStsCommand, hex_record: str, last_field: tuple[int, bytes]
) -> None:
    # Native 7.6.9.1104 ARM64 isolated writer, synthetic fields, word 1.
    wire = bytes.fromhex(hex_record)
    reader = BavStsReader()
    assert reader.feed(wire[:11]) == []
    (frame,) = reader.feed(wire[11:])
    reader.finish()
    assert (frame.command, frame.word, frame.fields[-1]) == (command, 1, last_field)
    assert frame.encode() == wire


def test_reference_control_layout_and_empty_value_omission() -> None:
    expected = bytes.fromhex(
        "24 01 00 00 00 01 00 0c 00 00 00 01 91 00 04 74 65 73 74 92 00 02 01 02"
    )
    assert _START.encode() == expected
    assert BavStsFrame(BavStsCommand.START, 1, (*_START.fields, (0x99, b""))).encode() == expected
    assert _START.require_one(0x91, size=4) == _START_FIELD
    assert "test" not in repr(_START)
    assert "synthetic-au" not in repr(_RTP)


@pytest.mark.parametrize("chunk_size", [1, 2, 7, 12, 127, 4096, 65535])
def test_streaming_coalesced_frames(chunk_size: int) -> None:
    frames = [_START, _EMPTY, _LARGE, _EMPTY, _START]
    stream = b"".join(frame.encode() for frame in frames)
    reader = BavStsReader()
    assert reader.feed(b"") == []
    received = [
        frame
        for offset in range(0, len(stream), chunk_size)
        for frame in reader.feed(stream[offset : offset + chunk_size])
    ]
    reader.finish()
    assert received == frames


@pytest.mark.parametrize("cut", range(1, len(_START.encode())))
def test_mid_record_eof(cut: int) -> None:
    reader = BavStsReader()
    assert reader.feed(_START.encode()[:cut]) == []
    with pytest.raises(BavStsError, match="Incomplete"):
        reader.finish()
    with pytest.raises(BavStsError, match="closed"):
        reader.feed(_START.encode())


@pytest.mark.parametrize(
    "payload",
    [b"\x01", b"\x01\x00", b"\x01\x00\x00", b"\x01\x00\x05x", b"\x01\x00\x01xy"],
)
def test_malformed_attribute_poisoning(payload: bytes) -> None:
    wire = pack("!4sHHI", _PREFIX, BavStsCommand.JOIN_REPLY, len(payload), 1) + payload
    reader = BavStsReader()
    with pytest.raises(BavStsError, match="attribute"):
        reader.feed(_EMPTY.encode() + wire)
    with pytest.raises(BavStsError, match="closed"):
        reader.feed(_START.encode())


@pytest.mark.parametrize(
    "wire",
    [
        b"\x24\x00\x00\x00" + _START.encode()[4:],
        bytes.fromhex("24 01 00 00 01 3f 00 00 00 00 00 01"),  # VTM command
        bytes.fromhex("24 01 00 00 00 07 00 00 00 00 00 01"),  # Outside the modeled subset
    ],
)
def test_rejects_other_command_families(wire: bytes) -> None:
    with pytest.raises(BavStsError, match="Unsupported"):
        BavStsReader().feed(wire)


def test_length_boundaries() -> None:
    with pytest.raises(BavStsError, match="reader limit"):
        BavStsReader(max_body=100).feed(_LARGE.encode()[:12])
    assert BavStsReader(max_body=0).feed(_EMPTY.encode()) == [_EMPTY]
    maxed = BavStsFrame(BavStsCommand.START, 1, ((255, b"x" * 65532),))
    assert BavStsReader().feed(maxed.encode()) == [maxed]
    with pytest.raises(BavStsError, match="exceeds"):
        BavStsFrame(BavStsCommand.START, 1, ((255, b"x" * 65533),)).encode()


def test_duplicate_fields_are_preserved_and_must_not_be_selected_as_unique() -> None:
    frame = BavStsFrame(BavStsCommand.START_REPLY, 1, ((1, b"a"), (1, b"b"), (2, b"c")))
    assert BavStsReader().feed(frame.encode()) == [frame]
    for kind in (1, 2, 3):
        with pytest.raises(BavStsError, match="attribute"):
            frame.require_one(kind, size=2)


@pytest.mark.parametrize("word", [-1, 1 << 32, cast(int, True)])
def test_rejects_invalid_control_word(word: int) -> None:
    with pytest.raises(ValueError, match="unsigned 32"):
        BavStsFrame(BavStsCommand.START, word, ()).encode()


@pytest.mark.parametrize("extension", [None, 0, 86, 255])
def test_synthetic_aac_rtp_writer_vectors(extension: int | None) -> None:
    au = bytes.fromhex("00 ff 24 00")
    frame = BavAacRtp(104, True, 65535, 0xFFFFFF00, 0x22334455, au, extension)
    extra = b"" if extension is None else bytes.fromhex("be de 00 01 20") + bytes((extension, 0, 0))
    expected = (
        (b"\x80" if extension is None else b"\x90")
        + bytes.fromhex("e8 ff ff ff ff ff 00 22 33 44 55")
        + extra
        + bytes.fromhex("00 10 00 20 00 ff 24 00")
    )
    assert frame.encode() == expected
    assert BavAacRtp.decode(expected, payload_type=104) == frame


@pytest.mark.parametrize("index,mask", [(0, 0xC0), (0, 0x20), (0, 1), (1, 1), (13, 1), (15, 1)])
def test_rejects_rtp_profile_mismatch(index: int, mask: int) -> None:
    invalid = bytearray(_RTP.encode())
    invalid[index] ^= mask
    with pytest.raises(PyEzvizError):
        BavAacRtp.decode(bytes(invalid), payload_type=104)


@pytest.mark.parametrize("index,mask", [(13, 1), (15, 1), (16, 0x10), (18, 1)])
def test_rejects_rtp_extension_mismatch(index: int, mask: int) -> None:
    invalid = bytearray(BavAacRtp(104, True, 0, 0, 0, b"synthetic", 86).encode())
    invalid[index] ^= mask
    with pytest.raises(PyEzvizError):
        BavAacRtp.decode(bytes(invalid), payload_type=104)


def test_aac_size_and_negotiated_payload_type() -> None:
    frame = BavAacRtp(95, False, 0, 0, 0, b"x" * 8191, 0)
    assert BavAacRtp.decode(frame.encode(), payload_type=95) == frame
    with pytest.raises(PyEzvizError, match="payload type"):
        BavAacRtp.decode(frame.encode(), payload_type=104)
    for au in (b"", b"x" * 8192):
        with pytest.raises(ValueError, match="access unit"):
            BavAacRtp(95, False, 0, 0, 0, au).encode()
