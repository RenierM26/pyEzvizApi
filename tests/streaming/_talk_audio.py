"""Synthetic G.711 units and independent wire reads for Talk pipeline tests."""

import socket
import struct

from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode
from pyezvizapi.streaming.cloud._tts_encoder import TtsPcmEncoder
from tests.streaming._talk_tls import read_exact

_HEADER = struct.Struct("!IIII")
_SAMPLES = 160


def encode_g711(
    code: TtsAudioCode, count: int, direction: int
) -> tuple[tuple[bytes, ...], list[int]]:
    samples = [
        ((index * 193 + (index // _SAMPLES) * 3001 + direction * 7001) % 30000) - 15000
        for index in range(count * _SAMPLES)
    ]
    pcm = struct.pack("<" + "h" * len(samples), *samples)
    encoder = TtsPcmEncoder(code, sample_rate=8000, max_units=count)
    try:
        units = encoder.feed(pcm)
        encoder.finish()
        assert len(units) == count and len({unit.payload for unit in units}) == count
        return tuple(unit.payload for unit in units), samples
    finally:
        encoder.discard()


def read_record(connection: socket.socket) -> bytes:
    header = read_exact(connection, _HEADER.size)
    size = _HEADER.unpack(header)[3]
    assert size <= 4096
    return header + read_exact(connection, size)
