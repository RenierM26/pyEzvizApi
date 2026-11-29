"""Real G.711 over independent loopback TLS flows; no camera or drain claim."""

from __future__ import annotations

import socket
import ssl
import struct
from threading import Event

import pytest

from pyezvizapi.streaming.cloud._tts import (
    build_tts_extended_start,
    build_tts_full_duplex_audio,
    read_tts_start_reply,
)
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode, parse_tts_audio_code
from pyezvizapi.streaming.cloud._tts_duplex import TtsDuplexLimits, exchange_tts_tls
from pyezvizapi.streaming.cloud._tts_encoder import TtsPcmEncoder
from pyezvizapi.streaming.cloud._tts_media import TtsMediaAssembler
from pyezvizapi.streaming.cloud._tts_tls_io import adopt_verified_tts_tls
from tests.streaming.test_tts_tls_io import (
    contexts as contexts,  # noqa: PLC0414
    deadline,
    peer,
    read_exact,
    trusted as trusted,  # noqa: PLC0414
)

_HEADER = struct.Struct("!IIII")
_SAMPLES = 160
_SENT = 5
_RECEIVED = 7


def _encode(code: TtsAudioCode, count: int, direction: int) -> tuple[tuple[bytes, ...], list[int]]:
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


def _read_record(connection: socket.socket) -> bytes:
    header = read_exact(connection, _HEADER.size)
    size = _HEADER.unpack(header)[3]
    assert size <= 4096
    return header + read_exact(connection, size)


@pytest.mark.parametrize("code,codec", [(1, "pcm_mulaw"), (2, "pcm_alaw")])
def test_independent_g711_streams_join_verified_tls(
    trusted: ssl.SSLContext, code: int, codec: str
) -> None:
    av = pytest.importorskip("av", minversion="19.0.0")
    explicit = TtsAudioCode(code, "audio_code_value")
    outgoing, _ = _encode(explicit, _SENT, 0)
    incoming, expected_pcm = _encode(explicit, _RECEIVED, 1)
    assert not set(outgoing) & set(incoming)
    start = build_tts_extended_start(
        "tts://relay.fixture.invalid/talk?authssn=synthetic",
        timestamp=1700000000,
        uuid="synthetic",
    )
    metadata = f"audio_code_value={code};".encode("ascii")

    def server(connection: socket.socket, _finish: Event) -> list[bytes]:
        assert _read_record(connection) == start
        connection.sendall(_HEADER.pack(2, 1, 0, len(metadata)) + metadata)
        # Independent receive flow; two incoming units precede any outgoing
        # read. Later receive units wait for ALL sends, not one echo per send.
        for body in incoming[:2]:
            connection.sendall(build_tts_full_duplex_audio(body))
        sent = [_read_record(connection) for _ in outgoing]
        for body in incoming[2:]:
            wire = build_tts_full_duplex_audio(body)
            for offset in range(0, len(wire), 29):
                connection.sendall(wire[offset : offset + 29])
        connection.sendall(_HEADER.pack(2, 2, 0, 0))
        return sent

    with peer(trusted, server) as (tcp, received_by_peer):
        cancelled = Event()
        io = adopt_verified_tts_tls(
            tcp, "relay.fixture.invalid", deadline=deadline(), cancelled=cancelled
        )
        try:
            limit = deadline()
            io.sendall(start, limit, cancelled)
            reply = read_tts_start_reply(lambda size: io.recv(size, limit, cancelled))
            assert reply is not None and (reply.kind, reply.selector, reply.status) == (2, 1, 0)
            negotiated = parse_tts_audio_code(reply)
            assert negotiated == explicit
            outcome = exchange_tts_tls(
                io,
                outgoing,
                mode="tls_plain",
                limits=TtsDuplexLimits(
                    max_inbound_records=_RECEIVED + 1,
                    max_inbound_bytes=(_HEADER.size + _SAMPLES) * _RECEIVED + _HEADER.size,
                    max_outbound_records=_SENT,
                    max_outbound_bytes=(_HEADER.size + _SAMPLES) * _SENT,
                ),
                deadline=deadline(),
                cancelled=cancelled,
            )
            assert outcome.reason == "stop_response" and outcome.local_closed
            assert outcome.sent_records == _SENT and outcome.outbound_intact
            assert outcome.sent_bytes == sum(_HEADER.size + len(body) for body in outgoing)
            assert received_by_peer.result(timeout=3) == [
                build_tts_full_duplex_audio(body) for body in outgoing
            ], "outbound unit order or contents changed"
            audio = tuple(record.body for record in outcome.records if record.event == "audio")
            assert audio == incoming, "inbound unit order or contents changed"
            assert outcome.records[-1].event == "stop_response"
            assert not hasattr(outcome, "acknowledged")
            assembler = TtsMediaAssembler(negotiated)
            units = [unit for body in audio for unit in assembler.feed(body)]
            assembler.finish()
            decoder = av.CodecContext.create(codec, "r")
            decoder.sample_rate = 8000
            decoder.layout = "mono"
            decoded = [frame for unit in units for frame in decoder.decode(av.Packet(unit.payload))]
            decoded.extend(decoder.decode(None))
            actual = [
                sample
                for frame in decoded
                for sample in struct.unpack(
                    "<" + "h" * frame.samples, bytes(frame.planes[0])[: frame.samples * 2]
                )
            ]
            assert len(actual) == len(expected_pcm)
            assert max(abs(a - b) for a, b in zip(actual, expected_pcm, strict=True)) < 1024
        finally:
            io.close(deadline())


@pytest.mark.parametrize("code,codec", [(1, "pcm_mulaw"), (2, "pcm_alaw")])
def test_duplex_pipeline_detects_replayed_outbound_unit(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch, code: int, codec: str
) -> None:
    from pyezvizapi.streaming.cloud import _tts_duplex  # noqa: PLC0415

    first: list[bytes] = []

    def replay(body: bytes) -> bytes:
        if not first:
            first.append(body)
        return build_tts_full_duplex_audio(first[0])

    monkeypatch.setattr(_tts_duplex, "build_tts_full_duplex_audio", replay)
    with pytest.raises(AssertionError, match="outbound unit order or contents changed"):
        test_independent_g711_streams_join_verified_tls(trusted, code, codec)
