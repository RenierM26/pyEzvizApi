"""Real codec + verified loopback TLS composition; not a camera or duplex test."""

from __future__ import annotations

import socket
import ssl
import struct
from threading import Event, Timer

import pytest

from pyezvizapi.streaming.cloud._tts import (
    TtsStartParameters,
    build_tts_extended_start,
    build_tts_full_duplex_audio,
    build_tts_stop,
)
from pyezvizapi.streaming.cloud._tts_encoder import TtsPcmEncoder
from pyezvizapi.streaming.cloud._tts_media import TtsEncodedUnit, TtsMediaAssembler
from pyezvizapi.streaming.cloud._tts_session import TtsSession, TtsSessionCancelled
from pyezvizapi.streaming.cloud._tts_tls_io import adopt_verified_tts_tls
from tests.streaming._talk_tls import (
    contexts as contexts,  # noqa: PLC0414 - register the shared pytest fixture
    deadline,
    peer,
    read_exact,
    trusted as trusted,  # noqa: PLC0414 - register the shared pytest fixture
)

_HEADER = struct.Struct("!IIII")
_HOST = "relay.fixture.invalid"
_URL = "tts://relay.fixture.invalid/talk?authssn=synthetic"
_PARAMETERS = TtsStartParameters(1, 0, 3, 1700000000, "synthetic")
_UNITS = 5
_SAMPLES = 160


def _record(connection: socket.socket) -> tuple[bytes, bytes]:
    header = read_exact(connection, _HEADER.size)
    size = _HEADER.unpack(header)[3]
    assert size <= 4096
    return header, read_exact(connection, size)


@pytest.mark.parametrize("code,codec", [(1, "pcm_mulaw"), (2, "pcm_alaw")])
def test_pcm_to_tls_and_received_decode_preserve_units(  # noqa: PLR0915
    trusted: ssl.SSLContext, code: int, codec: str
) -> None:
    av = pytest.importorskip("av", minversion="19.0.0")
    pattern = [-16000, -1000, 0, 1000, 16000]
    # Rotate each unit independently: duplicate/reordered units must be visible.
    samples = [pattern[(i + i // _SAMPLES) % len(pattern)] for i in range(_SAMPLES * _UNITS)]
    pcm = struct.pack("<" + "h" * len(samples), *samples)

    def exchange(connection: socket.socket, _finish: Event) -> list[bytes]:
        header, body = _record(connection)
        assert header + body == build_tts_extended_start(
            _URL, timestamp=_PARAMETERS.timestamp, uuid=_PARAMETERS.uuid
        )
        metadata = f"audio_code_value={code};".encode("ascii")
        connection.sendall(_HEADER.pack(2, 1, 0, len(metadata)) + metadata)
        bodies: list[bytes] = []
        for _ in range(_UNITS):
            header, body = _record(connection)
            assert header + body == build_tts_full_duplex_audio(body)
            assert len(body) == _SAMPLES
            bodies.append(body)
            # Synthetic echo with deliberately fragmented TLS writes. This is
            # serial send/receive composition, not concurrent duplex scheduling.
            response = _HEADER.pack(3, 0x4100, 0, len(body)) + body
            for offset in range(0, len(response), 23):
                connection.sendall(response[offset : offset + 23])
        header, body = _record(connection)
        assert header + body == build_tts_stop(_URL)
        connection.sendall(_HEADER.pack(2, 2, 0, 0))
        return bodies

    with peer(trusted, exchange) as (tcp, result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        talk = TtsSession(io, _URL, _PARAMETERS, max_records=20, max_wire_bytes=10000)
        encoder = None
        try:
            negotiated = talk.start(timeout=3)
            encoder = TtsPcmEncoder(negotiated, sample_rate=8000, max_units=_UNITS)
            assembler = TtsMediaAssembler(negotiated)
            encoded: list[TtsEncodedUnit] = []
            for offset in range(0, len(pcm), 113):  # includes split PCM samples
                encoded.extend(encoder.feed(pcm[offset : offset + 113]))
            encoder.finish()
            assert len(encoded) == _UNITS and encoder.pending_bytes == 0
            assert len({unit.payload for unit in encoded}) == _UNITS
            received: list[TtsEncodedUnit] = []
            for unit in encoded:
                talk.send_audio(unit.payload, timeout=3)
                record = talk.read_next(timeout=3)
                assert record is not None and record.event == "audio"
                received.extend(assembler.feed(record.body))
            assembler.finish()
            outcome = talk.close(timeout=3, wait_for_stop=True)
            assert received == encoded, "received unit order or contents changed"
            assert result.result(timeout=3) == [unit.payload for unit in encoded]
            assert outcome.local_closed and outcome.stop_write_completed
            assert outcome.terminal_record is not None
            assert outcome.reason == "stop_response"
            assert not hasattr(outcome, "acknowledged")
        finally:
            if encoder is not None:
                encoder.discard()
            talk.close(timeout=3)
        decoder = av.CodecContext.create(codec, "r")
        decoder.sample_rate = 8000
        decoder.layout = "mono"
        decoded = []
        for unit in received:
            decoded.extend(decoder.decode(av.Packet(unit.payload)))
        decoded.extend(decoder.decode(None))
        assert sum(frame.samples for frame in decoded) == len(samples)
        output = [
            sample
            for frame in decoded
            for sample in struct.unpack(
                "<" + "h" * frame.samples, bytes(frame.planes[0])[: frame.samples * 2]
            )
        ]
        assert max(abs(a - b) for a, b in zip(output, samples, strict=True)) < 1024


@pytest.mark.parametrize("code,codec", [(1, "pcm_mulaw"), (2, "pcm_alaw")])
def test_pipeline_detects_first_unit_replay(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch, code: int, codec: str
) -> None:
    original = TtsSession.send_audio
    first: list[bytes] = []

    def replay(talk: TtsSession, body: bytes, *, timeout: float) -> None:
        if not first:
            first.append(body)
        original(talk, first[0], timeout=timeout)

    monkeypatch.setattr(TtsSession, "send_audio", replay)
    with pytest.raises(AssertionError, match="received unit order or contents changed"):
        test_pcm_to_tls_and_received_decode_preserve_units(trusted, code, codec)


@pytest.mark.parametrize("cancel", [False, True])
def test_tls_read_failure_preserves_primary_cause_through_failed_stop(
    trusted: ssl.SSLContext, cancel: bool
) -> None:
    def exchange(connection: socket.socket, finish: Event) -> None:
        _record(connection)
        body = b"audio_code_value=1;"
        connection.sendall(_HEADER.pack(2, 1, 0, len(body)) + body)
        finished = finish.wait(3)
        assert finished

    with peer(trusted, exchange) as (tcp, _result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        talk = TtsSession(io, _URL, _PARAMETERS, max_records=10, max_wire_bytes=1000)
        talk.start(timeout=3)
        timer = Timer(0.04, talk.cancel)
        if cancel:
            timer.start()
        try:
            with pytest.raises(TtsSessionCancelled if cancel else TimeoutError):
                talk.read_next(timeout=2 if cancel else 0.08)
            outcome = talk.close(timeout=1)
            assert outcome.primary_failure == ("cancelled" if cancel else "timeout")
            # TLS was invalidated, so best-effort STOP cannot be written. The
            # secondary failure does not erase the primary operation cause.
            assert outcome.reason == "failed" and outcome.local_closed
            assert outcome.stop_attempted and not outcome.stop_write_completed
            repeated_close = talk.close(timeout=1)
            assert repeated_close is outcome
        finally:
            timer.cancel()
            if cancel:
                timer.join(1)
            talk.close(timeout=1)
