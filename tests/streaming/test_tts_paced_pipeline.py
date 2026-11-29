"""Independent real-codec lifecycle over synthetic loopback TLS; no camera."""

from __future__ import annotations

from collections.abc import Callable
import socket
import ssl
import struct
from threading import Event
import time

import pytest

from pyezvizapi.streaming.cloud._tts import (
    TtsStartParameters,
    build_tts_extended_start,
    build_tts_full_duplex_audio,
    build_tts_stop,
)
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode
from pyezvizapi.streaming.cloud._tts_duplex import TtsDuplexLimits
from pyezvizapi.streaming.cloud._tts_media import TtsMediaAssembler
from pyezvizapi.streaming.cloud._tts_paced import TtsPacedOutcome, exchange_tts_paced
from pyezvizapi.streaming.cloud._tts_tls_io import adopt_verified_tts_tls
from tests.streaming.test_tts_duplex_pipeline import _encode, _read_record
from tests.streaming.test_tts_tls_io import (
    contexts as contexts,  # noqa: PLC0414
    deadline,
    peer,
    trusted as trusted,  # noqa: PLC0414
)

_HEADER = struct.Struct("!IIII")
_URL = "tts://relay.fixture.invalid/talk?authssn=synthetic"
_PARAMETERS = TtsStartParameters(1, 0, 1, 1700000000, "synthetic")
_SENT = 5
_RECEIVED = 7
_DURATION = 0.02
_TOLERANCE = 0.003


def _run[T](
    trusted: ssl.SSLContext,
    server: Callable[[socket.socket, Event], T],
    outgoing: tuple[bytes, ...],
    code: TtsAudioCode,
    cancelled: Event | None = None,
) -> tuple[TtsPacedOutcome, T]:
    cancel = cancelled if cancelled is not None else Event()
    with peer(trusted, server) as (tcp, result):
        end = deadline()
        io = adopt_verified_tts_tls(tcp, "relay.fixture.invalid", deadline=end, cancelled=cancel)
        try:
            outcome = exchange_tts_paced(
                io,
                _URL,
                outgoing,
                timestamp=_PARAMETERS.timestamp,
                uuid=_PARAMETERS.uuid,
                audio_code=code,
                mode="tls_plain",
                limits=TtsDuplexLimits(
                    max_inbound_records=_RECEIVED + 2,
                    max_inbound_bytes=4096,
                    max_outbound_records=len(outgoing) + 2,
                    max_outbound_bytes=4096,
                ),
                deadline=end,
                cancelled=cancel,
                # Allow loaded CI scheduling; deterministic tests enforce the
                # strict default and cumulative lateness. This never relaxes
                # minimum spacing or the final-duration STOP guard.
                max_lateness=0.5,
            )
        finally:
            io.close(deadline())
        observed = result.result(timeout=3)
        assert observed is not None
        return outcome, observed


def _decode_g711(code: TtsAudioCode, audio: tuple[bytes, ...]) -> list[int]:
    av = pytest.importorskip("av", minversion="19.0.0")
    assembler = TtsMediaAssembler(code)
    units = [unit for body in audio for unit in assembler.feed(body)]
    assembler.finish()
    decoder = av.CodecContext.create("pcm_mulaw" if code.value == 1 else "pcm_alaw", "r")
    decoder.sample_rate = 8000
    decoder.layout = "mono"
    decoded = [frame for unit in units for frame in decoder.decode(av.Packet(unit.payload))]
    decoded.extend(decoder.decode(None))
    return [
        sample
        for frame in decoded
        for sample in struct.unpack(
            "<" + "h" * frame.samples, bytes(frame.planes[0])[: frame.samples * 2]
        )
    ]


@pytest.mark.parametrize("code", [1, 2])
def test_paced_real_g711_lifecycle(trusted: ssl.SSLContext, code: int) -> None:
    explicit = TtsAudioCode(code, "audio_code_value")
    outgoing, _ = _encode(explicit, _SENT, 0)
    incoming, expected_pcm = _encode(explicit, _RECEIVED, 1)
    start = build_tts_extended_start(_URL, timestamp=_PARAMETERS.timestamp, uuid=_PARAMETERS.uuid)
    stop = build_tts_stop(_URL)
    metadata = f"audio_code_value={code};".encode("ascii")

    def server(connection: socket.socket, _finish: Event) -> tuple[list[bytes], list[float]]:
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        assert _read_record(connection) == start
        # START delay must not consume the media anchor or cause catch-up.
        time.sleep(0.04)
        accepted_at = time.monotonic()
        connection.sendall(_HEADER.pack(2, 1, 0, len(metadata)) + metadata)
        for body in incoming[:2]:
            connection.sendall(build_tts_full_duplex_audio(body))
        sent, observed = [], []
        for _ in outgoing:
            sent.append(_read_record(connection))
            observed.append(time.monotonic() - accepted_at)
        # Independent additional audio arrives after upload, before STOP.
        for body in incoming[2:]:
            wire = build_tts_full_duplex_audio(body)
            for offset in range(0, len(wire), 29):
                connection.sendall(wire[offset : offset + 29])
        assert _read_record(connection) == stop
        observed.append(time.monotonic() - accepted_at)
        connection.sendall(_HEADER.pack(2, 2, 7, 0))
        return sent, observed

    outcome, peer_result = _run(trusted, server, outgoing, explicit)
    sent, observed = peer_result
    assert sent == [build_tts_full_duplex_audio(body) for body in outgoing], (
        "outbound unit order or contents changed"
    )
    for index, elapsed in enumerate(observed):
        assert elapsed >= index * _DURATION - _TOLERANCE, "audio or STOP sent too early"
    audio = tuple(record.body for record in outcome.records if record.event == "audio")
    assert audio == incoming, "inbound unit order or contents changed"
    actual = _decode_g711(explicit, audio)
    assert len(actual) == len(expected_pcm)
    assert max(abs(a - b) for a, b in zip(actual, expected_pcm, strict=True)) < 1024
    assert outcome.reason == "stop_response"
    assert outcome.start_write_completed and outcome.start_response_accepted
    assert outcome.codec_matched and outcome.outbound_intact
    assert outcome.sent_audio_records == _SENT
    assert outcome.sent_audio_bytes == sum(map(len, outgoing))
    assert outcome.sent_records == _SENT + 2
    assert outcome.sent_bytes == len(start) + len(stop) + sum(map(len, sent))
    assert outcome.stop_attempted and outcome.stop_write_completed
    assert outcome.local_closed
    assert outcome.records[-1].status == 7
    assert outcome.records[-1].event == "stop_response"
    assert not hasattr(outcome, "acknowledged")


@pytest.mark.parametrize("code", [1, 2])
def test_paced_pipeline_detects_replayed_outbound_unit(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    from pyezvizapi.streaming.cloud import _tts_paced  # noqa: PLC0415

    first: list[bytes] = []

    def replay(body: bytes) -> bytes:
        if not first:
            first.append(body)
        return build_tts_full_duplex_audio(first[0])

    monkeypatch.setattr(_tts_paced, "build_tts_full_duplex_audio", replay)
    with pytest.raises(AssertionError, match="outbound unit order or contents changed"):
        test_paced_real_g711_lifecycle(trusted, code)


@pytest.mark.parametrize("code", [1, 2])
def test_paced_tls_codec_mismatch_closes_without_media_or_stop(
    trusted: ssl.SSLContext, code: int
) -> None:
    explicit = TtsAudioCode(code, "audio_code_value")
    outgoing, _ = _encode(explicit, _SENT, 0)
    metadata = f"audio_code_value={3 - code};".encode("ascii")

    def server(connection: socket.socket, _finish: Event) -> bytes:
        assert _read_record(connection) == build_tts_extended_start(
            _URL, timestamp=_PARAMETERS.timestamp, uuid=_PARAMETERS.uuid
        )
        connection.sendall(_HEADER.pack(2, 1, 0, len(metadata)) + metadata)
        return connection.recv(1)

    outcome, after_start = _run(trusted, server, outgoing, explicit)
    assert after_start == b""  # noqa: PLR2004 - EOF, not an audio record
    assert outcome.reason == "codec_mismatch"
    assert outcome.start_write_completed and outcome.start_response_accepted
    assert not outcome.codec_matched
    assert outcome.sent_audio_records == 0
    assert not outcome.stop_attempted and not outcome.stop_write_completed
    assert outcome.local_closed


@pytest.mark.parametrize("code", [1, 2])
@pytest.mark.parametrize("peer_delay", [0.0, 0.15])
def test_paced_tls_cancellation_closes_without_stop(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch, code: int, peer_delay: float
) -> None:
    from pyezvizapi.streaming.cloud import _tts_paced  # noqa: PLC0415

    explicit = TtsAudioCode(code, "audio_code_value")
    outgoing, _ = _encode(explicit, _SENT, 0)
    metadata = f"audio_code_value={code};".encode("ascii")
    cancelled = Event()
    frame_sent = _tts_paced._PacedPump._frame_sent  # noqa: SLF001

    def synchronized_frame_sent(pump: _tts_paced._PacedPump) -> None:
        frame_sent(pump)
        if pump.sent_audio_records == 1:
            # Test-only rendezvous after the actual SSL write: a descheduled
            # peer cannot let the entire finite call finish before cancellation.
            assert cancelled.wait(1.0), "peer did not cancel after first audio"

    monkeypatch.setattr(_tts_paced._PacedPump, "_frame_sent", synchronized_frame_sent)  # noqa: SLF001

    def server(connection: socket.socket, _finish: Event) -> bytes:
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        assert _read_record(connection) == build_tts_extended_start(
            _URL, timestamp=_PARAMETERS.timestamp, uuid=_PARAMETERS.uuid
        )
        connection.sendall(_HEADER.pack(2, 1, 0, len(metadata)) + metadata)
        first = _read_record(connection)
        assert first == build_tts_full_duplex_audio(outgoing[0])
        time.sleep(peer_delay)
        cancelled.set()
        # The rendezvous makes cancellation occur before a second write even
        # when the peer takes longer than the whole nominal audio duration.
        trailing = bytearray()
        while part := connection.recv(4096):
            trailing.extend(part)
        return first + trailing

    outcome, sent = _run(trusted, server, outgoing, explicit, cancelled)
    assert outcome.reason == "cancelled" and outcome.local_closed
    assert outcome.codec_matched
    assert outcome.sent_audio_records == 1
    assert not outcome.stop_attempted and not outcome.stop_write_completed
    assert sent == b"".join(
        build_tts_full_duplex_audio(body) for body in outgoing[: outcome.sent_audio_records]
    )
    assert outcome.outbound_intact
