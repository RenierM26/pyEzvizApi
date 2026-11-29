"""Synthetic, socket-free receive ownership and no-downgrade demux tests."""

from __future__ import annotations

from io import BytesIO
import struct

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts_demux import TtsRecordDemux


def frame(kind: int, selector: int, status: int, body: bytes = b"") -> bytes:
    return struct.pack("!IIII", kind, selector, status, len(body)) + body


def owner(stream: BytesIO, **kwargs) -> TtsRecordDemux:
    return TtsRecordDemux(
        stream.read,
        mode=kwargs.get("mode", "tls_plain"),
        max_records=kwargs.get("max_records", 20),
        max_wire_bytes=kwargs.get("max_wire_bytes", 100_000),
    )


@pytest.mark.parametrize("fragment", [1, 3, 7, 16, 4096])
def test_interleaved_tls_controls_media_and_stop_preserve_every_record(fragment: int) -> None:
    wires = [
        frame(3, 0x4100, 91, b"audio-one"),
        frame(2, 5, 43, b"opaque-mic"),
        frame(3, 0xFFFFFFFF, 0xFFFFFFFF, b"audio-two"),
        frame(2, 2, 99),
    ]
    stream = BytesIO(b"".join(wires) + b"not-read-after-stop")
    demux = TtsRecordDemux(
        lambda size: stream.read(min(size, fragment)),
        mode="tls_plain",
        max_records=4,
        max_wire_bytes=sum(map(len, wires)),
    )
    offset = 0
    for sequence, (wire, event) in enumerate(
        zip(wires, ["audio", "microphone_response", "audio", "stop_response"], strict=True)
    ):
        record = demux.read_next()
        assert record is not None
        assert record.sequence == sequence
        assert record.mode == "tls_plain" and record.event == event
        assert (record.kind, record.selector, record.status, len(record.body)) == struct.unpack(
            "!IIII", wire[:16]
        )
        assert record.body == wire[16:]
        assert not hasattr(record, "acknowledged")
        offset += len(wire)
        assert stream.tell() == offset
    with pytest.raises(PyEzvizError, match="closed"):
        demux.read_next()
    assert stream.tell() == offset


@pytest.mark.parametrize("selector", [0, 2, 3, 5, 0xFFFFFFFF])
def test_notification_precedence_and_terminal_state(selector: int) -> None:
    stream = BytesIO(frame(4, selector, 73) + frame(3, 0x4100, 0, b"unread"))
    demux = owner(stream)
    record = demux.read_next()
    assert record is not None and record.event == "notification" and record.status == 73
    with pytest.raises(PyEzvizError, match="closed"):
        demux.read_next()
    assert stream.tell() == 16


@pytest.mark.parametrize(
    ("mode", "kind", "selector", "length"),
    [
        ("tls_plain", 1, 2, 0),
        ("tls_plain", 2, 1, 0),
        ("tls_plain", 2, 4, 0),
        ("tls_plain", 2, 9, 0),
        ("tls_plain", 2, 2, 1),
        ("tls_plain", 2, 3, 1),
        ("tls_plain", 4, 5, 1),
        ("tls_plain", 3, 3, 1),
        ("tls_plain", 3, 0x4100, 0),
        ("tls_plain", 6, 2, 1),
        ("tls_plain", 7, 0x4100, 1),
        ("tls_plain", 8, 3, 1),
        ("tls_plain", 9, 5, 1),
        ("tls_plain", 99, 3, 0),
        ("tls_plain", 3, 0x4100, 0x2C01),
        ("tls_plain", 2, 5, 0xFFFFFFFF),
        ("device_ecdh_envelopes", 3, 0x4100, 1),
        ("device_ecdh_envelopes", 2, 2, 0),
        ("device_ecdh_envelopes", 2, 5, 1),
        ("device_ecdh_envelopes", 4, 3, 0),
        ("device_ecdh_envelopes", 7, 3, 1),
        ("device_ecdh_envelopes", 7, 0x4100, 0),
        ("device_ecdh_envelopes", 6, 1, 1),
        ("device_ecdh_envelopes", 6, 3, 1),
        ("device_ecdh_envelopes", 9, 2, 1),
        ("device_ecdh_envelopes", 8, 3, 0),
        ("device_ecdh_envelopes", 7, 0x4100, 0x2C01),
    ],
)
def test_wrong_kind_selector_downgrade_and_length_fail_before_body(
    mode: str, kind: int, selector: int, length: int
) -> None:
    stream = BytesIO(struct.pack("!IIII", kind, selector, 0, length) + b"secret-body")
    demux = owner(stream, mode=mode)
    with pytest.raises(PyEzvizError) as error:
        demux.read_next()
    assert "secret-body" not in str(error.value)
    assert stream.tell() == 16
    with pytest.raises(PyEzvizError, match="closed"):
        demux.read_next()
    assert stream.tell() == 16


def test_protected_records_remain_opaque_and_stop_header_is_not_terminal() -> None:
    wires = [
        frame(7, 0x4100, 19, b"device-ciphertext"),
        frame(9, 5, 0, b"mic-ciphertext"),
        frame(6, 2, 0, b"stop-ciphertext"),
        frame(8, 3, 0, b"notification-ciphertext"),
        frame(7, 0x4100, 23, b"later-device-ciphertext"),
    ]
    stream = BytesIO(b"".join(wires))
    demux = owner(stream, mode="device_ecdh_envelopes")
    for sequence, wire in enumerate(wires):
        record = demux.read_next()
        assert record is not None
        assert record.sequence == sequence and record.body == wire[16:]
        assert record.event == ("device_envelope" if record.kind == 7 else "command_envelope")
        assert "ciphertext" not in repr(record)
        assert not hasattr(record, "acknowledged")
        assert not hasattr(record, "authenticated")
    assert demux.read_next() is None


@pytest.mark.parametrize(
    ("mode", "kind", "selector"),
    [("tls_plain", 3, 0x4100), ("tls_plain", 2, 5), ("device_ecdh_envelopes", 7, 0x4100)],
)
def test_exact_native_body_bound(mode: str, kind: int, selector: int) -> None:
    body = b"x" * 0x2C00
    demux = owner(BytesIO(frame(kind, selector, 0, body)), mode=mode)
    record = demux.read_next()
    assert record is not None and record.body == body


@pytest.mark.parametrize("cut", range(1, 20))
def test_truncation_poisoning(cut: int) -> None:
    stream = BytesIO(frame(3, 0x4100, 0, b"data")[:cut])
    demux = owner(stream)
    with pytest.raises(PyEzvizError, match="Truncated"):
        demux.read_next()
    with pytest.raises(PyEzvizError, match="closed"):
        demux.read_next()


def test_record_budget_stops_without_reading_next_header() -> None:
    stream = BytesIO(frame(2, 5, 1) * 2)
    demux = owner(stream, max_records=1)
    assert demux.read_next() is not None
    with pytest.raises(PyEzvizError, match="budget"):
        demux.read_next()
    assert stream.tell() == 16


@pytest.mark.parametrize("budget", [16, 19])
def test_byte_budget_rejects_before_body(budget: int) -> None:
    stream = BytesIO(frame(3, 0x4100, 0, b"data"))
    demux = owner(stream, max_wire_bytes=budget)
    with pytest.raises(PyEzvizError, match="budget"):
        demux.read_next()
    assert stream.tell() == 16


def test_budget_covers_headers_across_records() -> None:
    stream = BytesIO(frame(2, 5, 1) * 2)
    demux = owner(stream, max_wire_bytes=31)
    assert demux.read_next() is not None
    with pytest.raises(PyEzvizError, match="budget"):
        demux.read_next()
    assert stream.tell() == 16


@pytest.mark.parametrize("failure", [TimeoutError("synthetic"), OSError("synthetic")])
def test_reader_error_is_terminal_and_preserved(failure: OSError) -> None:
    calls = 0

    def recv(size: int) -> bytes:
        nonlocal calls
        calls += 1
        if calls == 1:
            return b"12345678"
        raise failure

    demux = TtsRecordDemux(recv, mode="tls_plain", max_records=1, max_wire_bytes=32)
    with pytest.raises(type(failure)) as error:
        demux.read_next()
    assert error.value is failure
    with pytest.raises(PyEzvizError, match="closed"):
        demux.read_next()
    assert calls == 2


def test_reentrant_read_is_rejected_without_stealing_bytes() -> None:
    stream = BytesIO(frame(2, 5, 9))

    def recv(size: int) -> bytes:
        with pytest.raises(PyEzvizError, match="already reading"):
            demux.read_next()
        return stream.read(size)

    demux = TtsRecordDemux(recv, mode="tls_plain", max_records=2, max_wire_bytes=64)
    record = demux.read_next()
    assert record is not None and record.status == 9
    assert stream.tell() == 16
    assert demux.read_next() is None


def test_overread_is_terminal() -> None:
    demux = TtsRecordDemux(
        lambda size: b"x" * (size + 1), mode="tls_plain", max_records=1, max_wire_bytes=32
    )
    with pytest.raises(PyEzvizError, match="exceeded"):
        demux.read_next()
    with pytest.raises(PyEzvizError, match="closed"):
        demux.read_next()


def test_clean_eof_ends_owner_without_ack() -> None:
    demux = owner(BytesIO())
    assert demux.read_next() is None
    with pytest.raises(PyEzvizError, match="closed"):
        demux.read_next()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"mode": "auto"},
        {"mode": "tcp"},
        {"mode": "tls_and_ecdh"},
        {"max_records": 0},
        {"max_records": True},
        {"max_wire_bytes": 15},
        {"max_wire_bytes": True},
    ],
)
def test_explicit_policy_and_finite_budgets(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        owner(BytesIO(), **kwargs)
