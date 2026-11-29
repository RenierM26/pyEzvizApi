"""Offline native control-dispatch references and strict control-only framing."""

from __future__ import annotations

from io import BytesIO
import json
from pathlib import Path
import struct

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts_lifecycle import read_tts_control_reply

_FIXTURE = Path(__file__).parents[1] / "fixtures/stream/tts_lifecycle_native_vectors.json"
_VECTORS = json.loads(_FIXTURE.read_text())
_CASES = _VECTORS["cases"]


@pytest.mark.parametrize("case", _CASES)
def test_native_control_vectors(case: dict) -> None:
    header = case["header"]
    wire = b"" if header is None else struct.pack("!IIII", *header)
    wire += b"Q" * case.get("body_size", 0)
    stream = BytesIO(wire)

    def recv(size: int) -> bytes:
        return stream.read(min(size, case.get("fragment", size)))

    if header is None:
        assert read_tts_control_reply(recv) is None
        assert case["armv7"]["callbacks"] == [104]
        return
    kind, selector, status, length = header
    native = case.get("arm64_tls", case["arm64_tcp"])
    # Fragmented raw TCP controls also exercise the stricter SDK reader.
    if (
        kind not in {2, 4}
        or length > 0x2C00
        or ((kind == 4 or selector != 5) and length)
        or (kind == 2 and selector not in {2, 3, 5})
    ):
        with pytest.raises(PyEzvizError):
            read_tts_control_reply(recv)
        return
    reply = read_tts_control_reply(recv)
    assert reply is not None
    assert (reply.kind, reply.selector, reply.status) == (kind, selector, status)
    assert reply.body == b"Q" * length
    assert stream.tell() == len(wire)
    if kind == 4 or selector == 3:
        assert reply.event == "notification"
        assert native["callbacks"] == [status]
    elif selector == 2:
        assert reply.event == "stop_response"
        assert native["callbacks"] == []
        assert native["consumed"] == 16
        assert not hasattr(reply, "acknowledged")
    else:
        assert reply.event == "microphone_response"
        assert native["mic_status"] == status
        # EOF after this nonterminal record, not a microphone callback.
        assert native["callbacks"] == [104]


@pytest.mark.parametrize("fragment", [1, 3, 7, 16])
def test_fragmented_and_coalesced_controls(fragment: int) -> None:
    wire = struct.pack("!IIII", 2, 5, 7, 4) + b"test" + struct.pack("!IIII", 2, 2, 11, 0)
    stream = BytesIO(wire)

    def recv(size: int) -> bytes:
        return stream.read(min(fragment, size))

    first = read_tts_control_reply(recv)
    second = read_tts_control_reply(recv)
    assert first is not None and first.event == "microphone_response"
    assert first.status == 7 and first.body == wire[16:20]
    assert second is not None and second.event == "stop_response"
    assert second.status == 11
    assert read_tts_control_reply(recv) is None


@pytest.mark.parametrize("cut", range(1, 20))
def test_truncated_header_or_body(cut: int) -> None:
    wire = struct.pack("!IIII", 2, 5, 0, 4) + b"test"
    with pytest.raises(PyEzvizError, match="Truncated"):
        read_tts_control_reply(BytesIO(wire[:cut]).read)


@pytest.mark.parametrize(
    "header",
    [
        (3, 0x4100, 0, 4),
        (7, 0x4100, 0, 4),
        (6, 2, 0, 0),
        (8, 3, 0, 0),
        (9, 5, 0, 0),
        (2, 1, 0, 0),
        (2, 2, 0, 1),
        (4, 5, 0, 1),
        (2, 5, 0, 0x2C01),
        (2, 2, 0, 0xFFFFFFFF),
    ],
)
def test_unsupported_header_never_reads_body(header: tuple[int, int, int, int]) -> None:
    stream = BytesIO(struct.pack("!IIII", *header) + b"secret-body")
    with pytest.raises(PyEzvizError) as error:
        read_tts_control_reply(stream.read)
    assert stream.tell() == 16
    assert "secret-body" not in str(error.value)


def test_reader_overrun_is_terminal() -> None:
    with pytest.raises(PyEzvizError, match="exceeded"):
        read_tts_control_reply(lambda size: b"x" * (size + 1))


def test_body_is_not_in_repr() -> None:
    wire = struct.pack("!IIII", 2, 5, 0, 6) + b"secret"
    assert "secret" not in repr(read_tts_control_reply(BytesIO(wire).read))


def test_notification_precedes_stop_without_inventing_status_meaning() -> None:
    reply = read_tts_control_reply(BytesIO(struct.pack("!IIII", 4, 2, 0, 0)).read)
    assert reply is not None
    assert reply.event == "notification"
    assert reply.status == 0


@pytest.mark.parametrize(
    "case", _VECTORS["tls_read_contract"]["workers"], ids=lambda case: case["name"]
)
def test_real_native_tls_read_contract_does_not_relax_sdk_framing(case: dict) -> None:
    """Same synthetic header prefix: native may dispatch it, SDK must not."""
    native = case["native"]
    expected_native = {
        "stop_fragments": (16, []),
        "stop_prefix_eof": (8, []),
        "stop_prefix_close_notify": (8, []),
        "stop_prefix_timeout": (-3, [111]),
        "stop_prefix_fatal": (-2, [111]),
        "empty_eof": (0, [104]),
        "empty_close_notify": (0, [104]),
    }
    read_return, callbacks = expected_native[case["name"]]
    assert native["recv_returns"] == [read_return]
    assert native["callbacks"] == callbacks
    wire = struct.pack("!IIII", *case["header"])[: native["consumed"]]
    stream = BytesIO(wire)
    if 0 < len(wire) < 16:
        # EOF or close-notify after a prefix is truncation, even where native
        # dispatches STOP with no callback. Negative native returns are also
        # not a complete record; separately test reader exception propagation.
        with pytest.raises(PyEzvizError, match="Truncated"):
            read_tts_control_reply(stream.read)
    elif not wire:
        assert read_tts_control_reply(stream.read) is None
    else:
        reply = read_tts_control_reply(stream.read)
        assert reply is not None and reply.event == "stop_response"
        assert not hasattr(reply, "acknowledged")


@pytest.mark.parametrize("failure", [TimeoutError("synthetic timeout"), OSError("I/O")])
def test_transport_failure_after_prefix_is_not_a_control_result(failure: OSError) -> None:
    reads = 0

    def recv(size: int) -> bytes:
        nonlocal reads
        reads += 1
        if reads == 1:
            return struct.pack("!II", 2, 2)
        raise failure

    with pytest.raises(type(failure)) as error:
        read_tts_control_reply(recv)
    assert error.value is failure
    assert reads == 2
