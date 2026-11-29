"""Characterize ordinary Talk exact reads across START, control and media owners."""

from functools import partial
from unittest.mock import Mock

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud import _tts, _tts_lifecycle
from pyezvizapi.streaming.cloud._tts_demux import TtsRecordDemux

# Deliberately retain the private entry points to check extraction compatibility.
# ruff: noqa: SLF001, PLR2004 -- private entry points and synthetic wire bytes


@pytest.fixture(params=["start", "control", "media"])
def reader(request):
    def bind(recv):
        if request.param == "start":
            return _tts._read_exact
        if request.param == "control":
            return _tts_lifecycle._read_exact
        return TtsRecordDemux(recv, mode="tls_plain", max_records=2, max_wire_bytes=128)._read_exact

    def make(recv):
        callback = bind(recv)
        return callback if request.param == "media" else partial(callback, recv)

    messages = {
        "start": "Truncated ordinary Talk start reply",
        "control": "Truncated ordinary Talk control reply",
        "media": "Truncated ordinary Talk record",
    }
    return make, messages[request.param]


@pytest.mark.parametrize("allow_eof", [False, True])
def test_zero_length_never_calls_reader(reader, allow_eof):
    make, _message = reader
    recv = Mock(side_effect=AssertionError("Zero length must not read"))
    result = make(recv)(0, allow_eof=allow_eof)
    assert result == b""
    recv.assert_not_called()


def test_fragmentation_reads_only_remaining_bytes_without_read_ahead(reader):
    make, _message = reader
    chunks = iter([b"a", b"bc", b"de", b"next-record"])
    requested = []

    def recv(size):
        requested.append(size)
        return next(chunks)

    result = make(recv)(5)
    assert result == b"abcde"
    assert requested == [5, 4, 2]
    remaining = next(chunks)
    assert remaining == b"next-record"


def test_clean_eof_is_allowed_only_before_any_bytes(reader):
    make, _message = reader
    recv = Mock(return_value=b"")
    result = make(recv)(5, allow_eof=True)
    assert result is None
    recv.assert_called_once_with(5)


@pytest.mark.parametrize(
    "chunks,allow_eof", [((b"",), False), ((b"a", b""), False), ((b"a", b""), True)]
)
def test_truncation_keeps_owner_specific_error(reader, chunks, allow_eof):
    make, message = reader
    recv = Mock(side_effect=chunks)
    with pytest.raises(PyEzvizError) as caught:
        make(recv)(5, allow_eof=allow_eof)
    assert str(caught.value) == message
    assert recv.call_count == len(chunks)


@pytest.mark.parametrize("chunks", [(b"abcdef",), (b"ab", b"cdef")])
def test_oversized_callback_result_is_rejected_without_another_read(reader, chunks):
    make, _message = reader
    recv = Mock(side_effect=chunks)
    with pytest.raises(PyEzvizError) as caught:
        make(recv)(5)
    assert str(caught.value) == "Ordinary Talk reader exceeded the requested size"
    assert recv.call_count == len(chunks)


@pytest.mark.parametrize("failure", [OSError, TimeoutError, KeyboardInterrupt])
def test_callback_failure_propagates_unchanged_without_retry(reader, failure):
    make, _message = reader
    error = failure("synthetic reader failure")
    recv = Mock(side_effect=[b"a", error])
    with pytest.raises(failure) as caught:
        make(recv)(5, allow_eof=True)
    assert caught.value is error
    assert recv.call_count == 2
