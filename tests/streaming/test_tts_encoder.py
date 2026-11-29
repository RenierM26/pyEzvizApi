"""Finite synthetic PCM tests; no network, microphone or camera qualification."""

from __future__ import annotations

from fractions import Fraction
import struct
import subprocess
import sys
import traceback
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud import _tts_encoder
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode
from pyezvizapi.streaming.cloud._tts_encoder import TtsPcmEncoder
from pyezvizapi.streaming.cloud._tts_media import TtsMediaAssembler


def _code(value=1):
    return TtsAudioCode(value, "audio_code_value")


def _encoder(value=1, **kwargs):
    return TtsPcmEncoder(_code(value), sample_rate=8000, **kwargs)


@pytest.fixture
def av():
    backend = pytest.importorskip("av", minversion="19.0.0")
    if sys.byteorder != "little":
        pytest.skip("PCM16LE backend intentionally requires a little-endian host")
    return backend


def _decode(av, codec, payload):
    decoder = av.CodecContext.create(codec, "r")
    decoder.sample_rate = 8000
    decoder.layout = "mono"
    frames = decoder.decode(av.Packet(payload)) + decoder.decode(None)
    assert all(frame.sample_rate == 8000 and frame.layout.name == "mono" for frame in frames)
    assert all(frame.format.name == "s16" for frame in frames)
    return [
        sample
        for frame in frames
        for sample in struct.unpack(
            "<" + "h" * frame.samples, bytes(frame.planes[0])[: frame.samples * 2]
        )
    ]


@pytest.mark.parametrize("code", [1, 2])
@pytest.mark.parametrize("chunk_size", [1, 17, 319, 320, 321, 11264])
def test_real_encode_decode_preserves_duration_amplitude_and_boundaries(av, code, chunk_size):
    # Thirty-seven units cross the max input-call size. No numpy/resampler needed.
    pattern = (-30000, -16000, -8000, -1000, -1, 0, 1, 1000, 8000, 16000, 30000)
    samples = [pattern[i % len(pattern)] for i in range(160 * 37)]
    pcm = struct.pack("<" + "h" * len(samples), *samples)
    encoder = _encoder(code)
    units = []
    for offset in range(0, len(pcm), chunk_size):
        units.extend(encoder.feed(pcm[offset : offset + chunk_size]))
        assert encoder.pending_bytes < 320
    encoder.finish()
    assert encoder.emitted_units == len(units) == 37
    assert all(len(unit.payload) == 160 for unit in units)
    assembler = TtsMediaAssembler(_code(code))
    assert [assembler.feed(unit.payload)[0] for unit in units] == units
    assembler.finish()
    decoded = [
        sample for unit in units for sample in _decode(av, encoder.preset.codec, unit.payload)
    ]
    assert len(decoded) == len(samples)  # Exact finite content duration, not packet metadata alone.
    assert (
        max(abs(actual - expected) for actual, expected in zip(decoded, samples, strict=True))
        < 1024
    )
    # Fragmentation cannot change the encoded waveform, gain or packet boundaries.
    reference = _encoder(code)
    expected = [reference.feed(pcm[i : i + 320])[0] for i in range(0, len(pcm), 320)]
    reference.finish()
    assert units == expected


@pytest.mark.parametrize(
    "code,encoded,decoded",
    [
        (1, bytes([0, 78, 255, 206, 128]), [-32124, -988, 0, 988, 32124]),
        (2, bytes([42, 122, 213, 250, 170]), [-32256, -1008, 8, 1008, 32256]),
    ],
)
def test_real_g711_known_companding_vector(av, code, encoded, decoded):
    encoder = _encoder(code)
    pcm = struct.pack("<5h", -32768, -1000, 0, 1000, 32767) * 32
    (unit,) = encoder.feed(pcm)
    encoder.finish()
    assert unit.payload == encoded * 32
    assert _decode(av, encoder.preset.codec, unit.payload) == decoded * 32


@pytest.mark.parametrize("code", [1, 2])
def test_real_all_int16_values_and_exact_end(av, code):
    # Covers every PCM16 value; repeat to a complete 160-sample boundary.
    samples = list(range(-32768, 32768)) * 5
    pcm = struct.pack("<" + "h" * len(samples), *samples)
    encoder = _encoder(code)
    units = []
    for offset in range(0, len(pcm), 11264):
        units.extend(encoder.feed(pcm[offset : offset + 11264]))
    encoder.finish()
    decoded = _decode(av, encoder.preset.codec, b"".join(unit.payload for unit in units))
    assert len(decoded) == len(samples)
    assert max(abs(a - b) for a, b in zip(decoded, samples, strict=True)) <= 644


@pytest.mark.parametrize("code", [0, 3, 6, 7, 10, 19, 20, 21, 24, 99, 12345, -1, True, 1.0])
def test_unsupported_code_fails_before_backend_load(monkeypatch, code):
    loader = Mock(side_effect=AssertionError("backend must not be loaded"))
    monkeypatch.setattr(_tts_encoder, "import_module", loader)
    with pytest.raises(PyEzvizError):
        _encoder(code)
    loader.assert_not_called()


@pytest.mark.parametrize(
    "code",
    [
        None,
        1,
        "G711_MU",
        # Deliberately invalid provenance must be rejected before encoder setup.
        TtsAudioCode(1, "guessed"),  # type: ignore[arg-type]
    ],
)
def test_invalid_code_metadata(code):
    with pytest.raises(PyEzvizError, match="explicit"):
        TtsPcmEncoder(code, sample_rate=8000)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"sample_rate": 16000},
        {"sample_rate": 8000.0},
        {"sample_rate": True},
        {"channels": 2},
        {"channels": True},
        {"channels": 1.0},
        {"pcm_format": "s16be"},
        {"pcm_format": "flt"},
        {"pcm_format": None},
        {"max_units": 0},
        {"max_units": 3001},
        {"max_units": True},
        {"max_units": 1.0},
    ],
)
def test_invalid_input_declarations_without_backend(monkeypatch, kwargs):
    loader = Mock(side_effect=AssertionError("backend must not be loaded"))
    monkeypatch.setattr(_tts_encoder, "import_module", loader)
    with pytest.raises(PyEzvizError):
        TtsPcmEncoder(_code(), **({"sample_rate": 8000} | kwargs))
    loader.assert_not_called()


def test_big_endian_host_is_explicitly_unsupported(monkeypatch):
    monkeypatch.setattr(_tts_encoder.sys, "byteorder", "big")
    with pytest.raises(PyEzvizError, match="little-endian"):
        _encoder()


@pytest.mark.parametrize("error", [ModuleNotFoundError("av"), ImportError("libavcodec")])
def test_missing_optional_backend(monkeypatch, error):
    monkeypatch.setattr(_tts_encoder, "import_module", Mock(side_effect=error))
    with pytest.raises(PyEzvizError, match="optional PyAV >=19"):
        _encoder()


@pytest.mark.parametrize("version", ["18.0.0", "9.9.9", "", None, 19, "unknown", "19"])
def test_old_or_unverifiable_backend_version(monkeypatch, version):
    monkeypatch.setattr(
        _tts_encoder, "import_module", lambda _: SimpleNamespace(__version__=version)
    )
    with pytest.raises(PyEzvizError, match="optional PyAV >=19"):
        _encoder()


def test_module_import_does_not_require_optional_av():
    script = """
import sys
sys.modules['av'] = None
import pyezvizapi
from pyezvizapi.streaming.cloud._tts_encoder import TtsPcmEncoder
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode
from pyezvizapi.exceptions import PyEzvizError
try:
    TtsPcmEncoder(TtsAudioCode(1, 'audio_code_type'), sample_rate=8000)
except PyEzvizError as error:
    assert 'optional PyAV >=19' in str(error)
else:
    raise AssertionError('missing av was accepted')
"""
    subprocess.run([sys.executable, "-c", script], check=True, timeout=10)


@pytest.mark.parametrize(
    "bad", [b"", bytearray(320), memoryview(bytes(320)), "pcm", None, bytes(11265)]
)
def test_invalid_feed_poisoning(av, bad):
    encoder = _encoder()
    encoder.feed(b"\0")
    with pytest.raises(PyEzvizError, match="input size"):
        encoder.feed(bad)
    _assert_terminal(encoder)


def _assert_terminal(encoder):
    assert encoder.pending_bytes == 0
    with pytest.raises(PyEzvizError, match="not open"):
        encoder.feed(bytes(320))
    with pytest.raises(PyEzvizError, match="not open"):
        encoder.finish()
    encoder.discard()
    encoder.discard()


@pytest.mark.parametrize("tail", [1, 2, 159, 319])
def test_incomplete_final_pcm_is_not_padded(av, tail):
    encoder = _encoder()
    assert encoder.feed(bytes(320 + tail))
    with pytest.raises(PyEzvizError, match="Truncated"):
        encoder.finish()
    assert encoder.emitted_units == 1
    _assert_terminal(encoder)


def test_successful_finish_discard_and_empty_stream_are_terminal(av):
    for send, finish in [(False, True), (True, True), (True, False)]:
        encoder = _encoder()
        if send:
            encoder.feed(bytes(320))
        if finish:
            encoder.finish()
        else:
            encoder.feed(b"x")
            encoder.discard()
        _assert_terminal(encoder)


def test_duration_limit_preflight_includes_partial_unit(av):
    encoder = _encoder(max_units=1)
    encoder.feed(bytes(319))
    with pytest.raises(PyEzvizError, match="duration limit"):
        encoder.feed(b"xx")
    assert encoder.emitted_units == 0
    _assert_terminal(encoder)


def test_exact_hard_duration_bound(av):
    encoder = _encoder()
    for _ in range(100):
        assert len(encoder.feed(bytes(320 * 30))) == 30
    assert encoder.emitted_units == 3000
    with pytest.raises(PyEzvizError, match="duration limit"):
        encoder.feed(b"x")
    _assert_terminal(encoder)


def test_exact_configured_limit_can_finish(av):
    encoder = _encoder(max_units=1)
    encoder.feed(bytes(319))
    assert len(encoder.feed(b"\0")) == 1
    encoder.finish()


class _Packet:
    def __init__(self, **changes):
        self.size = 160
        self.pts = self.dts = 0
        self.duration = 160
        self.time_base = Fraction(1, 8000)
        self.payload = bytes(160)
        self.__dict__.update(changes)

    def __bytes__(self):
        return self.payload


@pytest.fixture
def backend(monkeypatch):
    context = SimpleNamespace(delay=0, frame_size=0, name="pcm_mulaw")

    def opened():
        context.layout = SimpleNamespace(name=context.layout)
        context.format = SimpleNamespace(name=context.format)

    context.open = Mock(side_effect=opened)
    context.encode = Mock(return_value=[_Packet()])
    plane = SimpleNamespace(update=Mock())
    av = SimpleNamespace(
        __version__="19.0.2",
        CodecContext=SimpleNamespace(create=Mock(return_value=context)),
        AudioFrame=Mock(side_effect=lambda **_: SimpleNamespace(planes=[plane])),
    )
    monkeypatch.setattr(_tts_encoder, "import_module", lambda _: av)
    return av, context


@pytest.mark.parametrize(
    "packets",
    [
        [],
        [_Packet(), _Packet()],
        [_Packet(size=0)],
        [_Packet(size=11265)],
        [_Packet(pts=-1)],
        [_Packet(dts=None)],
        [_Packet(duration=159)],
        [_Packet(time_base=Fraction(1, 16000))],
        [_Packet(payload=b"short")],
    ],
)
def test_backend_buffering_packet_boundaries_and_timing_fail_closed(backend, packets):
    _, context = backend
    encoder = _encoder()
    context.encode.return_value = packets
    with pytest.raises(PyEzvizError):
        encoder.feed(bytes(320))
    _assert_terminal(encoder)


@pytest.mark.parametrize("stage", ["create", "open", "frame", "encode", "flush"])
def test_backend_exceptions_are_explicit_and_terminal(backend, stage):
    av, context = backend
    if stage in {"create", "open"}:
        (av.CodecContext.create if stage == "create" else context.open).side_effect = RuntimeError(
            "bad"
        )
        with pytest.raises(PyEzvizError, match="Unable to open"):
            _encoder()
        return
    encoder = _encoder()
    if stage == "frame":
        av.AudioFrame.side_effect = RuntimeError("bad")
    else:
        context.encode.side_effect = RuntimeError("bad")
    with pytest.raises(PyEzvizError, match="failed"):
        if stage == "flush":
            encoder.finish()
        else:
            encoder.feed(bytes(320))
    _assert_terminal(encoder)


@pytest.mark.parametrize(
    "changes",
    [
        {"sample_rate": 16000},
        {"layout": SimpleNamespace(name="stereo")},
        {"format": SimpleNamespace(name="fltp")},
        {"bit_rate": 32000},
        {"delay": 1},
        {"frame_size": 80},
        {"name": "pcm_alaw"},
        {"time_base": Fraction(1, 48000)},
    ],
)
def test_backend_cannot_silently_change_configuration(backend, changes):
    _, context = backend
    opened = context.open.side_effect

    def changed():
        opened()
        context.__dict__.update(changes)

    context.open.side_effect = changed
    with pytest.raises(PyEzvizError, match="exact offline"):
        _encoder()


def test_delayed_flush_output_is_not_silently_dropped(backend):
    encoder = _encoder()
    with pytest.raises(PyEzvizError, match="delayed"):
        encoder.finish()
    _assert_terminal(encoder)


def test_discard_does_not_flush_backend(backend):
    _, context = backend
    encoder = _encoder()
    encoder.feed(b"x")
    encoder.discard()
    context.encode.assert_not_called()
    _assert_terminal(encoder)


def test_failed_later_unit_discards_whole_call_result(backend):
    _, context = backend
    encoder = _encoder()
    context.encode.side_effect = [[_Packet()], RuntimeError("failed next unit")]
    with pytest.raises(PyEzvizError, match="failed"):
        encoder.feed(bytes(640))
    # Internal progress is not delivery; no tuple from this feed was returned.
    assert encoder.emitted_units == 1
    _assert_terminal(encoder)


@pytest.mark.parametrize("stage", ["import", "create", "open", "frame", "encode", "flush"])
@pytest.mark.parametrize("exception", [RuntimeError, PyEzvizError])
def test_backend_tracebacks_do_not_disclose_media(backend, monkeypatch, stage, exception):
    secret = "private-pcm-packet-fixture-do-not-disclose"
    error = exception(secret)
    av, context = backend
    if stage == "import":
        monkeypatch.setattr(_tts_encoder, "import_module", Mock(side_effect=error))
    elif stage == "create":
        av.CodecContext.create.side_effect = error
    elif stage == "open":
        context.open.side_effect = error
    with pytest.raises(PyEzvizError) as raised:
        encoder = _encoder()
        if stage == "frame":
            av.AudioFrame.side_effect = error
        else:
            context.encode.side_effect = error
        if stage == "flush":
            encoder.finish()
        else:
            encoder.feed(bytes(320))
    formatted = "".join(traceback.format_exception(raised.value))
    assert secret not in formatted
    assert raised.value.__suppress_context__
    if stage in {"frame", "encode", "flush"}:
        _assert_terminal(encoder)


@pytest.mark.parametrize(
    "name,rate,format_name",
    [
        ("libopus", 8000, "s16"),
        ("libopus", 16000, "s16"),
        ("libopus", 48000, "s16"),
        ("aac", 16000, "fltp"),
    ],
)
def test_real_delayed_codecs_cannot_preserve_finite_raw_unit_duration(av, name, rate, format_name):
    # Evidence for refusal, NOT support: these packets are never sent to Talk.
    if name not in av.codecs_available:
        pytest.skip(f"optional diagnostic encoder {name} is not in this FFmpeg build")
    context = av.CodecContext.create(name, "w")
    context.sample_rate = rate
    context.layout = "mono"
    context.format = format_name
    context.bit_rate = 32000 if name == "aac" else 16000
    context.time_base = Fraction(1, rate)
    if name == "libopus":
        context.options = {"frame_duration": "20", "application": "voip"}
    context.open()
    samples = 1024 if name == "aac" else rate // 50
    packets = []
    for index in range(3):
        frame = av.AudioFrame(format=format_name, layout="mono", samples=samples)
        frame.sample_rate = rate
        frame.time_base = Fraction(1, rate)
        frame.pts = index * samples
        frame.planes[0].update(bytes(frame.planes[0].buffer_size))
        packets.extend(context.encode(frame))
    delayed = context.encode(None)
    assert delayed
    packets.extend(delayed)
    assert packets[0].pts < 0  # context.delay == 0 alone is not proof of no priming.
    decoder = av.CodecContext.create("aac" if name == "aac" else "opus", "r")
    decoder.sample_rate = rate
    decoder.layout = "mono"
    if name == "aac":
        decoder.extradata = context.extradata
    frames = []
    for packet in packets:
        # Raw Talk bodies do not retain packet timestamps or trim side data.
        frames.extend(decoder.decode(av.Packet(bytes(packet))))
    frames.extend(decoder.decode(None))
    assert len(packets) == 4
    assert sum(
        (Fraction(frame.samples, frame.sample_rate) for frame in frames), Fraction()
    ) == Fraction(4 * samples, rate)
    assert Fraction(4 * samples, rate) > Fraction(3 * samples, rate)
