"""Synthetic encoded-unit boundaries, not live camera or codec qualification."""

from __future__ import annotations

from io import BytesIO

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode
from pyezvizapi.streaming.cloud._tts_media import (
    TtsEncodedUnit,
    TtsMediaAssembler,
    tts_media_preset,
)


def _assembler(value: int) -> TtsMediaAssembler:
    return TtsMediaAssembler(TtsAudioCode(value, "audio_code_value"))


def _aac(payload: bytes = b"synthetic-aac", *, crc: bool = False) -> bytes:
    size = len(payload) + (9 if crc else 7)
    return (
        bytes(
            (
                255,
                240 if crc else 241,
                96,
                64 | (size >> 11),
                (size >> 3) & 255,
                ((size & 7) << 5) | 31,
                252,
            )
        )
        + (b"\0\0" if crc else b"")
        + payload
    )


@pytest.mark.parametrize(
    "code,rate,bitrate,samples",
    [
        (1, 8000, 64000, 160),
        (2, 8000, 64000, 160),
        (7, 16000, 32000, 1024),
        (19, 8000, 16000, 160),
        (20, 16000, 16000, 320),
        (21, 48000, 16000, 960),
    ],
)
def test_presets_are_app_encoder_units(code, rate, bitrate, samples):
    preset = tts_media_preset(TtsAudioCode(code, "audio_code_value"))
    assert (preset.sample_rate, preset.bitrate, preset.samples_per_unit) == (rate, bitrate, samples)
    assert preset.pcm_bytes_per_unit == 2 * samples


@pytest.mark.parametrize(
    "code",
    [
        None,
        1,
        "G711_MU",
        TtsAudioCode(1, "guessed"),  # type: ignore[arg-type]  # Invalid source label.
        TtsAudioCode(1, []),  # type: ignore[arg-type]  # Unhashable source value.
    ],
)
def test_media_preset_and_assembler_require_explicit_code_metadata(code):
    for factory in (tts_media_preset, TtsMediaAssembler):
        with pytest.raises(PyEzvizError, match="explicit"):
            factory(code)


@pytest.mark.parametrize("source", ["audio_code_value", "audio_code_type"])
def test_media_preset_accepts_both_explicit_metadata_fields(source):
    assert tts_media_preset(TtsAudioCode(1, source)).codec == "pcm_mulaw"


@pytest.mark.parametrize("code", [0, 3, 4, 5, 6, 10, 24, 99, 12345, True, 1.0])
def test_no_unknown_or_g729_to_mulaw_fallback(code):
    with pytest.raises(PyEzvizError):
        _assembler(code)


@pytest.mark.parametrize("code", [1, 2])
@pytest.mark.parametrize("chunk_size", [1, 17, 159, 160, 320, 640])
def test_g711_fragmentation_and_callback_batching(code, chunk_size):
    source = bytes(range(256)) * 5
    assembler = _assembler(code)
    units: list[TtsEncodedUnit] = []
    for start in range(0, len(source), chunk_size):
        units.extend(assembler.feed(source[start : start + chunk_size]))
        assert assembler.pending_bytes < 160
    assembler.finish()
    assert len(units) == 8
    assert all(len(unit.payload) == 160 for unit in units)
    assert b"".join(unit.payload for unit in units) == source


@pytest.mark.parametrize("crc", [False, True])
@pytest.mark.parametrize("chunk_size", [1, 7, 9, 17, 320, 11264])
def test_aac_split_headers_crc_and_combined_callbacks(crc, chunk_size):
    frames = [_aac(bytes([i]) * (10 + i * 101), crc=crc) for i in range(8)]
    source = b"".join(frames)
    assembler = _assembler(7)
    units: list[TtsEncodedUnit] = []
    for start in range(0, len(source), chunk_size):
        units.extend(assembler.feed(source[start : start + chunk_size]))
        assert assembler.pending_bytes <= 8190
    assembler.finish()
    assert [unit.payload for unit in units] == frames


@pytest.mark.parametrize(
    "offset,value", [(0, 0), (1, 249), (1, 243), (2, 64), (2, 92), (3, 128), (6, 253)]
)
def test_aac_invalid_header_poisoning(offset, value):
    frame = bytearray(_aac())
    frame[offset] = value
    assembler = _assembler(7)
    with pytest.raises(PyEzvizError):
        assembler.feed(bytes(frame))
    assert assembler.pending_bytes == 0
    with pytest.raises(PyEzvizError):
        assembler.feed(_aac())


def test_aac_maximum_length_and_no_payload():
    frame = _aac(b"x" * (8191 - 7))
    assembler = _assembler(7)
    assert assembler.feed(frame[:8000]) == ()
    assert assembler.feed(frame[8000:])[0].payload == frame
    assembler.finish()
    with pytest.raises(PyEzvizError):
        _assembler(7).feed(_aac(b""))
    with pytest.raises(PyEzvizError):
        _assembler(7).feed(_aac(b"", crc=True))


@pytest.mark.parametrize("code", [19, 20, 21])
def test_opus_preserves_opaque_record_boundaries(code):
    assembler = _assembler(code)
    packets = [b"opaque-1", b"opaque-2" * 40, b"opaque-3"]
    # Not a decodability claim; the assembler must not split or concatenate.
    units = [assembler.feed(packet)[0] for packet in packets]
    assert [unit.payload for unit in units] == packets
    assert assembler.pending_bytes == 0
    assembler.finish()


@pytest.mark.parametrize("code,tail", [(1, b"x"), (2, b"x" * 159), (7, b"\xff"), (7, _aac()[:-1])])
def test_truncated_final_unit_is_not_padding_or_success(code, tail):
    assembler = _assembler(code)
    assert not assembler.feed(tail)
    with pytest.raises(PyEzvizError, match="Truncated"):
        assembler.finish()
    assert assembler.pending_bytes == 0
    with pytest.raises(PyEzvizError):
        assembler.feed(b"x")


@pytest.mark.parametrize("body", [b"", b"x" * 11265, "not-bytes", bytearray(b"x")])
def test_invalid_input_is_bounded_and_terminal(body):
    assembler = _assembler(1)
    with pytest.raises(PyEzvizError):
        assembler.feed(body)
    with pytest.raises(PyEzvizError):
        assembler.finish()


def test_discard_is_idempotent_and_repr_does_not_include_payload():
    assembler = _assembler(20)
    assert "sensitive" not in repr(assembler.feed(b"sensitive")[0])
    assembler.discard()
    assembler.discard()
    with pytest.raises(PyEzvizError):
        assembler.feed(b"x")


def test_real_aac_frames_survive_native_sized_callback_splits():
    # Encoder-produced media, unlike the deliberately synthetic header vectors.
    av = pytest.importorskip("av")
    encoded = BytesIO()
    with av.open(encoded, "w", format="adts") as output:
        stream = output.add_stream("aac", rate=16000)
        stream.codec_context.layout = "mono"
        stream.codec_context.bit_rate = 32000
        for _ in range(6):
            frame = av.AudioFrame(format="fltp", layout="mono", samples=1024)
            frame.sample_rate = 16000
            frame.planes[0].update(bytes(frame.planes[0].buffer_size))
            for packet in stream.encode(frame):
                output.mux(packet)
        for packet in stream.encode(None):
            output.mux(packet)
    wire = encoded.getvalue()
    assembler = _assembler(7)
    units: list[TtsEncodedUnit] = []
    for start in range(0, len(wire), 17):
        units.extend(assembler.feed(wire[start : start + 17]))
    assembler.finish()
    assert b"".join(unit.payload for unit in units) == wire
    decoder = av.CodecContext.create("aac", "r")
    frames = [frame for unit in units for frame in decoder.decode(av.Packet(unit.payload))]
    frames.extend(decoder.decode(None))
    with av.open(BytesIO(wire), format="aac") as reference:
        expected = list(reference.decode(audio=0))
    assert len(frames) == len(units) == len(expected)
    assert all(frame.samples == 1024 and frame.sample_rate == 16000 for frame in frames)
    # Encoder delay is retained, not trimmed or mistaken for input duration.
    assert [bytes(f.planes[0])[: f.samples * 4] for f in frames] == [
        bytes(f.planes[0])[: f.samples * 4] for f in expected
    ]


@pytest.mark.parametrize("code", [1, 2, 19, 20, 21])
def test_real_g711_and_opus_units_decode_after_assembly(code):
    av = pytest.importorskip("av")
    assembler = _assembler(code)
    preset = assembler.preset
    encoder = av.CodecContext.create("libopus" if code >= 19 else preset.codec, "w")
    encoder.sample_rate = preset.sample_rate
    encoder.layout = "mono"
    encoder.format = "s16"
    encoder.bit_rate = preset.bitrate
    encoder.open()
    packets = []
    for _ in range(3):
        frame = av.AudioFrame(format="s16", layout="mono", samples=preset.samples_per_unit)
        frame.sample_rate = preset.sample_rate
        frame.planes[0].update(bytes(frame.planes[0].buffer_size))
        packets.extend(encoder.encode(frame))
    assert len(packets) == 3
    units = [unit for packet in packets for unit in assembler.feed(bytes(packet))]
    assembler.finish()
    assert [unit.payload for unit in units] == [bytes(packet) for packet in packets]
    decoder = av.CodecContext.create(preset.codec, "r")
    decoder.sample_rate = preset.sample_rate
    decoder.layout = "mono"
    frames = [frame for unit in units for frame in decoder.decode(av.Packet(unit.payload))]
    assert len(frames) == 3
    reference = av.CodecContext.create(preset.codec, "r")
    reference.sample_rate = preset.sample_rate
    reference.layout = "mono"
    expected = [frame for packet in packets for frame in reference.decode(av.Packet(bytes(packet)))]
    assert [(f.samples, f.sample_rate) for f in frames] == [
        (f.samples, f.sample_rate) for f in expected
    ]
    assert all(f.samples > 0 for f in frames)
    # No timestamp, pre-skip, padding or decoder delay is invented by assembly.
    assert [bytes(f.planes[0])[: f.samples * f.format.bytes] for f in frames] == [
        bytes(f.planes[0])[: f.samples * f.format.bytes] for f in expected
    ]
