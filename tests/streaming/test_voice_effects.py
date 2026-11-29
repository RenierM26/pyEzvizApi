"""Exercise the local outgoing Talk pitch shifter without media devices or sockets."""

from itertools import pairwise
import math
from pathlib import Path
import re
import struct
import sys
from typing import Any

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.voice_effects import TalkVoiceEffect, TalkVoiceProcessor

_EMPTY = b""
_TOLERANCE = 0.07


def test_original_is_exact_and_does_not_require_pyav(monkeypatch):
    monkeypatch.setitem(sys.modules, "av", None)
    audio = b"\x20\x00\x00\x80"
    processor = TalkVoiceProcessor(8000, TalkVoiceEffect.ORIGINAL)
    assert processor.process(audio) is audio
    assert processor.process(b"") == _EMPTY
    assert processor.finish() == processor.finish() == _EMPTY
    with pytest.raises(PyEzvizError, match="closed"):
        processor.process(audio)


def test_missing_optional_dependency_fails_without_silently_bypassing_the_effect(monkeypatch):
    monkeypatch.setitem(sys.modules, "av", None)
    with pytest.raises(PyEzvizError, match="require pyezvizapi"):
        TalkVoiceProcessor(16000, TalkVoiceEffect.LOWER)


@pytest.mark.parametrize("audio", [b"\x00", bytes(16002), bytearray(4)])
def test_pcm_boundary_accepts_only_aligned_bounded_bytes(audio):
    processor = TalkVoiceProcessor(8000, TalkVoiceEffect.ORIGINAL)
    with pytest.raises(ValueError):
        processor.process(audio)
    assert len(processor.process(bytes(16000))) == 16000


@pytest.mark.parametrize(
    ("rate", "preset"),
    [
        (44100, TalkVoiceEffect.ORIGINAL),
        (8000.0, TalkVoiceEffect.ORIGINAL),
        (16000, 7),
    ],
)
def test_wrong_rates_and_presets_are_refused(rate, preset):
    with pytest.raises(ValueError):
        TalkVoiceProcessor(rate, preset)


@pytest.mark.parametrize("rate", [8000, 16000, 48000])
@pytest.mark.parametrize("preset", [TalkVoiceEffect.LOWER, TalkVoiceEffect.HIGHER])
def test_streaming_pitch_shifts_in_the_expected_direction_at_the_original_sample_rate(rate, preset):
    pytest.importorskip("av")
    freq = 400
    src = struct.pack(
        f"<{rate}h",
        *(round(12000 * math.sin(2 * math.pi * freq * i / rate)) for i in range(rate)),
    )
    size = (rate // 50) * 2
    processor = TalkVoiceProcessor(rate, preset)
    frames = [processor.process(src[i : i + size]) for i in range(0, len(src), size)]
    frames.append(processor.finish())
    output = b"".join(frames)
    assert all(len(frame) % 2 == 0 for frame in frames)
    assert output != src
    assert abs(len(output) / len(src) - 1) < _TOLERANCE
    samples = [value for (value,) in struct.iter_unpack("<h", output)]
    samples = samples[rate // 5 : -(rate // 5)]
    crossings = sum(left < 0 <= right for left, right in pairwise(samples))
    expected = freq * 2 ** (preset.value / 12)
    assert crossings * rate / len(samples) == pytest.approx(expected, rel=_TOLERANCE)
    assert processor.finish() == _EMPTY
    with pytest.raises(PyEzvizError, match="closed"):
        processor.process(b"\x00\x00")


@pytest.mark.parametrize("effect", [TalkVoiceEffect.LOWER, TalkVoiceEffect.HIGHER])
def test_live_sized_chunks_yield_audio_before_draining(effect):
    pytest.importorskip("av")
    rate = 16000
    samples_per_chunk = rate // 50
    chunk = b"\x00\x01" * samples_per_chunk
    processor = TalkVoiceProcessor(rate, effect)
    # Budget input samples, not runtime; leave headroom for FFmpeg versions.
    outputs = [processor.process(chunk) for _ in range(10)]
    processor.finish()
    assert any(outputs), "No output in the first 200 ms of 20 ms chunks"


def test_empty_shifted_processor_can_close_without_audio():
    pytest.importorskip("av")
    processor = TalkVoiceProcessor(16000, TalkVoiceEffect.HIGHER)
    assert processor.process(b"") == _EMPTY
    assert processor.finish() == _EMPTY


def test_documented_talk_effect_example_executes_without_a_call(monkeypatch):
    path = Path(__file__).resolve().parents[2] / "docs" / "talk-routes.md"
    fences = re.findall(r"```python\n(.*?)\n```", path.read_text(), re.S)
    (code,) = [block for block in fences if "def apply_talk_effect(" in block]
    example: dict[str, Any] = {}
    exec(compile(code, str(path), "exec"), example)
    monkeypatch.setitem(sys.modules, "av", None)
    pcm = [b"\x01\x00", b"\x09\x00"]
    assert list(example["apply_talk_effect"](pcm, 8000, TalkVoiceEffect.ORIGINAL)) == pcm
