"""Opt-in local voice processing for the outgoing PCM side of Talk."""

from __future__ import annotations

from array import array
from enum import Enum
from fractions import Fraction
from itertools import pairwise
import sys
from typing import TYPE_CHECKING

from pyezvizapi.exceptions import PyEzvizError

if TYPE_CHECKING:
    from av import AudioFrame
    from av.filter import Graph

_BYTES_PER_SAMPLE = 2
_SAMPLE_RATES = (8000, 16000, 48000)


class TalkVoiceEffect(Enum):
    """The original, lower, and higher choices with Android's default pitch offsets."""

    ORIGINAL = 0
    LOWER = -7
    HIGHER = 7


def _native_pcm(pcm: bytes) -> bytes:
    if sys.byteorder == "little":
        return pcm
    values = array("h", pcm)
    values.byteswap()
    return values.tobytes()


class TalkVoiceProcessor:
    """Change pitch locally before encoding Talk audio, not on the device.

    Own one processor per outgoing stream. Feed mono signed 16-bit little-
    endian PCM; buffer and reframe the variable-size output before encoding.
    Shifted effects use PyAV and have buffering latency and small duration
    drift. The original effect passes samples through unchanged.
    """

    def __init__(self, sample_rate: int, effect: TalkVoiceEffect) -> None:
        """Select the session's PCM rate and one pitch preset."""
        if type(sample_rate) is not int or sample_rate not in _SAMPLE_RATES:
            raise ValueError("Talk voice effects require 8000, 16000, or 48000 Hz")
        if not isinstance(effect, TalkVoiceEffect):
            raise ValueError("effect must be a TalkVoiceEffect")
        self._sample_rate = sample_rate
        self._time_base = Fraction(1, sample_rate)
        self._position = 0
        self._closed = False
        self._graph: Graph | None = None

        if effect is TalkVoiceEffect.ORIGINAL:
            return
        try:
            from av import AudioFrame  # noqa: PLC0415 - optional streaming dependency
            from av.error import (  # noqa: PLC0415 - optional streaming dependency
                BlockingIOError as WouldBlock,
                EOFError as EndOfStream,
                FFmpegError,
            )
            from av.filter import Graph  # noqa: PLC0415 - optional streaming dependency
        except ImportError:
            raise PyEzvizError("Shifted Talk voice effects require pyezvizapi[streaming]") from None

        self._frame_type = AudioFrame
        self._pull_done = (WouldBlock, EndOfStream)
        self._ffmpeg_error = FFmpegError
        try:
            self._graph = self._configure(Graph(), effect.value)
        except FFmpegError:
            raise PyEzvizError("Could not configure Talk voice processing") from None

    def _configure(self, graph: Graph, semitones: int) -> Graph:
        rate = self._sample_rate
        pitch_rate = round(rate * 2 ** (semitones / 12))
        nodes = (
            graph.add(
                "abuffer",
                f"time_base=1/{rate}:sample_rate={rate}:sample_fmt=s16:channel_layout=mono",
            ),
            graph.add("asetrate", str(pitch_rate)),
            graph.add("aresample", str(rate)),
            graph.add("atempo", str(rate / pitch_rate)),
            graph.add("aformat", "sample_fmts=s16:channel_layouts=mono"),
            graph.add("abuffersink"),
        )
        for node, next_node in pairwise(nodes):
            node.link_to(next_node)
        graph.configure()
        return graph

    def _push(self, graph: Graph, frame: AudioFrame | None) -> bytes:
        parts = []
        try:
            graph.push(frame)
            while True:
                try:
                    output = graph.pull()
                except self._pull_done:
                    break
                if not isinstance(output, self._frame_type):
                    self._closed = True
                    self._graph = None
                    raise PyEzvizError("Unexpected frame from Talk voice processing")
                parts.append(bytes(output.planes[0])[: output.samples * _BYTES_PER_SAMPLE])
        except self._ffmpeg_error:
            self._closed = True
            self._graph = None
            raise PyEzvizError("Talk voice processing failed") from None
        return _native_pcm(b"".join(parts))

    def process(self, pcm: bytes) -> bytes:
        """Feed up to one second of PCM and return currently available samples."""
        if self._closed:
            raise PyEzvizError("Talk voice processor is closed")
        if not isinstance(pcm, bytes) or len(pcm) % _BYTES_PER_SAMPLE:
            raise ValueError("Expected aligned little-endian PCM bytes")
        samples = len(pcm) // _BYTES_PER_SAMPLE
        if samples > self._sample_rate:
            raise ValueError("Feed no more than one second of PCM per call")
        graph = self._graph
        if graph is None or not samples:
            return pcm
        frame = self._frame_type(format="s16", layout="mono", samples=samples)
        frame.sample_rate = self._sample_rate
        frame.time_base = self._time_base
        frame.pts = self._position
        frame.planes[0].update(_native_pcm(pcm))
        self._position += samples
        return self._push(graph, frame)

    def finish(self) -> bytes:
        """Drain buffered samples and close this processor; subsequent calls are empty."""
        graph, self._graph = self._graph, None
        self._closed = True
        return self._push(graph, None) if graph is not None else b""
