# Ordinary Talk: bounded offline PCM encoding

This is a **private, unwired** helper, not a supported Talk API or camera
qualification. It adds no public exports, control-session hooks, CLI or Home
Assistant changes. The [HA compatibility boundary](ha-compatibility.md) is
unchanged. No camera, microphone, network, credential or proprietary codec
library is used by this implementation or its tests.

## Supported subset and input contract

`pyezvizapi.streaming.cloud._tts_encoder.TtsPcmEncoder` accepts an explicit
`TtsAudioCode` from the ordinary metadata parser. That value selects the
[source-backed app preset](cloud-talk-media.md), **not** an independently
negotiated rate/channel configuration. The caller must establish appropriate
metadata/authentication separately; constructing a dataclass is not proof.

| Ordinary enum | Backend encoder | PCM input per unit | Output per unit |
| --- | --- | --- | --- |
| 1 | `pcm_mulaw` | 160 signed PCM16LE mono samples at 8000 Hz (320 bytes) | 160 G.711 mu-law bytes, 20 ms |
| 2 | `pcm_alaw` | Same | 160 G.711 A-law bytes, 20 ms |

Only these two codecs are supported. There is no fallback for unknown codes,
AAC, Opus, G.729, PCM or enums from QoS/BAV/V2. G.711 is lossy companding;
the implementation does not claim lossless recovery or bit-exact equivalence
to every retained native build.

The constructor requires an explicit `sample_rate=8000`. Channels must be 1
and `pcm_format` must be `"s16le"` (both default to these values). A mismatched
rate, channel count or representation is rejected, not converted. Big-endian
hosts are explicitly unsupported because PyAV's packed `s16` uses host byte
order. There is no WAV/container reader, float conversion, channel mixing,
gain, AGC, silence insertion, resampling, DTX, padding or tail truncation.
A supplied byte string must actually match its declared format; arbitrary
PCM bytes cannot reveal a falsely declared sample rate or a container header.

## Backend and packet boundary

PyAV is imported only when constructing a supported encoder. Importing the
module or the SDK does not require it. The existing optional `streaming` extra
selects `av>=19.0.0,<20`; this helper requires a verifiable PyAV version >=19
and never invokes a command-line transcoder or downloads a backend. An absent
backend, unavailable codec, failed open or changed codec configuration fails
explicitly with `PyEzvizError`. Backend exceptions are replaced with generic
errors with suppressed chaining, so ordinary formatted tracebacks do not echo
backend-supplied PCM/packet contents.

Each complete 320-byte PCM unit becomes one PyAV audio frame with explicit
sample PTS and time base. The encoder requires **exactly one** returned packet,
160 bytes, matching PTS/DTS, duration 160 and time base 1/8000. It preserves
that packet as one `TtsEncodedUnit`; it does not concatenate packets, create
RTP or add Talk headers. Any buffering, splitting, unexpected timing, size
change or backend exception fails closed. Final flush must produce no packet.

The packet's reported duration alone is insufficient evidence. Tests decode
the real payloads and verify the exact total sample count. Golden G.711
companding vectors and all 65,536 PCM16 values verify signal scale/sign and
normal quantization rather than assuming decoder success proves preservation.

## Bounds and ownership

- Single owner, synchronous, not thread-safe; no background worker or queue.
- `feed(pcm)` accepts immutable bytes, 1 through 11,264 bytes per call.
  Arbitrary fragmentation, including a split 16-bit sample, is supported.
- At most 319 unencoded PCM bytes remain between calls. Processing temporarily
  adds at most one input block (11,583 buffered bytes total); each call returns
  at most 36 independent units. Output retained by the caller is its responsibility.
- `max_units` defaults to 3000, can be reduced to an integer in 1..3000,
  and cannot be raised above that hard bound. At 20 ms/unit this is at most
  60 seconds, 480,000 samples or 960,000 PCM bytes per instance.
  Limit checks include partial pending PCM and precede backend work for the call.
- `finish()` requires an exact unit boundary. Even one trailing byte fails;
  no partial final sample/frame is padded, dropped or reported as successful.
  An empty stream may finish successfully and produces no units.
- Failed feed/finish drops pending PCM and the backend reference and makes
  the encoder terminal. Successful finish is also terminal. `discard()` is
  idempotent, does not flush, and does not claim successful completion.
  PyAV releases its native context when its last reference is dropped.
- Earlier returned units cannot be recalled. A later-unit failure in one call
  returns no partial tuple from that call, but `emitted_units` can count
  successfully encoded units from it. This counter measures encoding only,
  never network delivery, audibility or transactional completion.
- Bounds constrain input, output and calls, not a native-code wall-clock
  deadline. PyAV/FFmpeg is a trusted optional dependency, not sandboxed here.

## Why AAC and Opus are refused

The native media audit establishes 1024-sample AAC-LC ADTS units and individual
20-ms raw Opus packets. It does **not** establish a finite-stream skip/trim
contract for ordinary Talk records. Silently dropping delayed output clips
speech; flushing and sending it can append padding; trimming metadata from
a container cannot be represented by simply concatenating raw packet bytes.

A reproducible diagnostic in `tests/streaming/test_tts_encoder.py` feeds
three complete silence units to real PyAV encoders, then flushes and decodes
new raw packets without timestamp/trim side data. With PyAV 19.0.2 and
libavcodec 63.1.102:

| Encoder configuration | First packet PTS | Flush behavior | Raw decoded duration |
| --- | --- | --- | --- |
| libopus, mono, 8 kHz, 16 kbps, voip, 20 ms | -52 samples | One extra packet; reported duration 52 samples | 80 ms for 60 ms input |
| libopus, mono, 16 kHz, 16 kbps, voip, 20 ms | -104 | One extra packet; reported duration 104 | 80 ms for 60 ms input |
| libopus, mono, 48 kHz, 16 kbps, voip, 20 ms | -312 | One extra packet; reported duration 312 | 80 ms for 60 ms input |
| AAC, mono, 16 kHz, 32 kbps, fltp | -1024 | First encode buffers; flush returns two packets | 4096 samples / 256 ms for 3072 samples / 192 ms input |

Every tested context reported `delay == 0`. That field therefore cannot
by itself establish zero priming. The Opus tail packet's metadata duration
is shorter than its independently decoded raw content. The native FFmpeg
Opus decoder can also buffer a small number of output samples until decoder
flush, so tests sum all decoded samples using each frame's actual rate.

The AAC diagnostic uses raw AAC plus decoder extradata, not an implemented
Talk ADTS encoder. Adding ADTS headers would not solve its sample-delay
problem. These are host-backend observations with synthetic silence, not
native bitstream parity or camera-accepted profile claims. Another codec
configuration might reduce delay, but no such setting is assumed to preserve
the native preset or remove all trimming requirements. Supporting these
codecs requires a separately verified finite-stream policy; this helper
refuses them before loading a backend.

## Offline example and validation

This synthetic example produces one unit, not a live audio send:

```python
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode
from pyezvizapi.streaming.cloud._tts_encoder import TtsPcmEncoder

encoder = TtsPcmEncoder(
    TtsAudioCode(1, "audio_code_value"),  # synthetic explicit ordinary enum
    sample_rate=8000,
    max_units=1,
)
try:
    assert encoder.feed(bytes(17)) == ()
    units = encoder.feed(bytes(303))
    encoder.finish()
    assert len(units) == 1 and len(units[0].payload) == 160
finally:
    encoder.discard()
```

Focused checks (development and streaming dependencies already installed):

```sh
python -m pytest tests/streaming/test_tts_encoder.py tests/streaming/test_tts_media.py tests/streaming/test_tts_codec.py
ruff check pyezvizapi/streaming/cloud/_tts_encoder.py tests/streaming/test_tts_encoder.py
ruff format --check pyezvizapi/streaming/cloud/_tts_encoder.py tests/streaming/test_tts_encoder.py
mypy pyezvizapi/streaming/cloud/_tts_encoder.py
```

Real encoding/decoding tests skip explicitly if maintained PyAV is absent;
the optional-dependency, malformed constructor, fake-backend/state and
exception-redaction tests still run. Missing diagnostic AAC/libopus encoders
skip only their refusal-evidence tests. A skipped real backend test is not
proof of successful encoding. Authenticated startup, protected bidirectional
transport, pacing, remote drain, camera audibility and teardown remain separate,
unverified gates.
