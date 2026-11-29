# Cloud two-way Talk: experimental SDK foundation

This draft adds private building blocks, not a supported Cloud Talk API.
It does not change the existing LAN Talk path, CLI, or Home Assistant
behavior. There is no automatic route selection or fallback.

## What is implemented

- Ordinary cloud Talk: parse the selected device's advertised relay metadata
  and encode bounded control and audio records. The private control-only
  probe requires the device to advertise ordinary TLS Talk mode and a TLS
  port. It verifies the relay certificate and hostname before requesting a
  separate Talk token, then attempts start and stop without opening an audio
  stream. Sending stop does not establish that the camera acknowledged it.
- QoS/BAV: private control and AAC/RTP framing, tested offline. No live
  transport or session negotiation is enabled.
- Legacy V2: private TCP control and TCP/UDP audio framing, exercised with
  synthetic data over loopback. Reachability probes are not peer
  authentication. No live legacy V2 path is enabled.

## What has been verified

The wire tests use synthetic fixtures. The ordinary control probe uses a
local TLS relay and a mocked account API. Legacy V2 tests exercise
bidirectional synthetic media and stop handling over loopback.

A separate Android diagnostic verified TLS 1.3 and the hostname on an
advertised relay, but the tested camera did not advertise ordinary TLS Talk
mode. No SDK Talk call was opened on that camera. A valid relay certificate
does not show that the camera supports Talk on that relay, or that the
working stock-app route protects audio in both directions.

Before exposing a cloud Talk API, verify authenticated startup, protected
media in both directions, the negotiated codec, and clean teardown on an
eligible camera. Do not treat a listening TLS port as capability or fall
back to unprotected transport.

## Ordinary Talk codec metadata

The private `parse_tts_audio_code` helper in
`pyezvizapi.streaming.cloud._tts_codec` inspects an accepted, plain ordinary
start reply. It returns only an explicit native enum value and the field
that supplied it. It does not configure an encoder, infer sample rate,
bitrate, channel count or RTP payload type, or enable audio. Unknown
nonnegative numeric values remain opaque rather than claiming codec support.

Two retained Android builds agree on the inspected parser:
`CTalkClnSession::IdentifyDevAudioCodeType` at ARMv7 `0x2a6e10`
(7.4.1.0421, Build ID `c22c1800f3de752c5240083b159b95334718ece8`) and
ARM64 `0x2287ec` (7.6.9.1104, Build ID
`300ed56c35207ae5a7cdcfcf6a3fdeb16b252ee4`). The latter's TLS start
wrapper reads the stored codec through `GetAudioCodeType` at `0x22fa94`.
These are static and isolated-native observations, not a camera negotiation.

Important protocol distinctions:

- `audio_code_value=N;` takes precedence over `audio_code_type=NAME;`,
  regardless of field order. Ordinary value 10 is G.729, whereas QoS/BAV
  uses 10 for Opus. Ordinary `OPUS_16` resolves to 20. Do not share enums
  across these paths.
- The app defaults absent, unknown or malformed metadata to value 1
  (G.711 mu-law). That is not evidence of an explicitly negotiated codec.
  The SDK refuses such input instead.
- The app searches names across the whole body, in a fixed order.
  `AAC_32` and `AAC_64` reach the earlier `AAC` match (7);
  `G729_A` reaches `G729` (10). A codec name in unrelated metadata
  can also win. The SDK accepts only exact, unambiguous names and rejects
  those suffix variants and disagreeing whole-body matches.
- The SDK's intentionally narrower input is bounded ASCII,
  semicolon-terminated `key=value` fields with unique keys. Numeric codes
  must be canonical nonnegative signed-32-bit decimals; partial numbers,
  implicit defaults and lookalike keys are refused. Errors do not echo
  response contents. Wrapped replies are not parsed without unwrapping.

The synthetic fixture `tests/fixtures/stream/tts_codec_native_vectors.json`
records 85 inputs evaluated by both native parsers, including precedence,
unknown values and substring collisions. Native execution used bounded
libc memory/allocation and integer-scan shims; it did not execute transport,
cryptography, app startup or media. The SDK tests distinguish matching
accepted values from deliberate strict rejection of permissive app behavior.
No proprietary binary or captured reply is included.

The control-only probe remains unchanged: it sends stop after accepted
start even if codec metadata is absent. Inspect returned metadata only
after that cleanup; a codec parsing error must not strand a started call.
Live format selection, protected media in both directions and acknowledged
teardown remain unverified.

## Offline regression tests

```sh
python -m pytest tests/streaming/test_tts*.py tests/streaming/test_bav_wire.py
```
