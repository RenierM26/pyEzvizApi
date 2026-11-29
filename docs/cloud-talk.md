# Cloud two-way Talk: experimental routes and protocol foundation

This work includes an [explicit route API](talk-routes.md): existing
local-direct AAC, experimental **opt-in legacy relay**, and an explicitly
**incomplete P2P/DTLS route**. Separate CV310 LAN and BC1C relay playback/receive
checks passed, but neither is a complete hardware qualification matrix or a
supported secure Cloud Talk API. Existing LAN behavior is preserved apart from
the documented older-login compatibility fix; CLI and Home Assistant behavior
are unchanged. There is no automatic route selection or fallback.

## What is implemented

- Explicit ordinary legacy relay: fresh account-scoped metadata/token acquisition,
  separate command/device envelopes, encoded G.711/AAC sends, encoded receives,
  finite budgets and local cleanup. `allow_legacy_relay=True` is mandatory.
  Native weak MAC/directional separation and unbound device-key limitations are
  exposed, not repaired or represented as secure camera authentication. See
  [the exact route contract and limitations](talk-routes.md).
- Ordinary TLS control probe: parse the selected device's advertised relay metadata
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

The [current attended send/receive evidence](talk-routes.md#separately-attended-send-and-receive-checks)
records successful CV310 LAN and BC1C legacy relay calls separately from these
offline controls. Concurrent duplex, independently observed remote release and
secure selected-camera identity remain unverified. The original intermittent
battery START refusal was not reproduced or proven fixed.

A separate Android diagnostic verified TLS 1.3 and the hostname on an
advertised relay, but the tested camera did not advertise ordinary TLS Talk
mode. No SDK Talk call was opened on that camera. A valid relay certificate
does not show that the camera supports Talk on that relay, or that the
working stock-app route protects audio in both directions.

Before promoting supported secure cloud Talk, verify authenticated startup,
protected media in both directions, the negotiated codec, and clean teardown
on an eligible camera. The opt-in legacy API has different, explicitly weak
protection; it does not satisfy that gate. Do not treat a listening TLS port
as capability or fall back from a requested secure transport.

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
Live format selection and media were subsequently checked only through the
explicit legacy/LAN routes above. Secure ordinary TLS media and acknowledged
teardown remain unverified.

## Protection, media and lifecycle investigation

The detailed, build-pinned traces are:

- [Ordinary protection and two-session activation](cloud-talk-protection.md):
  command and device sessions are separate. The private
  `_tts_protection` primitives also serve the opt-in legacy adapter, but
  **are not a secure transport**.
  Native-compatible CRC-text MAC validation does not establish full-payload
  authentication or safe directional nonce separation.
- [Media units and callback delivery](cloud-talk-media.md): ordinary enum
  selection, app encoder presets, AAC ADTS and Opus record boundaries.
  A recorder buffer or a 320-byte callback is not a codec-frame clock.
- [Lifecycle and single-owner receive framing](cloud-talk-lifecycle.md):
  STOP ignores status/body in the app; local return zero is not remote
  acknowledgement. The private `_tts_demux` preserves bounded record
  identity, rejects downgraded/ambiguous kinds, and does not decrypt
  protected-looking envelopes or treat them as lifecycle success.
- [Injected-I/O session engine](cloud-talk-session.md): startup/receive
  ownership, encoded writes, cooperative cancellation and local cleanup now
  compose under injected I/O. The legacy route now supplies its own adapter;
  the engine itself is not a transport or concurrent-duplex API.
- [Verified TLS I/O adapter](cloud-talk-tls-io.md): adopts a caller-owned
  connected socket and performs chain/hostname verification with bounded
  nonblocking I/O. Local TLS tests do not qualify the relay's inner-command
  profile, account/token binding or the onward camera hop.
- [Bounded duplex exchange](cloud-talk-duplex.md): a single verified TLS owner
  advances independent send and receive streams with explicit byte/record
  budgets. This finite post-start batch is not a paced, production call;
  streaming production/consumption and hardware qualification remain open.
- [Finite paced lifecycle](cloud-talk-paced-lifecycle.md): joins strict START,
  matched G.711, independently progressing send/receive and STOP on one TLS
  lease. Fixed-anchor pacing prevents catch-up bursts and waits through the
  final unit duration; failures close locally without cleanup STOP. This is
  bounded offline composition, not a public or qualified live call.
- [Offline compatibility preflight](cloud-talk-preflight.md): reports exact
  device/channel observations, missing or ambiguous metadata, and advertised
  ordinary TLS candidates without treating them as authenticated or ready.
- [Finite PCM encoding](cloud-talk-encoding.md): optional PyAV converts exact
  mono PCM16LE units into G.711 mu-law/A-law without resampling or padding.
  AAC/Opus encoding is explicitly unavailable until delay/trim semantics are
  qualified; recognition of their enums is not encoding support.
- [Strict P2P AEAD packet subset](cloud-talk-p2p-aead.md): directional keys,
  authenticated packets, a fixed peer salt and non-evicting replay policy
  form an offline candidate, not a verified DTLS/camera binding.
- [Protected route alternatives](cloud-talk-protection-options.md): actual BAV
  DTLS media and modern P2P v3 AEAD paths offer alternatives to the weak
  profiles, but endpoint/device binding and live qualification remain open.
- [Selected-camera identity trace](cloud-talk-peer-identity.md): locates the
  device leaf's lifetime and pre-export verification boundary. The APK CA
  bundle is not a camera pin. No selected-camera identity verifier is
  implemented. Vendor-issued identity is required: a vendor-authenticated
  device-to-leaf/SPKI mapping or a vendor CA issuance contract, not manual
  enrollment or TOFU. Follow-up [account](cloud-talk-identity-account-trace.md),
  [native](cloud-talk-identity-native-followup.md) and
  [firmware](cloud-talk-identity-firmware-trace.md) traces recover no such
  contract. The firmware application remains opaque; matching plaintext
  `ezapp` or base loader components are needed to continue that offline lead.
- [QoS/BAV policy and real crypto divergence](cloud-talk-qos-protection.md):
  the tested native SRTP helpers use a fixed packet index and omit replay
  enforcement. Standard SRTP is not a drop-in replacement. Do not implement
  a live compatibility cipher that copies these behaviors.

The private [trusted-account metadata adapter](cloud-talk-metadata.md) now
owns a verified, non-redirecting, serial-scoped HTTPS acquisition and issues
process-local expiring receipts. It is offline-tested with synthetic HTTP;
those offline tests alone do not prove server acceptance or authenticate the
remote camera. Later BC1C legacy calls exercised server acceptance separately,
without resolving selected-camera identity.

The private [`_tts_provisioning` helper](cloud-talk-key-provenance.md) selects a camera-scoped key and
device-scoped relay from one supplied inventory observation. Account epoch,
channel, key/version, endpoint and explicit freshness checks are local
consistency policy; they do not authenticate JSON or establish the remote
device's identity. The explicit legacy route now consumes the trusted-account
adapter; the general public client and existing control-only probe are unchanged.

### Qualification is not the same as reconstruction

These traces close previously opaque branch/layout questions, not all
conditions for shipping cloud Talk. Remaining qualification must establish:

1. A selected, authenticated protection mode with adequate payload integrity,
   nonce/sequence policy and peer/key binding. Matching the native ECDH MAC
   or fixed-index QoS bytes alone is **not sufficient**.
2. Eligible-camera codec validation and bounded scheduling. Real G.711,
   Opus and AAC codec units now have synthetic cross-build/independent
   decoding evidence; native multi-unit Opus batching loses unit boundaries
   and must not be copied. These inputs do not qualify every device profile.
3. Integration of exclusive receive ownership, separate command/device
   contexts, cancellation, request correlation and local cleanup. The new
   finite paced helper now composes START, G.711 duplex and STOP offline;
   the explicit legacy wrapper composes a caller-interleaved session. Independent
   real-time duplex, device/profile binding and hardware qualification remain
   open; an experimental interface is not a supported secure call.
4. An eligible, explicitly authorized camera run demonstrating both media
   directions, protection of the relevant hops and independently observed
   remote completion. A relay TLS certificate, local STOP write, synthetic
   packet test or audible recording alone cannot substitute for these.

The previously inspected camera inventory did not advertise ordinary TLS
Talk mode 3. That retained observation is not a fresh fleet capability check.
No camera, microphone, recording or external-relay test was performed
for the original offline investigation. Later, separately authorized tests are
recorded in the current route evidence above. Only the explicitly
weak legacy interface is available experimentally; secure cloud Talk and
P2P/DTLS are not enabled.

## Compatibility and release testing

[Compatibility contract and release matrix](cloud-talk-release.md) describes
the remaining promotion requirements for the experimental interface,
without silently substituting LAN or insecure fallback routes. It includes
attended speaker/receive tests, cancellation and repeat-call qualification.
The private `_tts_media` assembler preserves encoded-unit boundaries across
fragmented callbacks; it is not a live encoder, decoder or scheduler.

## Offline regression tests

```sh
python -m pytest tests/streaming/test_tts*.py tests/streaming/test_bav_wire.py
```
