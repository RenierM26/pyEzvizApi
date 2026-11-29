# Explicit Talk routes (experimental)

`pyezvizapi.streaming.talk.open_talk()` prepares exactly one requested route.
Construction performs no network I/O; entering the context starts the call.
There is no automatic route detection, fallback, reconnect, microphone access,
audio playback on the host, or PCM conversion. These changes are unreleased.

| Route | Implementation | Protection | Qualification |
| --- | --- | --- | --- |
| `local-direct` | HCNetSDK command-port AAC session, including older login replies | Camera LAN login; audio is unencrypted, trusted LAN only | Existing H9c profile; CV310 Husky playback and incoming audio checked separately; concurrent duplex/remote release unqualified |
| `relay` | Experimental ordinary TTS legacy session, explicit opt-in required | Weak native ECDH envelopes, **not secure media authentication** | One BC1C AAC playback and incoming-audio check in separate calls; concurrent duplex/remote release unqualified |
| `p2p-dtls` | **Incomplete**, refused before network access | Vendor-issued selected-device identity binding unresolved | Not enabled |

`talk_route_status(route)` returns separate `implementation`, `protection`,
and `hardware_qualification` fields. It does not inspect a device, report
entitlement, or guarantee compatibility. Local-direct/relay **preview** traces
motivated these route choices; preview success does not qualify Talk on those
cameras. Switching to an owner account may change entitlement, but is not a
substitute for the missing P2P identity contract.

## Apply an optional outgoing voice effect

Android's voice changer (capability 481) processes outgoing audio on the
handset. Its higher/lower levels are cached per device on the handset,
not saved to a cloud camera setting. This is separate from the camera's
persistent [Voice Style](audio-controls.md#chimes-sound-effects-and-schedules).

To give callers the same three choices, use `TalkVoiceEffect.ORIGINAL`,
`LOWER`, or `HIGHER` with `TalkVoiceProcessor`. The shifted presets use
the app's default offsets (−7 and +7) with a PyAV/FFmpeg implementation,
not its proprietary DSP. `ORIGINAL` passes through exactly and does not
require PyAV. Shifted modes require `pyezvizapi[streaming]`.

Feed mono signed 16-bit little-endian PCM at 8, 16, or 48 kHz, using the
same rate as the downstream encoder. For live Talk, start with 20 ms
chunks (320, 640, or 1,920 bytes at 8, 16, or 48 kHz respectively). The
one-second limit per call is not a recommended chunk size: larger chunks
can delay the first output. Use one processor per outgoing stream. `process()` may return no samples yet;
`finish()` drains pending samples and closes the processor. The shift
has filter latency and approximate duration. Reframe and encode its PCM
output before handing it to Talk; don't pass it directly to
`send_audio()`. It does not access a microphone, process incoming audio,
open a call, change a remote preference, or change route support.

```python
from collections.abc import Iterable, Iterator

from pyezvizapi.streaming.voice_effects import TalkVoiceEffect, TalkVoiceProcessor


def apply_talk_effect(
    pcm_chunks: Iterable[bytes], sample_rate: int, effect: TalkVoiceEffect,
) -> Iterator[bytes]:
    processor = TalkVoiceProcessor(sample_rate, effect)
    for chunk in pcm_chunks:
        if shifted := processor.process(chunk):
            yield shifted
    if tail := processor.finish():
        yield tail
```

## Route selection

- **Local-direct:** pass an existing `HcNetSdkPurePythonClient`. Its LAN endpoint
  selects the device, so do not supply `serial`. `channel` maps to its one-based
  `voice_channel`, not necessarily a video lens. This delegates the existing
  [LAN Talk API](streaming.md#lan-two-way-talk), preserving its profile checks,
  caller-owned pacing and receive-timeout semantics. Use camera LAN credentials,
  not the cloud account password. One CV310 Husky speaker test was audible at
  the operator's existing 90% volume. A separate incoming recording decoded and
  was confirmed by the operator. Concurrent duplex and remote release remain
  unverified; this is not a recommendation to set every camera to 90%.
  Opening Talk does not change the speaker volume.
- **Relay:** pass a signed-in `EzvizClient`, exact `serial`, one-based `channel`
  and **`allow_legacy_relay=True`**. Alternatively construct
  `LegacyRelayTalkSession` with those same arguments. Missing consent fails
  before metadata requests or socket creation. There is no automatic login.
- **P2P/DTLS:** raises `TalkRouteIncompleteError` before using the client or
  network. It never falls back to either implemented route. The
  [vendor-issued identity requirement](cloud-talk-peer-identity.md) is unchanged;
  no manual enrollment, TOFU, certificate verifier or DTLS live adapter is added.

## Legacy relay security boundary

This is a deliberately separate compatibility policy, **not a secure mode**:

1. A fresh, serial-scoped, verified HTTPS request selects the channel's VTM
   public key/version and the same observation's device TTS host/ordinary port.
   Missing, contradictory or stale metadata is refused. DNS results must be
   public unicast addresses on the validated vendor relay hostname.
2. One separate streaming token comes from the current account's regional
   HTTPS origin. Requests use certificate verification, no environment proxy or
   netrc credentials, no redirects and bounded response sizes. Account tokens
   are never sent as relay credentials. Account-epoch checks precede START and
   each media operation, including after send pacing. They are point-in-time
   checks, not an atomic lease preventing concurrent account changes or remote
   revocation. A caller-known logout/revocation must cancel and close the call.
3. The relay socket is ordinary TCP, **not TLS**. START is command-ECDH wrapped;
   the command response must contain an independently keyed device request.
   Its embedded public key is accepted **without a vendor-authenticated mapping
   to the selected camera**. It is never persisted as a trusted pin. Metadata
   consistency is not proof of relay possession or selected-camera identity.
4. Media uses the separate device context; STOP uses the original command
   context. Clear START/media/control records, unsupported transitions,
   replay/out-of-order records, missing device negotiation and identical
   command/device session keys are refused. There is no clear-record fallback.
5. Native compatibility still inherits the demonstrated CRC-text MAC defect
   and lack of directional key separation. The MAC can omit ciphertext, so
   passing it **does not reject all tampering**. Neither the public header nor
   the decrypted body is authenticated camera evidence. See the
   [primitive evidence](cloud-talk-protection.md). No confidentiality or
   end-to-end integrity guarantee is made for this compatibility route.

Explicit consent only authorizes this implementation policy. It does not
qualify a device, authorize recording the surroundings, or prove audibility.

## Relay media and lifecycle contract

- `timeout` and `duration_seconds` must be finite, positive and at most 60 seconds.
  Startup has one timeout budget spanning metadata, connection, token and START.
  The duration clock starts after accepted startup. Each later operation is
  bounded by both its timeout and the remaining duration. Expiry is enforced on
  subsequent I/O/close; no background timer closes an abandoned session. Always
  use a context manager.
- `start_response_header` is `None` until a complete first relay header has
  arrived. It then exposes an immutable `TtsStartResponseHeader` with integer
  `kind`, `selector`, `status` and `body_length`, retained after failure and
  local cleanup. A partial header never supplies a guessed status. Generic
  startup errors include these numbers when available, without reply contents,
  credentials, keys or addresses. These are **unauthenticated peer claims**,
  not proof of the selected camera's state; they do not authorize a redirect,
  retry, clear-media fallback or relaxed validation.
- `audio_format` is `None` until an explicit, recognized START codec is parsed.
  It exposes the app's codec, sample rate, bitrate and samples per unit; it is
  not a measurement of the peer's codec fidelity. Unknown/missing formats fail,
  with cleanup, rather than defaulting to G.711. The explicit legacy route also
  accepts the observed `restult: ...;audio_code_type: ...` preamble and an
  optional final semicolon. It normalizes only those two colon-delimited fields;
  duplicate keys, malformed fields and missing device ECDH remain errors. The
  default strict-peer research parser keeps its original grammar. A valid legacy
  reply with no `ecdh` field reports `START omitted device media negotiation;
  clear-media fallback is disabled`. This fixed diagnostic survives local cleanup
  without exposing reply contents; it does not declare the device unsupported or
  prove an account-ownership problem. Empty/invalid keys still fail generically.
- `send_audio(bytes)` accepts exactly one pre-encoded G.711 mu-law/A-law unit
  (160 bytes, 8 kHz mono, 20 ms) or one MPEG-4 AAC-LC ADTS frame (16 kHz mono,
  1,024 samples, 64 ms). AAC syntax/boundaries are checked, not bitrate or CRC.
  Prepare audio before entering the call; arbitrary PCM/WAV is not accepted.
- Sends are spaced by at least the preceding unit's duration; lateness stretches
  the schedule rather than causing catch-up bursts, dropped units or replay.
  Normal close waits through the final nominal unit duration within the remaining
  budget. That wait is not proof of remote playback, delivery or drain.
- Opus presets 19/20/21 may be received as opaque original records. **Opus sending
  is unavailable** until packet-duration validation is implemented. Recognition
  of a preset is not an Opus encoder or decoder.
- `receive_audio(timeout=...)` returns one encoded body, with nonzero media
  status refused. It does not decode, play, save or verify codec syntax.
  `None` means terminal/closed, **not idle**. A timeout or partial EOF is terminal
  and closes the call; do not use tiny-timeout polling as with the LAN API.
- One caller owns each operation; calls are synchronous and caller-interleaved.
  A blocked receive prevents a simultaneous send. This is **not an independently
  progressing real-time duplex pump**. No worker, callback queue or unbounded
  receive backlog is created. At most one decoded record is buffered, with
  independent limits of 10,000 received raw records and 16 MiB including START,
  headers and envelope overhead; post-start raw bodies are capped at 11,264 bytes.
- `cancel()` is thread-safe and sticky. Established-socket reads/writes observe it
  at bounded polling points. TCP connection establishment is deadline-limited but
  not cancellation-polled; account HTTP/system DNS cannot be forcibly interrupted.
  Elapsed budgets and cancellation are checked after those calls. `close()` can cancel another owner and wait a bounded
  time; `owner_busy` is nonfinal, not evidence that the owner has stopped.
- Cleanup attempts one command STOP only after accepted startup with intact
  outbound framing and an available transport, then releases local resources.
  Uncertain partial writes close without appending a STOP. Receive failures can
  already have closed the adapter, in which case best-effort STOP cannot succeed.
  `close_outcome` preserves the primary failure and separate local-close/START/
  STOP-write observations. No STOP result is labelled acknowledgement or remote
  camera release. Interrupting final-unit pacing still attempts STOP/local cleanup
  before propagating the caller's exception. Repeated close is idempotent; a closed
  session cannot be reused.

### Bounded encoded-clip example

This function sends caller-prepared G.711 units and does not read or record
incoming audio. Calling it activates the selected camera's Talk path; use only
with an authorized, attended camera. Pass the expected codec explicitly so an
unexpected AAC/Opus negotiation cannot misinterpret the supplied bytes.

```python
from collections.abc import Iterable

from pyezvizapi import EzvizClient
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.talk import LegacyRelayTalkSession


def send_legacy_g711_clip(
    client: EzvizClient, serial: str, frames: Iterable[bytes], *, codec: str
):
    if codec not in {"pcm_mulaw", "pcm_alaw"}:
        raise ValueError("Prepare mu-law or A-law units explicitly")
    call = LegacyRelayTalkSession(
        client, serial, channel=1, allow_legacy_relay=True,
        timeout=5.0, duration_seconds=10.0,
    )
    with call:
        if call.audio_format is None or call.audio_format.codec != codec:
            raise PyEzvizError("Prepared audio does not match the negotiated codec")
        for frame in frames:
            call.send_audio(frame)  # One 160-byte unit; built-in minimum spacing.
    return call.close_outcome  # Local observations, never remote acknowledgement.
```

## Intermittent battery-camera startup refusal

A BC1C attended playback attempt failed while checking the first relay header,
before START acceptance, codec parsing or any outgoing audio. Its original
receipt retained only the stack and 16 consumed wire bytes, not the header
values. The exact rejection status therefore cannot be recovered from that
receipt. Two later control-only START/STOP attempts succeeded with the unchanged
SDK, negotiated AAC and closed locally. Subsequent separately attended playback
and incoming-audio tests also passed, as recorded below. None of these successes
establishes sleep, volume, ownership, a busy camera or a relay redirect as the
original failure's cause.

The preserved header diagnostic above prevents losing the same evidence on a
future failure. It does not add automatic retries or claim to fix the
intermittent service/device condition. Obtain fresh attended readiness before
another playback or receive test.

The app has a separate battery sleep-extension operation (Talk uses type 4).
The inspected presenter invokes it through the operation/limit handling path;
its existence is not evidence that every START requires it. Do not change
battery sleep settings or send that operation speculatively to hide an unknown
startup rejection. A later control-only comparison accepted START both before
opening app live view and immediately after closing it. Initial sleep was only
suspected, not measured; Talk itself might wake the device. That comparison did
not reproduce the failure or establish a mandatory live-view prerequisite.

## Evidence and qualification

The adapter composes existing source-backed primitives, not a newly inferred
protocol from preview route names. In retained Android 7.6.9.1104 ARM64
`libezstreamclient.so` (Build ID
`300ed56c35207ae5a7cdcfcf6a3fdeb16b252ee4`), `MakeStartMsgEx`
`0x229aa8` appends `&devecdh=1&tls=0` to its JSON URL copy
(`0x229cf4–0x229d2c`); `MakeStopMsg` `0x22a6f8` wraps the original
active URL. The app's `TALK_FULL_DUPLEX` value is 1. The adapter does not
substitute the unrelated preview transport parameters or QoS/V2 codec enums.

Offline tests use real loopback TCP, synthetic independent command/device keys,
fragmented envelopes and mocked account HTTPS. They cover explicit consent,
route refusal, native START/STOP shapes, codec limits, different media in each
direction, real AAC encoding/decoding, pacing, cancellation, duration, account
changes, record/byte budgets, malformed records and cleanup. These are not camera
captures. No microphone, device speaker, live account, private key dump or relay
hardware qualification is exercised by these tests.

### Bounded hardware control matrix

On 2026-11-29, one BC1C battery camera and one CV310 Husky were checked on the
existing test account, using fresh scoped inventory and saved LAN credentials.
No microphone, outgoing audio, incoming media read, account switch or P2P/DTLS
operation was performed. Opening Talk can make a camera emit upstream data;
this check did not read, record or inspect that media.

| Device | Route | Observed outcome |
| --- | --- | --- |
| BC1C battery | Local-direct | Not attempted: current inventory provided no LAN address. No guessed address or port scan. |
| BC1C battery | Legacy relay | Accepted START, independent device-envelope negotiation, explicit AAC enum 7; one STOP write completed and local sockets closed. |
| CV310 Husky | Local-direct | Native port-8000 login matched the selected serial; after the older-login fix below, AAC format `(7, 1, 3)` and Talk START were accepted. All three owned connections closed; no media sent/read. |
| CV310 Husky | Legacy relay | Outer kind 6 / selector 1 / status 0 and explicit AAC metadata, but no embedded device negotiation. Refused before media, without clear fallback; local socket closed. |

These are individual control observations, not model-wide media support.
No STOP acknowledgement, remote release or audibility was verified. All owned
Talk sockets and HTTP workers were gone at each final diagnostic receipt.
The zero-status relay replies do not demonstrate an account-ownership rejection;
the test account completed the battery's accepted negotiation.

Two compatibility fixes were reproduced offline before the final hardware
attempts: retain a unique same-device `resourceType=0, localIndex=0` inventory
row without selecting it as the positive video channel, and accept the observed
legacy metadata grammar above. Aliased/cross-device resources, duplicate
channels, unknown colon fields and missing/invalid device negotiation still fail.
Synthetic copies of the three metadata shapes select AAC enum 7 in both retained
native codec parsers. A loopback regression checks public START/STOP with the
observed grammar; a separate one proves a no-device-key reply never enables
media or a clear fallback.

The advertised EZVIZ CAS command port (9010 in this inventory) is not the native
HCNetSDK Talk port. The initial CAS-port attempt reset before login; the native
Husky result above uses documented port 8000, not automatic transport fallback.

### CV310 older-login compatibility

The initial Husky attempt stopped before the format query because this adapter
incorrectly required byte `0x60` in every login response. The selected camera
returns a complete **92-byte (`0x5c`) base response**. The additional capability
array is optional; absence is not a missing credential or a cloud-ownership
rejection. The fix accepts the complete base prefix and defaults only the absent
optional voice-layout flag to zero. It still requires the selected serial,
successful authenticated codec query, exact supported AAC profile and accepted
START. Replies shorter than 92 bytes remain outside this adapter's supported
layout and fail before the query. Fully received frame bounds are checked by the
command client; this does not accept a truncated declared frame.

Source evidence is the retained x86-64 `libHCCore.so`, SHA-256
`db0f2ea8f300b789c1f1ce3f05a0e734f79d201a8c43b48f0684da670f160b26`:

- Parser `0xe470a` zeroes 252 bytes at `0xe474d–0xe475e`, then copies at most
  the declared body length at `0xe476a–0xe4797`. The optional array at body
  offset `0x5c` is copied to parsed-info offset `0x58` at `0xe4eb5–0xe4ee5`.
- The login caller copies that array into user-info offset `0x5c`
  (`0xdb0e3–0xdb10a`). `Core_GetDevSupportFromArr` delegates to the indexed
  accessor `0xd5c72`, which reads user-info `0x5c + index` at `0xd5caa`.
  Thus index 4 is body byte `0x60`, including native zero-extension.
- In retained `libHCVoiceTalk.so` (SHA-256
  `e98a0fc4ea60827e3f38683a2f12e8ffaee77c10435eccf789d2323d1f1fc186`),
  `PackSendExData` `0x26cb0` requests index 4
  and masks bit 0 (`0x26cd8–0x26cf4`). Set selects a 64-byte START tail;
  clear selects the original four-byte channel tail. It is a layout flag, not
  permission to skip codec or START validation.

A bounded offline execution of the original parser passed **28 synthetic
cases**: lengths 92–97 and 252, absent/present flag values 0/1/2/255, nonzero
neighboring bytes, and poisoned bytes beyond the declared input length. There
were no network calls or vendor-process execution. Committed regressions cover
the optional-field boundary, non-bit-0 flags, exact native START vectors,
wrong-serial/short-base/codec/refusal failures and all-socket cleanup.

After the fix, one control-only Husky retry accepted the codec query and START,
then immediately closed the media and login sockets. No microphone, audio read
or write, account switch or camera-setting change was performed. The relay
result remains the earlier no-device-negotiation observation: its compatibility
is **incomplete under the implemented policy**. The native app's clear-media
branch is not enabled, and P2P/DTLS remains separately incomplete.

### Attended CV310 speaker qualification

Subsequent attended tests used the same SDK revision, channel 1 and unchanged
37-frame synthetic AAC clip. Neither 10% nor 30% speaker volume was audible;
the temporary 30% setting was restored to the original 10%. The operator then
reported that the EZVIZ app was audible at 90%. A read-only SDK check confirmed
that the camera's speaker setting was now 90%.

With fresh listener readiness and the app's Talk session ended, one SDK LAN
retry at that existing setting produced **two clear tones**, confirmed by the
listener. All 37 frames were written at 64–66 ms spacing; all three owned Talk
connections closed and socket counts returned to baseline. The SDK made no
setting write: the full speaker configuration was unchanged at 90% afterward.
No microphone or incoming-media read was used. See the
[bounded speaker diagnosis and native checks](talk-husky-speaker-diagnosis.md).

The result required no codec/framing change, automatic gain, channel change or
weaker relay protection. Do not turn these observed volume settings into a
default, an automatic escalation or a replay.

### Separately attended send and receive checks

Subsequent explicitly authorized tests on 2026-11-29 added these observations:

| Device and route | Outgoing audio | Separate incoming audio | SDK revision |
| --- | --- | --- | --- |
| CV310 Husky, local-direct | The 37-frame clip above was audible at the operator's existing 90% volume | 160 AAC frames decoded to 10.24 seconds of 16 kHz mono audio; the operator confirmed the recording | `65259ec` for playback; `fdd0519` for receive |
| BC1C battery, legacy relay | The unchanged 37-frame / 6,553-byte clip was audible | 307 AAC frames / 81,338 encoded bytes decoded to 19.648 seconds of 16 kHz mono audio; the operator confirmed the tests | `b4a5492` |

Each direction used its own fresh readiness and finite call, not simultaneous
duplex. No host microphone was used, no automatic replay occurred, and these
successful calls did not write volume or camera settings. Local sockets closed
and socket counts returned to baseline. Both BC1C calls accepted relay header
kind 6 / selector 1 / status 0 with a 324-byte body, negotiated AAC, and completed
one STOP write. Neither camera supplied independently verified remote-release
evidence. Private recordings, keys, serials and account data are not published.

The unreleased route-status labels are now
`h9c_profile_cv310_send_receive_checked` and `bc1c_aac_send_receive_checked`.
They describe those bounded observations, not a complete firmware/channel/network
matrix, model-wide support, secure protection or independently progressing
duplex. The earlier startup refusal remains unexplained, not fixed by the
successful retest or by the numeric-header diagnostic.

Review readiness is separate from release qualification. This PR can be reviewed
as an explicitly experimental interface; do not promote general cloud Talk
support until the [release matrix](cloud-talk-release.md) is satisfied. Secure
relay/P2P qualification remains distinct from this weak compatibility route.
