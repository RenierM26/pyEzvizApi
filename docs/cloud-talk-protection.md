# Ordinary Talk protection: offline evidence and remaining gates

This is an analysis of **ordinary TTS Talk**, not BAV/QoS, legacy V2,
preview media, or a supported Cloud Talk API. It supplements
[cloud-talk.md](cloud-talk.md). The SDK baseline inspected was `1997395`.
No camera, account, relay, microphone, or network test was performed.
No proprietary binary, disassembly, captured traffic, or real key is included here.

**Security boundary:** real native execution now proves that the CRC-text MAC
can omit the ciphertext entirely. Both native decoders accept a synthetic
ciphertext bit flip with an unchanged trailer and release changed plaintext.
A successful native MAC check must not be described as full packet
authentication. The original strict model was offline-only. Its primitives now
also power the [explicit opt-in legacy route](talk-routes.md), with an unbound
peer-key policy that makes **no secure identity or integrity claim**. The TLS
control probe is unchanged. The security ledger below remains unresolved;
compatibility wiring does not close it.

## Evidence scope

Addresses below are ELF virtual addresses, not runtime addresses. ARMv7
addresses omit the Thumb bit.

| Label | Reference | Build ID |
| --- | --- | --- |
| A32 | Android 7.4.1.0421, armeabi-v7a, `libezstreamclient.so` | `c22c1800f3de752c5240083b159b95334718ece8` |
| A64 | Android 7.6.9.1104, arm64, `libezstreamclient.so` | `300ed56c35207ae5a7cdcfcf6a3fdeb16b252ee4` |

A64 supplies the detailed TLS trace. A32 independently confirms the two
ECDH handles, offer/activation distinction, wrapper dispatch, non-TLS media
path and real primitive parity below; it is not evidence of A64 TLS behavior.

There are **36 passing isolated A64 native control-flow cases**. They execute
the original Talk encrypt/decrypt/setup wrappers under Unicorn, with bounded
allocation/string shims and **stubbed cryptographic functions**. Coverage:

- Encrypt: command request, command data, and device data selection, including
  the device selector overriding the request selector.
- Decrypt: command versus device handle.
- Three-byte and 1,100-byte inputs, success and primitive error.
- Eight combinations of TLS-active, global command-ECDH and device offer.
- Master-key, session-key and each verification-enable failure.

Those 36 wrapper tests establish branch selection, arguments, return propagation
and output mutation, not cryptography. Separately, **162 real native request/data
roundtrips** (81 per architecture), 24 adversarial/boundary observations and
four native formatter cases were executed as described below. Their distinction
from the original stubbed wrapper tests is intentional.

## Separate state, not a single “encrypted” boolean

Names in this table are analytical labels, not recovered C++ member names.
Offsets are relative to `CTalkClnSession`.

| State | A64 offset | A32 offset | Meaning |
| --- | --- | --- | --- |
| Command ECDH handle | `0x102d70` | `0x102ca8` | Outer control request/reply session |
| Device ECDH handle | `0x102d78` | `0x102cac` | Embedded device handshake and audio session |
| Device media activated | `0x102d80` | `0x102cb0` | Set after accepting embedded device ECDH request |
| Command wrapping enabled | `0x102d81` | `0x102cb1` | Selects ordinary kind-5 command envelopes |
| Device ECDH offer | `0x102d84` | `0x102cb4` | Requested capability; not proof of activation |
| Key version byte | `0x102da0` | `0x102cc4` | Argument for command request envelope |
| Master-key bytes | `0x102da1` | `0x102cc5` | Output of ECDH master-key generation |
| Generated session-key bytes | `0x102dc1` | `0x102ce5` | Input to command request envelope |
| TLS-media advertisement | `0x102df0` | Not asserted | Value appended as `&tls=` |
| TLS I/O object | `0x102de8` | Not asserted | `CTlsSendRecv` transport |
| TLS-active flag | `0x103938` | Not asserted | Controls TLS-versus-raw-socket I/O |

A64 constructor `0x22274c` zeros both handles, activation and command
wrapping at `0x222870–0x222884`, the offer at `0x2228a0–0x2228a8`,
and TLS-active at `0x22284c–0x22285c`.
`TalkEnableDevEcdh` (A64 `0x2233a8`, A32 `0x2a33e0`) changes the
offer, **not** the media-active flag.
`SetSupportTlsMedia` (A64 `0x22cf78`) only stores the advertisement.

### Key setup

`TTSCLN_SetTalkEcdhEncry` (A64 `0x22eb5c`) requires a non-null
handle/key buffer, nonzero length and nonzero low key-version byte. It calls
`TalkEnableDevEcdh` at `0x22ec18`, then `TalkSetEcdhEncry` at
`0x22ecb0`.

`TalkSetEcdhEncry` (A64 `0x223248`, A32 `0x2a32dc`):

1. Rejects an empty peer-public-key string.
2. Generates the master key from that public key (A64 `0x2232a0`;
   A32 `0x2a330a`).
3. Generates a separate session key (A64 `0x2232bc`; A32 `0x2a332e`).
4. Creates **two** sessions and enables session-key verification on each
   (A64 `0x2232cc–0x223304`; A32 `0x2a333e–0x2a3372`).
5. Stores the public key/version. On A64, when TLS-active is false,
   global `m_enableCmdEcdh` or the device offer enables command wrapping
   (`0x223344–0x2233a4`). When TLS-active is true, this step does not set
   command wrapping. It does **not clear a previously set flag**.

The global command-ECDH option is configurable as `cmdecdh`
(A64 `OssGrayConfig`, `0x222fd4`; `SetConfig`, `0x222ddc`).
An offer alone does not install a usable device media key: the device handle
must still process its inbound request envelope.

The first verification-enable failure returns `-5`; the second call's
return is not checked before proceeding. Both builds show this, and the
A64 stubbed test reproduces it. Also, `EZTTSClient::startVoiceTalk`
logs the setup result at `0x2096cc–0x2096dc` but proceeds to choose
a transport rather than branching on that result. These are app behaviors
to avoid copying into an SDK fail-closed policy, not proof that a particular
camera session lacked protection.

Global client-keypair installation is a different input:
`ezplayer_setClientECDHKey` calls
`ECDHCryption_SetPBKeyAndPRKey` at A64 `0x256704`.
The relationship between that private key, the supplied server public key,
key version, authenticated account provisioning and selected device is
**not established by these wrapper calls**.

## Control-to-device-media chain

### Commands use one session

`TalkEncEcdhEncryData` (A64 `0x2233c0`, A32 `0x2a33f0`)
takes two booleans after its input/output strings:

- `useForDev=true`: device handle, always
  `ECDHCryption_EncECDHDataPackage`.
- Otherwise, `request=true`: command handle plus version/master/session
  key, through `ECDHCryption_EncECDHReqPackage`
  (A64 `0x2234f8`; A32 `0x2a34ba`).
- Otherwise: command handle through the data-package primitive
  (A64 `0x223544`; A32 `0x2a34e4`).

The wrapper returns `-1` on primitive failure and only assigns its output
string on success. The synthetic tests confirm this for both buffer sizes.

When command wrapping is enabled, `MakeStartMsg` sends outer kind 5,
selector 1 and requests an ECDH request package (A64 `0x227a18–0x227a5c`).
`MakeStartMsgEx` sends kind 5, selector 4 and calls the same request wrapper
at `0x22a020`. Its wrapped JSON URL includes `&devecdh=<offer>`
and `&tls=<advertisement>` (`0x229cf4–0x229d2c`).
The unwrapped branch sends kind 1, selector 4 and appends `&tls=`
(`0x229e84–0x229f0c`).
Stop uses kind 5, selector 2 and the **command data-package** path
(`0x22a754–0x22a798`), not a fresh device handshake.

### The accepted wrapped reply seeds the other session

In the non-TLS branch of `SendAndWaitResponse` (A64 `0x227bb4`;
A32 `0x2a6900`), outer kind 6 with status zero selects command-handle
decryption (A64 `0x228230–0x2282f8`). Its decrypted semicolon-separated
body is split into key/value fields at `0x228400`.

An exact four-byte key `ecdh` is found at `0x228410–0x228450`.
A nonempty value, bounded to 340 encoded bytes on the inspected long-string
path, is base64-decoded at `0x228560`. That binary value is passed to
`TalkDecEcdhEncryData(..., useForDev=true)` at `0x228644`.
**Only after success** does `0x2286fc–0x228708` set device-media-active.
Missing/oversized embedded metadata does not establish device protection;
the app can return control success without activating it.

`TalkDecEcdhEncryData` (A64 `0x221f88`, A32 `0x2a2580`)
selects the appropriate handle and calls
`ECDHCryption_DecECDHPackage` (A64 `0x222078`; A32 `0x2a261c`).
That primitive can parse a request envelope and update the session's keys,
not merely decrypt a body using an already-known static key.

### Uplink and downlink are asymmetric gates

- **Uplink:** `InputTalkAudioDataEx` reads device-media-active at A64
  `0x226224–0x226234`. False produces ordinary kind 3 audio. True
  produces kind 7, encrypts only the encoded audio body through the device
  data session at `0x226334`, and uses the resulting encrypted length in
  the 16-byte outer record. Failure is not retried as clear audio.
  A32 counterpart: `0x2a5804`.
- **Downlink, raw-socket branch:** `RecvAudioDataRountine` accepts audio
  kinds 3 and 7 (`0x221aac–0x221ab4`). It attempts device decryption
  only for kind 7 **and** an already-active media flag
  (`0x221c38–0x221c44`), calling the wrapper at `0x221490`.
  A decrypt error drops the frame (`0x221494–0x2214bc`).
  Kind 3, and kind 7 without activation, bypass that decrypt branch.
  This is not an enforced “protected-only after negotiation” policy.
  A32 counterpart: `0x2a20d8`.

Consequently, a successful control response, offered `devecdh`, one
encrypted uplink packet, or the presence of a decrypt function does not
prove both directions were protected.

## TLS is a distinct ordinary path

A64 `EZTTSClient::startVoiceTalk` installs the certificate callback,
sets TLS-media advertisement to 1 and calls `TTSCLN_StartTalkByTls`
at `0x2096f8–0x20971c`; its other branch calls
`TTSCLN_StartTalkExRetry` at `0x209750`. TLS-active and the
advertisement are not the same field.

`TalkStartByTls` constructs a `CTlsSendRecv` object after connecting
(`0x22c550–0x22c580`); `ConnectTTSByTls` stores TLS-active on
success at `0x22c2a0–0x22c2a8`.
The transport class calls `mbedtls_ssl_write` at `0x22e3dc` and
`mbedtls_ssl_read` at `0x22e4fc`.

TLS-active plus a transport object selects that I/O in:

- `SendMessage`: `0x226b14–0x226b58`.
- `SendAudioDataRountine`: `0x2221e4–0x222204`.
- `RecvAudioDataRountine`: `0x2216b8–0x2216f8`.

The receive TLS branch consumes kind-3 audio directly
(`0x22177c–0x22179c`); other bodies follow the skip path
(`0x221a80–0x221aa8`). It does not feed kind-7 bodies into the
non-TLS decrypt path.
The TLS control branch accepts kinds 2/4 (`0x227f3c–0x227f48`) and
returns a plain body; it bypasses the non-TLS kind-6/embedded-`ecdh`
activation chain described above.

These branches prove a native **client-to-relay TLS media path exists**.
They do not prove camera capability, relay-to-camera protection, end-to-end
device authentication, or successful live teardown.
The app's key-setup call precedes TLS establishment; the setup-time
TLS guard is not evidence that command wrapping was later cleared.
A follow-through into the actual builders confirms that TLS-active does not
choose the command envelope: `MakeStartMsgEx` reads command-enabled
`+0x102d81` at `0x229c74–0x229c80`, selecting kind 5 at `0x229c84`
or kind 1 at `0x229e84`. `MakeStopMsg` makes the same selection at
`0x22a744–0x22a754`, with its plain branch at `0x22a7b8`.
Eight isolated native branch-slice executions (START/STOP × TLS-active
0/1 × command-enabled 0/1) reproduce this independence. They execute
only the selector and kind assignment, not the complete builders, TLS or
cryptography. The full builder disassembly separately reaches command
request encryption at `0x22a020` and command data encryption at `0x22a798`.
`HandleStartMsgEx` calls the shared builder at `0x224230`; TLS setup
calls that handler at `0x22c6b0`.

Consequently, a TLS-only adapter must not assume its START/STOP bodies are
always plain merely because TLS verification succeeded. The current session
engine explicitly supports only the plain-inner profile; mixed wrapped-control
startup remains unimplemented and must not be silently downgraded. The native
branch evidence does not establish whether a live relay requires wrapping,
accepts either profile, or authenticates the camera hop. Qualify the advertised
and actually selected inner-control profile separately before live wiring.

No conclusion about the completeness of the app's certificate/hostname
policy is based on symbol names alone. The SDK's existing verified TLS
transport should retain certificate and hostname checks.

## What lies below the wrappers

New A64 static trace reaches real cryptographic operations, not just
function names:

| Operation | Address-backed observation |
| --- | --- |
| Master key | `0x5ca0b0`: parses local private-key material and a 91-byte peer public-key representation, configures ECDH group id 3, calculates a 32-byte secret at `0x5ca220`; no intervening KDF is visible in this function |
| Session key | `0x5ca080`: requests 32 bytes from `mbedtls_ctr_drbg_random` |
| Request envelope | `0x5ca5e8`: writes `24 01`, wraps the 32-byte session key as two AES-256-ECB blocks (`0x5ca75c–0x5ca790`), copies the 91-byte public key, encrypts optional body with ChaCha20 (`0x5ca818–0x5ca83c`) |
| Data envelope | `0x5cc27c`: writes `24 02`, a big-endian 16-bit body length, a big-endian sequence, ChaCha20 ciphertext starting at offset 11, then a 32-byte verification trailer; emitted size is body length + 43 |
| Nonce | Request uses LE32(1) + eight zero bytes; data uses LE32(sequence) + eight zero bytes; ChaCha20 counter argument is zero (`0x5ca7fc–0x5ca828`, `0x5cc478–0x5cc49c`) |
| Verification input | Two CRC32 calls over header/ciphertext, formatting helper `0x5ca930` with `%u%u`, then exactly **eight bytes** passed to HMAC (`0x5cc4cc–0x5cc558`); it is not an HMAC over the full ciphertext |
| Verification key | Data path chooses stored session key when the verify-use-session-key flag is set, otherwise master key (`0x5cc524–0x5cc544`, `0x5cba58–0x5cba74`) |
| Receive ordering | Data trailer comparison precedes ChaCha20 decryption (`0x5cbb08–0x5cbb74`); mismatch returns 9 |
| Session installation | `0x5cbb98` dispatches request/data packages and saves updated state only after successful decoding (`0x5cbe30–0x5cbed4`) |

The A64 data primitive also rejects body lengths above 65,471 bytes
at `0x5cc2d4–0x5cc2e4` (`length >> 6 > 0x3fe`), despite the higher-level
Talk audio wrapper accepting up to 1 MiB. Its output-capacity check reserves
64 extra bytes (`0x5cc2e8–0x5cc304`). Protected-media bounds therefore cannot
simply inherit the current clear-audio helper's 1 MiB limit.

The linked digest implementation is now resolved and executed: A64 selector 9
and A32 selector 6 both choose SHA256, despite the numeric enum difference.
Real native HMAC bytes match Python SHA256. Repeated native data records are
accepted in the isolated dispatcher tests; the presence of `ChkPacketWindow`
elsewhere does not establish anti-replay enforcement in this chain.

### Existing SDK code that can inform, but not replace, the work

`pyezvizapi/streaming/local/ecdh.py` already contains the bare
`$\\x01`/`$\\x02` parsers, raw ECDH secret derivation, AES session-key
unwrapping, nonce conversion and CRC-text/HMAC receive verification.
Those layouts align with the traced A64 primitives.

However, the LAN stream decryptor is a preview/RTP/MPEG-PS receive pipeline.
It does not provide ordinary Talk command serialization, a generated outbound
request, two independent Talk sessions, outbound sequence ownership, or the
embedded base64 device-handshake transition. Do not instantiate the whole
LAN stream decryptor as a Talk decryptor. Extract or reuse narrowly tested
primitives only after synthetic bidirectional parity is established. The new
private model does this narrowly; it does not instantiate the preview pipeline.

At the inspected baseline, `cloud/_tts.py` produces clear kind-1 commands
and kind-3 audio; it explicitly does not implement media encryption.
Accepting a framed reply of kind 6/8 is not unwrapping it.
The control-only probe never starts media.

## Real native cryptographic parity (G2)

The private Unicorn harness maps both original ELF images and their matching
`libmbedcrypto.so`, resolves data/function relocations, and executes **original
P-256 ECDH, AES-256-ECB, ChaCha20, CRC32, SHA256 and HMAC instructions**.
It does not replace those algorithms with Python outputs. Only heap/libc,
single-thread mutex operations, hardware-capability discovery (software path)
and deterministic synthetic RNG are shimmed. Native formatter code executes;
its libc `%u%u` formatting call is serviced by host libc `snprintf`. The RNG
substitution makes the test reproducible; it does not qualify app entropy.
The harness constructs isolated session-map entries, not full app instances.

Matching dependency identities:

| Build | `libmbedcrypto.so` Build ID | Digest evidence (ELF-relative) |
| --- | --- | --- |
| A64 | `b9b0bd9d70621334ef6e6ab356f217a1b8657ab8` | `mbedtls_md_info_from_type` `0x619f8`, selector 9 → record `0x28718`, size 32/block 64; setup `0x61c0c` calls SHA256 init at `0x61c8c` |
| A32 | `f66ae05777bb1c81bb89817147798fd5bfb7e7ea` | `mbedtls_md_info_from_type` `0x27cfc`, selector 6 → `mbedtls_sha256_info` `0x3d90c`; Talk data decrypt selects 6 at `0x6009fa` |

A32 request encode `0x5fff20`, data encode `0x600d98`, data decrypt
`0x600988` and master-key derivation `0x5ffc38` were executed, as were the
A64 equivalents above. The request roundtrips use the **full native decode
dispatcher**, original DER parsing/ECDH/key unwrap, and assert installed session
key plus exact plaintext. P-256 private scalars 7 and 11, public DERs derived
from them and session bytes 0..31 are generated synthetic inputs, not credentials.

Each architecture passes the same 81 byte-for-byte reference cases:

- Eleven request lengths: 0, 1, 15, 16, 31, 32, 63, 64, 65, 160 and 1,100.
- Seventy data cases: two verification-key modes × seven seeded sequence
  values × lengths 1, 16, 64, 160 and 1,100.
- Sequence seeds cover 0/1, byte/word/sign boundaries and uint32 wrap. Seed 0
  is an artificial edge case, **not** the constructor's initial state.
- Python ECDH secret, AES wrapping, ChaCha20 ciphertext, CRC/HMAC and native
  decoder output agree. The existing LAN helper functions are exercised by
  the repository tests against the resulting cross-build packet fingerprints.

`tests/fixtures/stream/tts_protection_native_vectors.json` contains the 81
shared synthetic hashes and reproducible inputs only. It contains no native
code, app data or actual keys. Four additional A64 formatter probes verify
unsigned decimal concatenation and exactly eight bytes, including NUL padding
for `(0, 0)` and `(1, 2)`, truncation for two uint32 maxima, and the boundary
where one digit of the second CRC fits. The CRC itself also matches zlib.

### Negative observations and limits

The 24 native adversarial/bounds cases (12 per build) establish:

- A flipped trailer is rejected (9), without writing plaintext.
- A ciphertext bit flip is **accepted**, returns 0 and changes plaintext.
  When the decimal header CRC has at least eight digits, all eight HMAC-input
  bytes are from that CRC; **none of the ciphertext CRC reaches HMAC**.
  This is a demonstrated integrity gap, not merely a weak-hash conjecture.
- Duplicate records are accepted. Trailing bytes are accepted. An unsupported
  inner kind can return 0 with output unchanged: return-code success alone
  must not be interpreted as a decoded packet.
- A64 rejects a one-byte truncation with 8; A32 reaches MAC failure 9 in the
  tested zero-filled padded allocation. This is not proof of A32 safe reads
  with a physically short buffer.
- A64 accepts body length 65,471, rejects 65,472 with 14 and rejects too-small
  declared capacity with 3. A32 accepts 65,472 and writes a 217-byte output
  despite declared capacity 1 in a sufficiently large harness allocation.
  The private model uses the stricter bound and exact extent validation.
- Both reject zero-length *data* with 27; zero-length *request* is supported.

**Nonce correction:** a preliminary zero-initialized harness appeared to reuse
request nonce 1 for first data. This was an artificial setup error, not evidence
of normal native reuse. A64 `createSession` writes counter 1 at `0x5c971c`,
which reaches the session record at `0x5c980c`; A32 writes the same initial 1
at `0x5ff8a6–0x5ff8a8`. Corrected constructor-equivalent tests produce request
nonce 1 then first-data nonce 2 with different keystream in both builds.
Both native encoders still wrap the injected uint32-max counter to zero;
the Python model rejects exhaustion. Cross-direction key/nonce ownership
and stale/rekeyed live-session behavior are not qualified by these tests.

Wire compatibility cannot repair this MAC while retaining its exact protocol.
A separately authenticated protection layer or a verified different native
mode is needed before claiming secure audio. Relay TLS is not automatically
that layer for the device hop. No live exploitation or traffic test occurred.

## Offline two-session transition (G3)

`pyezvizapi.streaming.cloud._tts_protection.OfflineTtsProtection` is an
private strict-peer research alias for `TtsLegacyProtection`, not itself a
transport or a security decision API. Its default still requires explicit peer
keys. Only the legacy route explicitly permits a peer-provided device key,
without persisting it or treating it as vendor-issued identity.
It reuses narrowly scoped local ECDH helpers and independently tested outbound
request/data serialization. Its `media_active` property means the model
transition completed, **not** that media is securely authenticated.

The explicit legacy route additionally accepts the narrowly observed colon-field
preamble and optional final semicolon described in the
[route control matrix](talk-routes.md#bounded-hardware-control-matrix). It still
requires the embedded device request and all key/version/counter checks below.
No-device-key control success does not enable media or a clear fallback.

The original strict-peer transition requires:

1. Valid P-256 caller keys and explicit command/device public-key pins and
   nonzero byte versions; the caller must establish their provenance elsewhere.
2. One command request, owning its command key/counters, followed by an exact
   kind-6, selector-1, status-zero reply with a strictly sized data envelope.
   Extended request selector 4 does **not** echo into the reply: native
   `HandleStartMsgEx` checks response selector 1 at `0x224314–0x224348`.
3. A native-MAC check followed by bounded printable ASCII metadata with unique
   keys, exactly one nonempty `ecdh`, canonical base64 (including pad-bit checks)
   and encoded length at most 340.
4. An independent device **request**, exact version/public-key pin/nonce 1,
   native request-MAC validation and AES unwrap, with a different session key
   from the command context. Only then is the device context installed.
5. Ordered non-replayed device data, no wrap, no opportunistic rekey or retry
   after a parsing/state failure. Failures permanently close the model and drop
   key references. Python immutable bytes do not promise memory zeroization.

118 offline repository tests cover the 81 native fingerprints, transition,
wrong peer/version/key, duplicate/missing/noncanonical metadata, wrong outer
kind/status/selector, malformed envelopes, inner MAC failure, replay/out-of-order,
pre-activation media, repeated activation, setup failure and counter/size limits.
One explicit regression preserves the fact that a ciphertext mutation passes
the native MAC: **fail-closed parsing is not a claim to reject all tampering**.
No symmetric MAC of a self-supplied public key establishes identity provenance.
The [legacy adapter](talk-routes.md) now supplies outer framing and lifecycle
integration using these primitives. Its unbound-device-key exception is explicit;
it is not live pin provisioning or a secure variant of the original model.
The existing control-only probe is unchanged.

## Finite remaining-gap ledger

The synthetic subgoals below are complete, but the end-to-end security and
live gates remain open. Do not conflate implementation parity with security.

| Gate | What is now known | Exact remaining work |
| --- | --- | --- |
| G1: key provenance and endpoint binding | [Java/DEX/JNI provenance](cloud-talk-key-provenance.md) and account API selection are traced; private snapshot checks reject stale/mismatched metadata | Source/local-policy subgoal complete. Obtain a fresh authenticated observation and establish the remote device pin/protection boundary; same-observation consistency is not a signed relay/device key binding |
| G2: real primitive parity | Real algorithms executed in both builds; 162 roundtrips agree, plus adversarial/boundary and formatter evidence | Synthetic primitive parity complete for these inputs; app entropy, concurrency and live rekey remain unqualified. Native MAC demonstrably fails ciphertext integrity, so secure packet authentication is blocked on a different independently authenticated layer/mode, not more shim tests |
| G3: command-to-device state transition | Offline two-context model and strict transition implemented/tested; inner request pin/version checked before installation | Model subgoal complete; cannot call the reply authenticated solely from this MAC. Integrate only with independently established key provenance and protection boundary; legacy opt-in wiring is not a secure-profile qualification |
| G4: protected media policy in both directions | Bounded [post-start demux](cloud-talk-lifecycle.md), strict profile selection, no-downgrade tests and a synthetic binding/activation/media chain are implemented | Offline framing subgoal complete; production dispatcher, verified command/session binding and mixed TLS/ECDH qualification remain unavailable. Do not deliver ECDH bodies as authenticated media when the native MAC fails integrity |
| G5: authenticated live protection boundary | Native TLS media transport exists; ECDH device path exists separately | On an explicitly eligible, authorized camera, establish the actually selected path and security properties of each hop; relay TLS alone does not establish protected relay-to-device or end-to-end audio |
| G6: complete call lifecycle | Protection/session points are now address-backed; codec work is documented separately | Integrate negotiated codec, bounded media, stop/error/disconnect cleanup and session-key destruction; demonstrate accepted teardown and actual bidirectional audio, separately from synthetic records |

The source-provenance, primitive, transition and framing subgoals now have
offline evidence. Five socket-free cross-component tests connect scoped
metadata selection, explicit synthetic peer pins, the two-context transition,
codec metadata and bounded demux; they also demonstrate explicit key-owner
cleanup after a downgrade refusal. This is not a production dispatcher or
real peer authentication. Wire-compatible code alone cannot close the
demonstrated integrity defect; secure integration remains gated on independently
established protection. The opt-in weak legacy adapter does not meet that gate.
G5 and the hardware part of G6 require a separately authorized bounded live
qualification and were deliberately not attempted. This document neither
authorizes that test nor enables a public cloud-Talk API.

## Reproduction and private evidence

Private evidence remains under
`.tmp/openclaw-spikes/ezviz-talk-cloud/` in the analysis workspace:

- `protection-new-crypto64.txt`, `protection-new-paths64.txt`,
  `protection-new-paths32.txt`, `protection-new-xrefs64.txt`.
- `protection-new-primitives64.txt`, `protection-new-internals64.txt`,
  `protection-new-selector64.txt`, `protection-new-starttls64.txt`,
  `protection-new-tls64.txt`.
- `protection-new-native.py` and `protection-new-native-results.json`.
- `tls-command-start-full.txt`, `tls-command-builders.txt`,
  `check_tls_command_selection.py` and `tls-command-selection.json`: bounded
  A64 START/STOP envelope-selector checks, with no transport or crypto execution.

The original `protection-new-digest64.txt` miss is superseded by matching
`libmbedcrypto` inspection and real execution. Additional private evidence:

- `protection-new-real.py`, `protection-new-real32.py`: bounded ELF loaders
  and real native crypto harnesses (synthetic RNG, no cipher-output shims).
- `protection-new-parity.py`, `protection-new-parity32.py` and corresponding
  `protection-new-real[-results|32-results].json`: 81 roundtrips per build.
- `protection-new-negative.py`, `protection-new-negative-results.json`:
  corrected constructor-equivalent nonce, integrity, replay and bounds tests.
- `protection-new-formatter.py`, `protection-new-formatter-results.json`:
  exact eight-byte CRC text construction, including short-input padding.
- `protection-new-create64.txt`, `protection-new-create32.txt`:
  constructor counter initialization; `protection-new-mbed64.txt` and
  `protection-new-formatter.log`: digest implementation addresses.

Inspection used the retained `inspect_armv7.py`, `inspect_aarch64.py`
and `xrefs.py` scripts with:

```sh
uv run --offline --no-project --with capstone --with pyelftools \
  inspect_aarch64.py "$ARM64_ELF" CTalkClnSession::TalkSetEcdhEncry
uv run --offline --no-project --with capstone --with pyelftools \
  inspect_armv7.py "$ARMV7_ELF" CTalkClnSession::TalkSetEcdhEncry
uv run --offline --no-project --with capstone --with pyelftools --with unicorn \
  protection-new-native.py
```

The summary, private Python model, SDK tests and synthetic hash fixture belong
in the repository. The native harness/dumps and extracted dependency require
retained proprietary references and remain outside it.

Real native runs additionally use cached `--with unicorn --with pycryptodome
--with cryptography` dependencies. Repository verification:

```sh
python -m pytest tests/streaming/test_tts_protection.py
ruff check pyezvizapi/streaming/cloud/_tts_protection.py tests/streaming/test_tts_protection.py
mypy --follow-imports=silent pyezvizapi/streaming/cloud/_tts_protection.py
```

The focused 118 protection tests, Ruff and module mypy pass. The additional
cross-component tests are in `tests/streaming/test_tts_offline_chain.py`.
