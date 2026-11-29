# Protected Talk routes: implementation choices and qualification gates

Offline investigation against SDK baseline `2a4537a`. This document adds route
alternatives to [ordinary protection](cloud-talk-protection.md) and
[QoS protection](cloud-talk-qos-protection.md); it does not enable an API.
No account, credential, camera, relay, microphone or live network was used.
This document and its offline native audit/test/fixture distinguish static
call/branch evidence, real native AEAD execution, and still-required hardware
evidence. No transport or public API is implemented by the audit.

## Recommendation

1. **Qualify ordinary, verified TLS Talk first** on cameras that explicitly
   advertise it. It is the smallest implementation with a maintained TLS stack,
   existing SDK control preflight, and a native path that does not require the
   weak ordinary ECDH media envelope. This protects the SDK-to-relay hop; do not
   advertise end-to-end protection until the other hop is independently known.
2. **Expand to QoS/BAV DTLS next**, not the native fixed-index SRTP profile.
   There is an actual DTLS media route, not merely a DTLS symbol. It can avoid
   the problematic SRTP branch on the client-facing hop. Its room, endpoint,
   certificate and media selection still need qualification.
3. **Investigate certificate-authenticated P2P v3 AEAD** for genuine device-hop
   protection and broader compatible hardware. Newly traced Talk send/receive
   callers reach ChaCha20-Poly1305 with directional keys; real native Seal/Open
   bytes now match independent maintained implementations in both directions.
   However, optional unauthenticated/fallback modes, device identity
   binding and bounded salt tracking prevent calling it release-ready.
4. **Retain existing LAN Talk as an explicit local option**, not a protected
   cloud fallback. Remote use can place the SDK on a trusted LAN host reached
   over an authenticated VPN. This protects the remote hop, not the camera's
   unencrypted command-port audio segment.

Broad compatibility means implementing several independently qualified native
profiles with clear unsupported reasons, not silently lowering protection. No
client-only replacement of a CRC MAC, fixed-index counter, or packet format
can make an unchanged peer both interoperable and cryptographically repaired.

## Evidence identities and reproduction scope

All new native addresses are ELF virtual addresses in **A64**:
`ezviz-7.6.9.1104/native/libezstreamclient.so`, ARM64, GNU Build ID
`300ed56c35207ae5a7cdcfcf6a3fdeb16b252ee4`.
The retained root is `../pyEzvizApi/discovery/apk/out/` relative to the SDK
checkout. Java citations below are relative to
`ezviz-7.6.9.1104/native/jadx/sources/com/` under that root. Decompiled source
is routing evidence, not proof that a particular live device took the branch.
Native branches below were checked directly against instructions, with PLT
symbols resolved from ELF relocations.

Existing private tools in `../.tmp/openclaw-spikes/ezviz-talk-cloud/` were reused:
`inspect_aarch64.py` for bounded symbol/range disassembly and `xrefs.py` for
intra-library direct-call references. Inspection used `uv run --offline
--no-project --with capstone --with pyelftools`; cached dependencies only.
No proprietary code or output capture is included in this document.

## 1. Ordinary TLS: viable first profile, not a universal override

The exact Java selector is `IntercomCore.java:505–533`:
`iTtsSupportTLS = checkTlsMedia("3")`, with `iTtsTLSPort` from the selected
TTS metadata. In the same method `:445–464`, QoS has its own server, TLS port
and **mode "6"**. Neither an open TLS port nor mode "6" authorizes ordinary
mode "3". A default regional relay also does not supply missing device support.

The existing native trace proves `TalkStartByTls` / `ConnectTTSByTls` use
`CTlsSendRecv`, including media writes and reads. The TLS receive path consumes
kind-3 media and bypasses non-TLS kind-7 ECDH activation. See
[the address-backed ordinary trace](cloud-talk-protection.md#tls-is-a-distinct-ordinary-path).
The SDK already requires an advertised candidate, verifies system trust and the
exact relay hostname, and only then invokes the Talk token provider:
`pyezvizapi/streaming/cloud/_tts_control.py:120–141`. Its minimum is TLS 1.2.
It remains a control-only probe; these facts do not imply implemented media.

**Protocol-compatible way to avoid weak crypto:** use the actual TLS/plain-inner
ordinary profile on a compatible device, rather than substituting a new MAC in
kind-7 records. Require that selected start/replies remain in this profile. The
native app sets command ECDH before TLS establishment, so mixed command wrapping
must be tested, not assumed automatically disabled. Keep failure/redirect
handling closed; do not retry raw TCP or send a token to an unverified endpoint.

**Hardware gate:** at least one explicitly authorized camera/firmware/channel
advertising mode "3", its current TTS hostname and TLS port, permission for
both Talk directions, and a supported negotiated codec. Require a controlled
speaker/microphone test and observed remote teardown. Relay-to-camera protection
is an additional evidence requirement, not something the Python client can
force by choosing TLS locally.

## 2. QoS/BAV: DTLS wraps a real media path

New A64 trace:

- `CBavCmdBase` constructor `0x419c6c–0x419c80` branches on input byte
  `StsAttribute + 0x142 == 1`, sets internal network mode `+0x484 = 2`,
  and constructs `CBavDtlsNet` at `0x419ecc`. The alternative path constructs
  `CBavEtpNet` at `0x419d7c`. This is an actual transport choice.
- `CBavDtlsNet::ConnectServer` calls `CBavMbedtlsClient::Connect` at
  `0x41fdd8`, with transport argument `1` and a verification configuration.
  Success precedes `etp_create` (`0x41fe58`) and its output callback installation
  (`0x41fedc`). ETP is layered over this transport; plain ETP is not DTLS.
- `CBavDtlsNet::EtpOutput` calls `CBavMbedtlsClient::Writen` at `0x420290`.
  Receive calls `Readn` at `0x4207cc`, then delivers ETP input (`0x420850`)
  or raw private media to `CBavStreamBase::MsgStreamHandle` (`0x420898`).
  Thus the protected transport is not confined to a control hello.
- `CBavCmdBase::TryTcpConnect` compares mode `+0x484` to `2` at
  `0x41d574–0x41d57c` and takes the fallback-forbidden branch
  (`0x41d58c`). A future SDK should preserve this no-downgrade behavior.
- Existing `HandleJoinRsp` evidence (`0x41ceb8–0x41ced4`) enables SRTP only
  when the command's TLS byte is not `1` and the reply requests SRTP. This
  supplies a native route around that profile, not a reason to repair its
  fixed-index output client-side. Verify the selected media route stays on
  DTLS rather than switching to an unqualified P2P/SRTP path.

**Certificate caveat:** `CBavMbedtlsClient::Connect` is not unconditionally
verified. At `0x4259f8–0x425a54`, absent/disabled verification configuration
selects `authmode=0`; an enabled configuration with neither a root path nor a
callback is rejected via `0x4255e0–0x4255e4`.
A root path selects `authmode=2` and a callback (`0x425c88–0x425cb0`);
callback-only mode selects `authmode=1` (`0x425bfc–0x425c1c`). The method
passes a null hostname to mbedTLS at `0x425af4–0x425af8`, relying on its custom
certificate/domain policy. This trace does **not** certify that policy. A
maintained SDK needs verified chain plus authenticated endpoint identity, not
just a nonzero mode or a handshake return value.

**Hardware gate:** a current camera/resource advertising QoS mode "6" and
its QoS TLS endpoint, valid authorized VTM/STS room negotiation, selected
DTLS-capable service path, codec agreement and both media directions. Require
negative trust/downgrade tests on a local test peer before hardware. Ordinary
Python `ssl` is not a DTLS implementation; use a maintained DTLS binding and
keep ETP/framing separate. TLS/DTLS to a service does not establish the
service-to-camera hop or end-to-end identity.

## 3. Modern P2P v3: a distinct AEAD route reaches Talk

This is **not** ordinary ECDH, BAV SRTP, legacy Talk V2, or a generic claim
about all P2P. New A64 call evidence:

| Path | Address-backed observation |
| --- | --- |
| Talk uplink | `CP2PV3Client::SendTalkVoiceData` calls `SealSendE2eUdt` at `0x301e24` |
| AEAD sending | `SealSendE2eUdt` calls `CDtlsAead::Seal` at `0x2fea88`, then `srt_sendmsg` at `0x2feb08` |
| AEAD receive | `HandleVideoStream` calls `CDtlsAead::Open` at `0x30693c`; its dispatch for type `0x4080` calls `HandleVoiceTalkStream` at `0x306ce4` |
| KCP branch | `KcpSealInput` calls `Seal` at `0x2fe920`; `KcpUpdateRoutine` calls `Open` at `0x309d68` |
| Key installation | `EstablishE2eDtlsClient` exports keying material at `0x2f9878`, then calls `CDtlsAead::Init` at `0x2f98c0` |

The `srt_sendmsg` name here is the SRT/UDT transport API, **not SRTP**.
The AEAD object is a separate higher-layer protection mechanism.

### Key direction, full tag, nonce and replay

`EstablishE2eDtlsClient` exports **64 bytes** with label
`EXPORTER-devp2p-p2p-aead` and no context (`0x2f985c–0x2f9878`). It passes
client role `0` and salt `0` to `Init` (`0x2f98ac–0x2f98c0`).
`CDtlsAead::Init` at `0x31feb8` requires at least 64 bytes and installs two
32-byte keys via `mbedtls_chachapoly_setkey` (`0x31fefc`, `0x31ff3c`).
Client send uses the first half, receive the second; server role reverses them.
It resets the send counter and replay state at `0x31ff88–0x31ffac`.

`Seal` (`0x320290`) writes a 12-byte header: big-endian 32-bit salt followed
by big-endian 64-bit counter. That header is both the 12-byte nonce and the
12-byte authenticated additional data passed to
`mbedtls_chachapoly_encrypt_and_tag` at `0x3203b4`. The body follows the
header and the 16-byte tag follows the ciphertext (total overhead 28 bytes).
The counter increments only on successful encryption (`0x3203f0–0x3203fc`).
`Open` validates minimum/capacity, prechecks replay, invokes
`mbedtls_chachapoly_auth_decrypt` at `0x32061c`, and commits replay state only
after authentication succeeds (`0x320660–0x320678`). This is materially
different from the CRC-text MAC and fixed-index SRTP findings.

**Limits, not an unconditional security approval:**

- `SealSendE2eUdt` only wraps when object `+0x1530` exists; otherwise it sends
  the original bytes (`0x2fea5c–0x2feac0`). With the object active, it accepts
  1–1600 input bytes and returns failure rather than plaintext on seal error.
  Receive similarly bypasses `Open` when that object is absent
  (`0x3068b0–0x3068bc`). Require active authenticated state, not mere entry
  into the named functions.
- `checkReplay` (`0x320064`) tracks **eight salts**, each with a 64-packet
  bitmap. Once all slots are occupied, a new salt replaces slot zero
  (`0x320250–0x320288`). An evicted salt is no longer remembered.
- No overflow rejection is present at the observed counter increment. Rekey or
  terminate before wrap, and establish fresh exporter keys on reconnect.
  Salt zero is not automatically a nonce-reuse bug when keys are fresh and
  directions separated; restarting the counter under reused keys would be.
- A stricter SDK receiver can retain session replay state or terminate before
  an unsupported salt transition **without changing wire bytes**. That does
  not repair the peer's replay handling. Determine how many salts/sockets the
  real selected profile uses before imposing a compatible bounded policy.

### Authentication is a separate mode, with a remaining identity gap

`EstablishE2eDtlsClient` reads internal byte `+0x1520`: bit 0 gates entry
(`0x2f9388–0x2f9398`); bit 1 selects `CDtlsClient::Init(2)` versus `Init(0)`
(`0x2f93dc–0x2f9400`). `Init(2)` loads a dedicated device root CA, configures
`MBEDTLS_SSL_VERIFY_REQUIRED`, and fails if that CA is missing/unparsable
(`0x3209ac–0x320b10`). `Init(0)` sets verification to none at
`0x320a64–0x320a6c`. AEAD following an unauthenticated handshake is not
sufficient against an active impostor.

The mode-bit distinction also controls failure policy: `StartPunch` tests bit
1 after failed E2E setup at `0x2f8604` and `0x2f8794`. Set means abort via
`0x2f87f8–0x2f8814` / `0x2f890c–0x2f8928`; unset permits continuing into
KCP/UDT without E2E protection. Do not reproduce this optional plaintext
fallback in a protected SDK profile.

Java provisioning is concrete: `StreamClientManager.java:263–275` gets
`CertificateManager.CertificateId.DEVICE_DTLS_ROOT` and calls
`CASClient.setDeviceDtlsRootCert`. `CertificateManager.java:612–617` registers
cached file, bundled asset, then remote sources. This locates the trust input;
it does not audit remote CA updates. `InitParamCreator.java:584–585` selects
P2P TLS using capability **"1"**, which must not be equated with the later
E2E mode bits or with ordinary capability "3".

Crucially, `CDtlsClient::CreateSession` in mode 2 explicitly calls
`mbedtls_ssl_set_hostname(..., NULL)` (`0x321100–0x321114`). The traced
handshake therefore verifies a device-CA chain but does not supply a hostname
or serial to the TLS verifier. Binding the authenticated leaf/key to the exact
selected camera/account/channel remains unresolved; a valid manufacturer-root
chain alone does not prove it is the requested device. Do not substitute a
verification code or an arbitrary public key for that binding.

The similarly named global certificate callback does **not** close this gap:
only mode **1** installs it (`0x320a40–0x320a60`). Mode **2** configures
required verification plus CA chain (`0x320a1c–0x320a3c`), then branches
around that callback registration. Mode-1 `certVerifyCallback` checks a
global SAN/CN allowlist and may clear verification flags; do not transfer its
behavior to mode 2. Java `ez/stream/EZTLSVerifier.java:47–69` derives the
hostname from the presented certificate itself, not from the requested camera.

The account-authenticated root update is also not a device pin:
`ezplayer/http/PlayerHttpApi.java:37–39` defines
`POST /v3/p2pbusiness/certificates/current/sync` with a `sessionId` header.
`bean/CertSyncReq.java:14–22` carries only local bundle hash/version.
`bean/CertSyncResp.java:11–23` returns bundle hash, size, version, changed flag,
download URL, expiry and root count, without a camera serial, channel or
selected leaf/key. This eliminates that API's schema as the missing
selected-device binding source; it does not establish how every firmware
authenticates peers.

### Where the negotiated E2E byte comes from

The activation byte is a negotiated intersection, not the original Java
capability string:

- `BuildAndSendP2PSetupRequest` checks local `+0x2d8`, then
  `HasDeviceDtlsRootCa` at `0x2f9078`. It offers `0x07` with a root or
  `0x05` without one, storing into request `tag_V3Attribute + 0x181`
  at `0x2f908c` (request starts at `sp+0x50`).
- `CP2PTransfer::ParseRecvRspMsg` copies parsed attribute `+0x181` into
  response `+0x117` at `0x323f94–0x323f98`.
- `HandleP2PServerMsg` recomputes local `0x07/0x05` using the same gate
  and root-presence predicate (`0x305874–0x305894`); without the gate it
  uses zero (`0x305ad8`). It loads response byte `+0x117`, rejects its
  high bit as the device mandatory-policy refusal, then stores
  `local & response` at `0x305ae4–0x305ae8`. Destination
  `x25+0x120` is client `+0x1520`, because `x25=client+0x1400`
  at `0x3057fc–0x305808`.
- Mandatory rejection clears activation, sets client `+0x157a=1`,
  and records error `0xe55` (`0x305b34–0x305b44`).
  Neither offering `0x07` nor possessing a root guarantees the peer
  selects bit 1. Require the **result** to enable both encryption and
  certificate authentication before releasing audio.

This is address-backed caller/assignment evidence, not a replay of the setup
parser or proof of setup-message authenticity. The exact on-wire field
encoding, local `+0x2d8` provisioning chain and selected-device binding
remain separate integration work. Bit 2's meaning is not inferred merely
from the values `0x05/0x07`.

**Hardware gate:** a Talk-capable P2P v3 camera/firmware that actually selects
E2E plus certificate authentication, a usable device trust chain with established
selected-device binding, authorized rendezvous/setup, and a working P2P or
supported NAT path. Mode "1" alone is insufficient. Qualify both SRT/UDT and
KCP if both will be supported. Current retained sources do not identify a
qualified model/firmware fleet; do not invent a purchase recommendation.

## 4. LAN and external tunnel options

The existing `HcNetSdkTalkSession` checks login serial and native audio format,
then requests Talk start (`pyezvizapi/streaming/local/hcnetsdk/talk.py:228–286`).
It currently requires AAC-LC mono, 16 kHz/32 kbps; it is not a general codec
or camera compatibility claim. Its media socket comes from the ordinary
command-port client (`api.py:4194–4222`). `send_audio` writes a length and ADTS
bytes directly, while receive reads AAC records (`talk.py:307–365`): successful
login does not make that audio encrypted or authenticated per record.

A trusted local bridge reached over WireGuard or another independently verified
VPN can avoid exposing this segment across the Internet without changing camera
protocol. The camera-to-bridge LAN remains inside the trust boundary; isolation
and access control reduce exposure but are not end-to-end media cryptography.
A VPN from the SDK to an unrelated exit node does not protect a cloud relay's
onward hop. Do not port-forward the raw command port or label a generic HTTPS
management endpoint a TLS Talk endpoint. Hardware requires an accessible local
Talk service and the exact supported profile; broader LAN profiles need their
own negotiation and hardware tests.

## Release and usability contract

Offer one high-level session interface only after qualification, backed by a
read-only capability report: device/channel, supported candidate, protection
boundary, codec, and a reason when unavailable. Use current authenticated
metadata rather than a persistent model-name guess. Automatically choose only
among qualified profiles meeting the same requested protection policy; a local
trust-boundary choice must be explicit. Keep capabilities separate from active
negotiation and from audio-delivery success. No ordinary/SRTP compatibility
cipher should be exposed as a hidden fallback.

Before release:

1. Offline: retain the completed real-native AEAD parity and negative controls
   below as regression gates; do not replace them with crypto-output shims.
   Trace authenticated setup and device-key binding to completion. Resolve DTLS
   ciphersuite/exporter details against the matching dependency; the audit
   injects synthetic exporter output and does not execute a DTLS handshake.
   Test the actual integrated helper/transport separately; no invented wire
   format or key derivation.
2. Local peers: reject expired/untrusted/wrong-identity certificates, missing
   capability, stale account/device/channel binding, unknown modes, handshake
   failure, redirects, downgrade, partial frames and failed key activation;
   verify no token/audio reaches an unverified or fallback route. Exercise
   cancellation and cleanup under partial sends/receives.
3. Authorized hardware matrix: exact model, firmware, channel, region and route;
   ordinary mode "3", QoS mode "6", and certificate-authenticated P2P as separate
   profiles. Include one unsupported/legacy device to prove safe refusal. Test
   each claimed codec and duplex mode, NAT/relay route, reconnect and idle limit.
4. For each successful profile, distinguish accepted start, protected bytes in
   each direction, independently decoded audio, attended physical audibility,
   and confirmed remote termination. Retain sanitized receipts and fixture
   fingerprints; exclude keys, raw private recordings and native binaries.
5. Run focused tests plus the full SDK suite from the actual release checkout.
   Existing evidence and this document do not replace testing the integrated
   public entry point. Keep unqualified routes experimental or unavailable.

## Real native AEAD verification performed

The public, opt-in tool `tools/apk-re/bin/audit-p2p-aead` now executes the
**real** A64 `CDtlsAead` constructor, `Init`, `Seal`, `Open`, replay helper,
and matching mbedTLS ChaCha20/Poly1305 code. It supersedes the earlier
20 leaf-only nonce/replay checks. No cipher, tag, key expansion or replay
output is shimmed. It runs neither a handshake nor an application entry point.

Dependency: retained ARM64 `libmbedcrypto.so`, GNU Build ID
`b9b0bd9d70621334ef6e6ab356f217a1b8657ab8`, with native entries
`chachapoly_init=0x4c788`, `setkey=0x4c7ec`,
`encrypt_and_tag=0x4cae0`, `auth_decrypt=0x4cc6c` (ELF-relative).
Both ELF identities and ABI are checked before execution. The dependency is
relocated at `0x4000000`; wrapper addresses above remain ELF-relative.

Only `memcpy`, `memset`, `getpid` and `DebugString` were shimmed in the
completed run. Unknown imports fail closed; no RNG, networking, filesystem,
thread or syscall service is supplied to the emulator. Each call is bounded
by two million instructions and two seconds; mappings and allocations are
bounded. Python optimization, wrong builds and existing output paths are
rejected. This is a constrained audit runner, not a sandbox for untrusted ELFs.

Synthetic exporter bytes are `00..3f`; role 0 sends with `00..1f`, role 1
with `20..3f`. Real constructors and `Init` establish state. Counter-boundary
checks then explicitly inject only `+0x1e8`; they do not pretend billions of
packets were sent. The fixture records **16 real byte vectors, 456 named
checks and six uninitialized/short-key checks**:

- Both directions: payload sizes 0, 1, 63, 64, 65, 257 and 1600;
  zero/nonzero salts; counters 0, 1, 255, 256, `2**32-1`, `2**32`,
  `0x05060708090a0b0c` and `2**64-1`. The 28-byte overhead is exact.
  Native `Seal` matches `cryptography.ChaCha20Poly1305` byte-for-byte;
  real native `Open` returns the original plaintext. CI independently
  reproduces every vector using both cryptography and PyCryptodome.
  Empty-body acceptance is at the AEAD leaf, not the Talk send wrapper
  (which requires nonempty input).
- Every byte of a 93-byte record is mutated individually in each direction:
  all 12 header bytes, 65 ciphertext bytes and 16 tag bytes reject with
  native `-4`. The unchanged authentic record then succeeds on the **same**
  receiver, proving those failures did not consume replay state.
  Wrong key, reflected direction, truncated tag and trailing bytes also
  reject. Too-short records and insufficient capacity return `-3`;
  insufficient seal capacity leaves the send counter unchanged.
- Genuine native-sealed duplicate/reordered records exercise the 64-entry
  bitmap: duplicate and 64-behind reject (`-5`), unseen 63-behind accepts.
  A forged ninth salt does not evict anything, but an **authenticated**
  ninth distinct salt evicts slot zero. The identical previously accepted
  salt-1 record then decrypts again. This is a real `Open` replay limit,
  not merely an isolated-helper observation.
- Native `Seal` accepts counter `2**64-1`, increments to zero, then emits
  exactly the original salt/counter-zero ciphertext for the same plaintext
  under the same key. A receiver retaining the high counter rejects the
  wrapped record, but that does not prevent sender nonce reuse.
- Reinitializing with the same exporter and salt reproduces the original
  ciphertext; a fresh same-key receiver accepts the old record. Reinitializing
  with a genuinely different synthetic exporter rejects the old record and
  accepts the new one. Fresh counters alone are not fresh sessions.

Failed calls leave the output-length sentinel unpublished; the harness
withholds the scratch output on failure. The fixture tests are frozen
observations plus independent algorithm checks, not native execution in CI.
Actual native replay is performed only by the opt-in command below.

### Reproduce without live access

From the SDK checkout, with the packages already cached and both retained
ELFs available, select a **new** output path:

```sh
uv run --offline --no-project --with unicorn --with pyelftools \
  --with cryptography python tools/apk-re/bin/audit-p2p-aead \
  ../pyEzvizApi/discovery/apk/out/ezviz-7.6.9.1104/native/libezstreamclient.so \
  ../.tmp/openclaw-spikes/ezviz-talk-cloud/protection-new-libmbedcrypto64.so \
  --output /tmp/p2p-aead-regenerated.json
```

Compare parsed JSON against
`tests/fixtures/stream/p2p_aead_native_vectors.json`; no native binaries or
private media belong in that fixture. Run
`python -m pytest tests/tools/test_p2p_aead_vectors.py` in the project's test
environment. There are 21 frozen-vector tests; they require no Unicorn or APK.
A second public-command run regenerated identical parsed JSON. Negative runner
checks confirmed refusal of overwrite, optimized Python, a swapped/wrong-build
ELF pair, and an unmodeled socket import. Ruff checks/formatting passed; spelling
passed with only the exact native symbol `Writen` exempted. The 21 vector tests
plus the separately owned strict-helper tests passed together (**106 tests**).
The release-wide suite and transport/hardware gates remain separate.

### Wire-compatible fail-closed policy

A future SDK can preserve these exact bytes using a maintained
ChaCha20-Poly1305 implementation; it need not copy the weaker ordinary
cipher or fixed-index SRTP. Require authenticated, selected-peer-bound DTLS,
exact exporter label/length/directions, and confirmed AEAD activation first.
Refuse unknown or optional-plaintext modes; abort on any setup, verification,
key-installation, framing or authentication failure. Never release an
unauthenticated output buffer.

Terminate/rekey **before** counter wrap, serialize nonce allocation, and never
reuse exporter keys on reconnect. Use fresh handshake-derived keys, not an
invented salt scheme. Keep replay state for every accepted salt within a
bounded session; when its bound would be exceeded, terminate/rekey instead
of evicting a salt and reopening old records. Alternatively require one salt
only after qualifying that hardware's actual profile. These are stricter local
acceptance/lifecycle rules, not new encryption or camera firmware fixes. An
unmodified peer can retain its own weaker replay behavior.

Hardware qualification remains mandatory for exact model/firmware/channel,
peer identity, negotiated flags, exporter handshake, both media directions,
codec, NAT route, rekey/reconnect and independently confirmed teardown.
No model is qualified by these offline algorithm tests alone.
