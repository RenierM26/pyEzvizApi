# QoS/BAV protection: native trace, not a live transport

This research describes the retained 7.6.9.1104 ARM64
`libezstreamclient.so`, Build ID
`300ed56c35207ae5a7cdcfcf6a3fdeb16b252ee4`. It does not apply the BAV
profile to ordinary TTS or legacy V2, authenticate a room, or enable media.

## Key carrier and selection

The join-response writer `CStsProtocol::SerializeBavJoinRsp` at `0x429f7c`
serializes the string at `StsAttribute + 0x138` as TLV `0x1c`
(`0x42a044–0x42a050`). It serializes the byte at `+7` as TLV `0x3a`
(`0x42a0e0–0x42a0f8`). The reader `CStsProtocol::Userialize`
(`0x42b99c`) corroborates both: TLV `0x1c` routes through
`0x42bc1c` to append into `+0x138`, and `0x3a` through `0x42bc5c`
to store `+7`. Repeated string fields are appended by the native reader;
this is not a safe duplicate-field policy for new code. The command dispatch
checks the separate response-code field at `+0x28` (`0x41c7c0`), not
these key/flag fields. None establishes authenticated response provenance.

`CBavCmdBase::HandleJoinRsp` at `0x41ce74` enables the manager's SRTP flag
at `+0x29c` only when the command object's TLS byte at `+0xf0` is not 1
and the reply's `+7` byte equals 1 (`0x41ceb8–0x41ced4`). Therefore
"the binary has SRTP" is not evidence that a particular media route uses it.
A TLS route and SRTP selection must not be conflated.

`BavRoomSsnHandle` at `0x41cf7c` copies the `+0x138` string into
`BavCreatUdpEvent + 0x48` (`0x41d020–0x41d040`).
`CBavManager::InitSrtp` at `0x3dd308` passes that event string to
`CBavSrtp::Init` (`0x3dd31c–0x3dd320`). `JoinRoomSucEvent` at `0x3d5784`
checks initialization before proceeding. On failure, `InitSrtp` clears
room-entry state, requests asynchronous finish, and reports an error
(`0x3dd368–0x3dd394`). This traces the carrier, not secure key provenance
from a real VTM/STS exchange.

## Exact policy

`CBavSrtp::InitParam` at `0x3eae60` installs the native RTP and RTCP
default policies, then modifies them. At `srtp_create`, the observed
six-word policy records are:

- RTP: `[1, 30, 3, 20, 10, 3]`: AES-128 counter-mode master key plus
  salt (30 bytes total), HMAC-SHA1 with a 10-byte tag, confidentiality
  and authentication.
- RTCP: `[1, 30, 3, 20, 10, 0]`. Despite calling the RTCP default
  initializer, the wrapper explicitly clears its security-services word
  at `0x3eaf00`. Do not claim SRTCP protection from the initializer name.
  This observation does not establish whether a selected live path sends RTCP.
- Configured replay window: 128; repeated-transmission allowance: 1.
  **The configured window does not establish replay enforcement.** Real native
  testing below found disabled replay/index helpers. Do not copy them.
- Exactly 40 base64 characters must decode to exactly 30 bytes. The
  16-byte key and 14-byte salt are synthetic in the offline experiment.
  There is no evidence here that a verification code is this key.

`CBavSrtp::Init` at `0x3eacd8` creates separate outbound and inbound
contexts using the same supplied key material. The outbound SSRC policy
is 3 and inbound is 2. It resets prior contexts and marks initialization
complete only after both creations succeed. `InitParam` clears its
96-byte temporary key buffer and policy key pointer on its normal
success/error return paths. This is not a claim that all copies of the
key are erased from the process.

## Packet failure handling

`ys_srtpProtect` at `0x3eb26c` and `ys_srtpUnProtect` at `0x3eb404`:

- Return `-1` without calling SRTP if the context is not initialized.
- Return the SRTP library error when protection or authentication fails.
- Set an optional notification flag on the first error and every 1,000th
  accumulated error. A false notification flag is **not success**.
- Leave the error count unchanged on success; it is not a consecutive-error
  count.

The inspected `CBavStreamBase::SendData` path checks the actual return
code at `0x3ec0e0`, not just the notification flag, and returns failure
rather than sending that packet. The P2P receive path at
`0x3e8168–0x3e8174` and relay receive path at `0x3e9154–0x3e916c`
likewise reject failed unprotect operations. These conditional branches
are not evidence that every route enables SRTP.

## Offline validation and build differences

A bounded Unicorn harness executed the exact ARM64 policy initializers,
`InitParam`, and packet wrappers with synthetic buffers. All **80 cases**
passed: inbound/outbound material sizes 0, 1, 28, 29, 30, 31, 32 and 60;
initialized/uninitialized packet handling; library statuses 0, 7 and 9;
failed context creation and buffer cleanup; and previous error counts 0, 1, 998, 999 and 1000. Assertions covered the
policy words, key length checks, direction, replay settings, key-pointer
clearing, return codes and notification throttling.

The harness substituted base64 decoding, SRTP creation/protection calls,
locking and logging. It did **not** execute cryptography, establish native
ciphertext parity, decode audio, send packets or authenticate a peer.
The retained proprietary library and generated output are not included
in the package. The opt-in audit source is
[`tools/apk-re/bin/audit-bav-srtp`](../tools/apk-re/bin/audit-bav-srtp).
It requires `pyelftools` and `unicorn`, checks the build identity, maps only
approved code slices, rejects unrecognized calls and limits each case to
20,000 emulated instructions. Run without Python `-O`:

```sh
python tools/apk-re/bin/audit-bav-srtp /path/to/retained/libezstreamclient.so
```

An optional `--output` writes a new synthetic JSON report and refuses to
overwrite an existing file. No keys or captures from a real account are inputs.

The older 7.4.1.0421 ARMv7 library, Build ID
`c22c1800f3de752c5240083b159b95334718ece8`, is not identical:
`InitParam` at `0x4d65b4` sets SSRC policy 3 in both directions, has
older length handling, and includes key-material logging calls. Do not
collect or publish unrestricted native logs. Its packet wrappers
(`0x4d68fc`, `0x4d6964`) still return errors for an uninitialized context
or a failed library call. The 80-case experiment covers ARM64 only.

## Real crypto audit: fixed packet index and replay divergence

A second audit executes native `srtp_init`, `srtp_create`, `srtp_protect`
and `srtp_unprotect`, including native AES, key derivation and HMAC.
It substitutes only memory/string operations, platform error reporting and
deterministic randomness used by the library's self-tests. No crypto,
packet-index or replay helper is replaced. Execution is instruction/time
bounded and every unknown platform call is rejected.

The pinned A64 library has these actual implementations:

- `srtp_rdbx_check`, `0x44a7e8`: return zero.
- `srtp_rdbx_add_index`, `0x44a7f0`: return zero without updating state.
- `srtp_rdbx_estimate_index`, `0x44a7f8`: write zero to the estimated
  index and return zero.
- `srtp_index_advance`/`srtp_index_guess`, `0x44a760/0x44a768`:
  zero the index.

Six synthetic RTP packets, sequence numbers 0–5 and payload sizes
0/1/19/160/320/1024, reproduce **fixed index zero** in real native
ciphertext. A separate PyCryptodome AES-CM/HMAC calculation matches every
native byte with that index. Its normal sequence-derived calculation
matches `pylibsrtp 1.1.0` on all six inputs instead.
Sequence zero agrees; the nonzero-sequence payloads diverge.
Both native directions recover the synthetic native plaintext.

Critically, the maintained receiver can validate a native packet's
authentication tag at ROC zero yet decrypt its payload incorrectly:
the authenticated bytes are intact, but the expected counter differs.
A valid tag alone therefore does not establish audio interoperability.

Every duplicate native packet is accepted again by the native receiver;
the maintained receiver rejects the duplicates. Three independent
header/ciphertext/tag bit-flip controls are rejected by both, after which
the original valid packet still succeeds. These are synthetic branch and
crypto observations for the stated build, **not a test against a camera
or proof that a live selected route uses these functions**.

The older A32 build has matching no-op/zero-index helper bodies at
`0x51ae6c`, `0x51ae70` and `0x51ae74`. That is static corroboration,
not an A32 real-crypto execution claim.

Reproduce with the locally retained library:

```sh
uv run --no-project --with pyelftools --with unicorn \
  --with pylibsrtp==1.1.0 --with pycryptodome \
  python tools/apk-re/bin/audit-bav-srtp-crypto /path/to/libezstreamclient.so
```

The [audit source](../tools/apk-re/bin/audit-bav-srtp-crypto) is opt-in,
requires unoptimized Python, and accepts only the pinned ELF build/ABI.
Its optional `--output` refuses to overwrite an existing file.
Frozen synthetic vectors are in
`tests/fixtures/stream/bav_srtp_native_crypto_vectors.json`; normal tests
independently check their bytes, but do not execute the proprietary binary.
No production key, capture or proprietary code is committed.

## Still required

Do not ship a fixed-index or replay-disabled compatibility cipher. Ordinary
maintained SRTP is **not a drop-in match** for the tested native path.
A live implementation needs an authenticated, selected protection mode
whose confidentiality, replay policy and interoperability can be qualified
without copying these behaviors, plus VTM/STS room/key correlation, codec
negotiation, bidirectional media and remote teardown evidence.
The existing `_bav_wire` module remains plain inner framing only.
Neither this trace nor a successful TLS connection closes those gates.
