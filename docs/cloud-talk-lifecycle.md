# Ordinary Talk receive controls and teardown (offline)

This is the ordinary `CTalkClnSession` path, **not** legacy V2
`ystalk::CTalkClient` or QoS/BAV. It adds no live operation, public API,
route fallback, audio transmission or claim of camera acknowledgement.
The existing control-only TLS probe remains unchanged.

## References and method

Addresses are ELF virtual addresses (ARMv7 Thumb bit removed), in
`libezstreamclient.so`:

| Reference | Build ID |
| --- | --- |
| ARMv7 7.4.1.0421 | `c22c1800f3de752c5240083b159b95334718ece8` |
| AArch64 7.6.9.1104 | `300ed56c35207ae5a7cdcfcf6a3fdeb16b252ee4` |

Disassemble with Capstone and pyelftools against the retained binaries.
Cross-check dynamic symbols and PLT relocations, not string proximity.
The following findings include newly executed isolated native control
branches, not merely symbol names.

`tests/fixtures/stream/tts_lifecycle_native_vectors.json` contains only
synthetic integer headers, byte counts, callbacks, read sizes and local
stop call order. No captured media, credentials or proprietary bytes are
included. A bounded Unicorn harness executed the original receive worker:
26 cases / 75 runs across ARMv7 TCP, AArch64 TCP and AArch64's TLS-object
branch. All network polling, receives, byte-order conversion and callbacks
were deterministic shims; TLS virtual reads returned synthetic plaintext.
No sockets, cryptography, app initialization or media delivery ran in that
matrix. Its fragmentation cases execute the TCP branches only.

A separate 30-run AArch64 harness resolves the ELF vtable relocations,
executes the real `CTlsSendRecv` constructor, `Recv` and `WaitReadable`,
and chains seven cases through the real receive worker. Only the imported
mbedTLS calls, clock, poll, byte-order conversion and logging are shims.
This tests the wrapper's fragment/error handling, not TLS records or real
network behavior. Synthetic outcomes are under `tls_read_contract` in the
same fixture; no proprietary instructions are included.

Two additional isolated runs execute `TalkStop` and, for AArch64, the real
`StopWork`, replacing stop-message handling and OS/thread operations with
event shims. This establishes control flow and ignored return values, not
actual thread termination or OS resource release.

## Wire and receive dispatch

Headers are four network-order unsigned 32-bit words:
`kind, selector, status, body_length`. Decode sites:

- ARMv7 `RecvAudioDataRountine` at `0x2a20d8`, header decoding
  `0x2a21cc–0x2a21ea`.
- AArch64 worker `0x22136c`: TLS-object decoding
  `0x221704–0x221738`; TCP decoding `0x2219b0–0x2219e4`.

Dispatch order matters:

| Meaning in inspected worker | ARMv7 / AArch64 TCP | AArch64 TLS-object branch |
| --- | --- | --- |
| Terminal notification | kind 4 or 8, **or any selector 3** | kind 4, **or any selector 3** |
| STOP-shaped response | kind 2 or 6, selector 2 | kind 2, selector 2 |
| Microphone result | kind 2 or 9, selector 5 | kind 2, selector 5 |
| Audio branch | kind 3 or 7 | kind 3 |
| Other nonterminal records | bounded body read and discard | bounded body read and discard |

Notification dispatch occurs before STOP. For example `(4,2,17,0)`
invokes callback 17 and exits; it is not a STOP result.
Native STOP dispatch **ignores both status and body length**, invokes no
callback and exits the receive worker immediately. No STOP-result field,
condition-variable signal or comparison against an outstanding STOP request
appears in these branches. A header-shaped response is observable, but the
app does not establish a successful acknowledged teardown from it.

Branch evidence:

- ARMv7 notifications `0x2a21ee–0x2a21fe` →
  `0x2a24ee–0x2a24fe`; STOP `0x2a2202–0x2a220c` →
  worker epilogue `0x2a20fe`; microphone status store
  `0x2a2210–0x2a222e` → object `+0x102d08`.
- AArch64 TCP notifications `0x2219e8–0x221a0c`;
  STOP `0x221a34–0x221a44` → `0x221a2c` →
  `0x221ddc–0x221df0`; microphone result
  `0x221a48–0x221a5c` → object `+0x102de4`.
- AArch64 TLS notifications `0x22173c–0x221748`;
  STOP `0x22174c–0x221758`; microphone result
  `0x22175c–0x22176c`. The TLS branch does **not** mirror the
  TCP wrapped-kind handling.

Native examples confirmed by execution:

- `(2,2,0,0)` and `(2,2,7,0)` both consume 16 bytes, produce no
  callback and exit. Neither validates a successful status.
- `(2,2,0,4)` consumes only the header, leaving all four synthetic
  body bytes unread. Even length `0xffffffff` exits before size checking.
- `(6,2,7,4)` exits after 16 bytes on TCP; TLS consumes the four
  bytes then continues until the supplied EOF, reporting callback 104.
- `(8,2,19,0)` reports 19 on TCP; TLS continues to synthetic EOF,
  reporting 104 instead.
- `(2,5,43,4)` stores 43, consumes the body, then continues; callback
  104 in the fixture belongs to the **following EOF**, not the mic result.
  `(9,5,41,0)` stores 41 on TCP but not on TLS.

Nonterminal body limit is `0x2c00` (11,264 bytes), checked at ARMv7
`0x2a2234`, AArch64 TCP `0x221a60–0x221a68` and TLS
`0x221770–0x221778`. The synthetic 11,264-byte unknown control is
consumed; 11,265 bytes fails after the header with callback 111.
Do not transplant the start-response parser's separate bound into this path.

EOF and failures are not STOP acknowledgements:

- Native zero-byte header receive reports callback 104; ARMv7
  `0x2a2500–0x2a2512`, AArch64 `0x221d6c–0x221d84`.
- Header receive error / invalid body size reports 111; ARMv7
  `0x2a24da–0x2a24ec`, AArch64 `0x221a18–0x221a28` /
  `0x221a6c–0x221a7c`. Some media-body errors continue rather than
  sharing the terminal header-error path; this is not a general error API.

### TLS virtual read contract (AArch64)

The worker's virtual call is now resolved to its implementation, not
inferred from a TLS-related name:

1. `TalkStartByTls` at `0x22c2d8` constructs `CTlsSendRecv` at
   `0x22c57c` / `0x22cacc`, storing it at session `+0x102de8`
   (`x20 = session + 0x102d08`, stores at `x20+0xe0`).
2. Constructor `0x22e368–0x22e37c` loads GOT `0x787690`.
   Its `R_AARCH64_GLOB_DAT` relocation names vtable `0x76cc10`.
   The installed address point is `0x76cc20`; object `+8` holds
   the SSL context, `+0x10` the socket.
3. Vtable relocation `0x76cc38` (address point `+0x18`) names
   `CTlsSendRecv::Recv(char*, int, int)` at `0x22e444`.
   Slot `0x76cc40` (`+0x20`) names `WaitReadable(int)` at
   `0x22e5d4`.
4. The worker loads that object via `x23+0x90`, where
   `x23 = session+0x102d58`. It calls `WaitReadable(5)` at
   `0x2216c8–0x2216d4`, then `Recv(buffer,16,0)` at
   `0x2216e0–0x2216f8`. Body reads use the same slot at
   `0x22179c` and `0x221a9c`.

`Recv` accumulates positive fragments, advancing the buffer pointer and
reducing the requested remainder (`0x22e4f0–0x22e4fc`,
`0x22e560–0x22e56c`). It is **not an unconditional exact-read API**:

| Imported read outcome | Wrapper result |
| --- | --- |
| Positive fragments reaching requested length | Total bytes accumulated |
| Zero or peer-close-notify `-0x7880`, no preceding bytes | 0 |
| Zero or peer-close-notify after a prefix | **Short positive prefix count** |
| WANT_READ `-0x6900` / WANT_WRITE `-0x6880` before deadline | Retry remaining bytes |
| WANT at/after deadline, even after a prefix | -3, not the prefix count |
| Other negative read error, even after a prefix | -2 |
| Invalid timeout (<0), length (<1), buffer or SSL context | -1 |

Close handling is `0x22e52c–0x22e54c` → `0x22e574–0x22e580`;
negative-error normalization is `0x22e58c–0x22e5b0`.
The timeout is set at `0x22e4bc–0x22e4e4`: clock plus
`timeout*1000` when positive, otherwise plus 10,000.
WANT retries check that clock at `0x22e500–0x22e528`, with no
sleep or stop-flag check. Positive reads do not recheck it. The matching
`libhpr.so` resolves these units to **milliseconds**, as established below.
This arithmetic still does not bound a blocking imported read.

For positive timeout only, the wrapper first checks buffered plaintext;
when none is buffered it calls virtual `WaitReadable(timeout*1000)`
(`0x22e488–0x22e4b8`). Poll failure and poll timeout both map to -3.
`WaitReadable` itself returns 1 for buffered plaintext; otherwise it
passes its integer argument unchanged to `HPR_PollEx`
(`0x22e600–0x22e638`). The worker's `Recv(...,0)` skips this
internal pre-poll, but does **not** disable its 10-second WANT deadline.
Its preceding `WaitReadable(5)` is a **5 ms** poll, not 5 seconds.
Positive `Recv` timeout arguments are seconds, converted to milliseconds
for both poll and retry deadline. The internal pre-poll occurs before the
read deadline is initialized, so these are not one shared end-to-end budget.

The worker checks only zero/negative after the header read
(`0x2216fc–0x221700`), not equality with 16. An isolated chained
run supplying just the first eight bytes of `(2,2,0,0)`, then EOF or
synthetic close-notify, returned 8 from the real wrapper and exited the
real worker through STOP with no callback. The header tail was deliberately
seeded with synthetic nonzero bytes, not supplied by a peer. This proves a
short-read dispatch hazard, **not a complete STOP response or remote ack**.
Normal fragments `1+3+5+7` do accumulate to 16. Prefix then timeout/fatal
error instead yields callback 111; empty EOF/close-notify yields 104.
Nonterminal body discard likewise checks only zero/negative
(`0x221aa0–0x221aa4`); the audio path uses the returned count
(`0x2217a0–0x2217b0`), without proving it equals the declared body.

Keep the SDK's exact framing and terminal-error policy. Do not reproduce
the native short-positive acceptance, normalize partial failure into EOF,
or interpret a TLS close-notify as Talk completion. The real imported
mbedTLS implementation, socket behavior and actual elapsed-time limits were
not executed.

#### Matching HPR clock and poll implementation

The retained 7.6.9.1104 XAPK's nested `config.arm64_v8a.apk` supplies
`libhpr.so`, build ID `042340c3e0d0fd5daaa798a7c3cf0ade1bdc2994`.
Its addresses below are in **that library**, not `libezstreamclient.so`:

- `HPR_GetTimeTick64` at `0x778b0` calls
  `clock_gettime(1, &timespec)` (`CLOCK_MONOTONIC` on Android/Linux)
  at `0x778c8–0x778d8`. Arithmetic at `0x778f0–0x77924`
  computes `seconds*1000 + (nanoseconds+500000)/1000000`: monotonic
  milliseconds rounded to nearest, not microseconds. The syscall return
  is not checked; this is not a guaranteed hard deadline under clock failure.
- `HPR_PollEx` at `0x60200` passes `*timeout` unchanged as libc
  `poll`'s timeout at `0x60234–0x60244`, hence milliseconds. It measures
  elapsed time with that clock and updates the remaining timeout at
  `0x60224–0x60290`, retrying `EINTR` while time remains. Null timeout
  pointer or value -1 takes the infinite-poll branch at `0x602a8–0x602b4`;
  the ordinary worker uses neither.
- Eleven isolated native cases execute these actual wrappers with only
  `clock_gettime`, `poll` and errno shimmed. Eight nanosecond-boundary cases
  confirm rounding, including 7 s + 499,999 ns → 7,000 ms and
  7 s + 500,000 ns → 7,001 ms. Poll cases confirm 5 → 5 ms and
  2,000 → 2,000 ms, plus an interrupted 5 ms poll retried with 3 ms.
  No real clock wait, OS polling, socket or shutdown occurred.

This closes the missing-source/clock-unit gap. It does not qualify native
TLS I/O cancellation, scheduler latency or remote teardown.

### Microphone wait is not STOP wait

AArch64 `SwitchMic` at `0x2265f4` sends a control, writes pending value
107 to object `+0x102de4` at `0x22669c`, then polls it with 10 ms sleeps
(`0x2266a0–0x2266d4`). The receiver's selector-5 store completes this
separate operation. `TalkStop` has no corresponding STOP wait.
The pending write occurs **after** sending; do not copy this potentially
racy ordering into a new implementation.

## Synchronous start → single receive owner

AArch64 call/data flow establishes a handoff rather than two intentional
concurrent socket readers:

- `HandleStartMsgEx` (`0x223e88`) calls
  `SendAndWaitResponse` synchronously at `0x2242ec`. It examines
  the response kind/selector at `0x224308–0x224324`; the
  selector-1/status-zero path reaches codec parsing at `0x2244b0`.
  Kind-4/selector-3 notification handling invokes the callback with status
  at `0x224328–0x224340` and also returns that status. Therefore
  **handler return zero is not itself a strict correlated-start proof**.
- `TalkStartByTls` calls that handler at `0x22c6b0`, saves its
  return, and branches on zero at `0x22c6c8`. Only then does the
  shown path create receive/send/callback workers at `0x22c724`,
  `0x22c750`, `0x22c77c`. Its alternate URL path has the same
  sequence at `0x22cb64`, `0x22cb7c`, then `0x22cbb4`,
  `0x22cbe0`, `0x22cc0c`.
- The ordinary `TalkStartEx` path similarly calls the handler at
  `0x224cfc`, tests zero at `0x224d14`, then creates workers
  at `0x224d70`, `0x224d9c`, `0x224dc8`.
  GOT relocations `0x786be0`, `0x7861d0`, `0x787f78`
  identify receive, send and callback entry points respectively.
- After handoff, `SwitchMic` sends at `0x22666c` and waits on
  shared status `+0x102de4`; it does not read a competing reply.
  It checks socket validity, stop flag and status in
  `0x2266a0–0x2266d0`. The receiver owns the selector-5 update.
  There is no request ID in this status field and the pending value is
  written after send; concurrent mic requests cannot be correlated safely.
- STOP likewise sends without a private read, then shuts down/joins as
  described below. No native handoff back to a synchronous STOP reader
  or independently correlated stop waiter was established.

These are static ordering guarantees in the inspected functions, not a
scheduler/concurrent-call proof. An SDK should finish and validate the
complete startup transaction and protection binding, relinquish its reader,
then use exactly one post-start owner for **all** records. Mic/STOP callers
must not invoke the start parser on the same stream or race their own
reads against media. Transaction correlation and bounded cancellation still
need an integration design; the offline helper below does not supply it.

## Ordinary local teardown

### ARMv7

`TalkStop` at `0x2a54d8`:

1. Calls `HandleStopMsg` (`0x2a54de`).
2. Sets stop flag object `+0x20` (`0x2a54e6`).
3. Joins worker handles `+0x14`, `+0x1c`, `+0x18`,
   marking each `-1` (`0x2a54ee`, `0x2a54fe`, `0x2a550e`).
4. Closes the socket (`0x2a551c`).
5. Calls `ReleaseLeavePakcets` and returns zero
   (`0x2a5522–0x2a5528`).

`HandleStopMsg` at `0x2a552c` constructs STOP through
`MakeStopMsg` (`0x2a5638`), calls `HPR_Send` once
(`0x2a565e`), and performs no response read. There is no STOP-specific
wait before joining. In particular, joining the receiver before closing
the socket is not evidence that a peer STOP response arrived.

### AArch64

`TalkStop` at `0x225d8c` calls `HandleStopMsg`, `StopWork`,
`ReleaseLeavePakcets`, then returns zero (`0x225d9c–0x225db4`).

`HandleStopMsg` at `0x225dc0` calls `MakeStopMsg` at
`0x225f28`, then `SendMessage` with argument 1000 at
`0x225f3c–0x225f48`, ignores its return, and returns zero at
`0x225f8c`. `SendMessage` at `0x226aec` selects a TLS virtual send
(`0x226b58`) or polled `HPR_Send` (`0x226bb0`); neither receives
a response. The plain send path returns zero regardless of the
`HPR_Send` result (`0x226bb4`).

`StopWork` at `0x224aa8`:

1. Sets stop flag object `+0x40` (`0x224ac0`).
2. If socket is valid, shuts down both directions, closes it and writes
   `-1` (`0x224acc–0x224ae4`).
3. Joins handles `+0x28`, `+0x38`, `+0x30`, marking each
   `-1` (`0x224ae8–0x224b2c`).

The handles are receive, callback and send workers respectively:
`StartWork` at `0x224618` stores the three handles at
`0x22464c`, `0x224678`, `0x2246a4`; the GOT relocations
`0x786be0`, `0x7861d0`, `0x787f78` name
`RecvAudioDataRountine`, `SendAudioDataRountine` and
`DoAudioCallBackRountine`.

Synthetic stop execution supplied `HandleStopMsg=-111`; both versions
still returned zero and followed the local cleanup order above. This
shimmed failure tests the caller's behavior only; it does not claim that
the real handler returns that value. The real AArch64 handler already
discards its sender's result. A stock-app stop return is therefore not
proof of delivery, acknowledgement, audio drain or camera resource release.

### STOP construction

`MakeStopMsg` (ARMv7 `0x2a8368`; AArch64 `0x22a6f8`) uses the
active URL as body. AArch64 plain branch `0x22a7b8–0x22a7d8` writes
kind 1, selector 2, status 0. The command-wrapped branch
`0x22a754–0x22a798` writes kind 5 and invokes
`TalkEncEcdhEncryData`. TLS transport and command wrapping are separate
layers; none of the wrapped kinds should be treated as authenticated
plaintext merely because the outer connection uses TLS.

## Private parser improvement

`pyezvizapi.streaming.cloud._tts_lifecycle.read_tts_control_reply` adds
a **control-only, offline** parser for the common plain subset:

- kind 2 / selector 2 → `stop_response`, status retained without
  interpreting success;
- kind 4, or kind 2 / selector 3 → `notification`, before STOP;
- kind 2 / selector 5 → `microphone_response`, bounded opaque body.

It is intentionally narrower than the native worker. It refuses nonempty
terminal controls (native exits leaving them unread), wrapped/unknown
kinds, audio records, start replies and unknown selectors. It checks the
11,264-byte limit before body reads, never includes body contents in
errors or repr, handles partial reads, and returns `None` only on clean
between-record EOF. Errors are terminal: discard the connection, not
resynchronize past an unread body. The caller must bound read time.

No `acknowledged` boolean is exposed. No stop waiter, request correlation,
media consumer, retry policy or live integration is added. Existing
`_tts.py` and `_tts_control.py` are untouched.

## Bounded private post-start demux

`pyezvizapi.streaming.cloud._tts_demux.TtsRecordDemux` implements the
tractable offline framing/ownership part, separately from the control-only
probe. It opens no sockets, acquires no credentials, sends nothing and
does not start workers or install crypto.

- One `read_next()` reads exactly one outer record, with no read-ahead
  or byte skipping. It preserves kind, selector, status and body unchanged;
  `sequence` is explicitly a **local record ordinal**, not a peer packet
  ID, media timestamp or request correlation ID. Audio selectors/status are
  opaque metadata, not inferred codecs or clocks.
- Every outer body is bounded to the receiver's verified `0x2c00`,
  not the outgoing builder's 1 MiB or the startup parser's 64 KiB limit.
  Explicit total record and wire-byte budgets bound an owner's lifetime;
  byte accounting includes headers. An impossible length/profile/selector
  or budget is rejected before reading its body.
- `tls_plain` requires independently established, verified TLS. It
  accepts kind-3 nonempty audio (except conflicting selector 3) and the
  same plain controls as the lifecycle parser. Kind-4 notification wins
  regardless of selector; every nonempty terminal control, including
  `(4,5,*,nonzero)`, is refused. Start/unknown selectors and
  wrapped kinds 6/7/8/9 are refused rather than downgraded or discarded.
- `device_ecdh_envelopes` is a deliberately narrower **opaque-envelope**
  profile requiring downstream device-media **and separate command-session**
  verification. It accepts nonempty kind-7 media (except selector 3), and
  command envelopes kind 6/selector 2, kind 9/selector 5, or kind 8.
  All clear kinds are refused. The outer headers remain untrusted:
  these results are `device_envelope`/`command_envelope`, never
  decrypted audio or authenticated control. Even a kind-6/selector-2/status-0
  record does not end the owner or become a stop result. This does not
  establish the authenticity/meaning of any wrapped terminal body.
- No automatic or mixed TLS/ECDH profile exists; mode cannot be changed
  through the interface. Rejecting a frame never retries a weaker mode.
  This is a local parser policy, not proof of negotiated security or
  relay-to-camera protection.
- Overlapping/reentrant calls on the owner are refused. EOF, plain terminal
  notification/STOP, truncation, overread, reader failure or exhausted
  budget closes it permanently; later calls perform no reads. Transport
  exceptions propagate. The caller must supply a deadline-bound reader
  and ensure nobody else reads the stream; a lock cannot enforce external
  socket ownership. There is no internal unbounded queue.

The helper deliberately does not copy native permissiveness: the TCP worker
accepts clear kind 3 even with device protection active, can bypass decrypt
for kind 7 without activation, and treats any selector 3 as a notification;
the TLS worker discards wrapped bodies. The demux instead rejects these
ambiguous/downgraded inputs. Protected results must pass a separately
qualified cryptographic verifier before any delivery or lifecycle action.
A verified dispatcher, request correlation and live integration remain
outside this helper. In particular, the native CRC-text MAC weaknesses
identified in [the protection audit](cloud-talk-protection.md) are not
repaired by opaque framing, peer pins or a successful native-compatible
checksum. Do not promote this ECDH profile to a secure live transport.

## Exact remaining blockers

1. **Remote completion semantics:** native STOP handling provides only a
   header match, does not gate on status, and does not correlate a pending
   request. Need independently observed peer/camera completion semantics
   before naming any result “acknowledged teardown.”
2. **Teardown race:** the new native build shuts down/closes locally
   immediately after STOP send. No receive grace period or audio drain is
   established. An EOF can be local shutdown, peer closure or failure.
3. **Wrapped controls:** TCP and TLS branches differ for kinds 6, 8 and 9;
   the harness intentionally does not authenticate/decrypt them. No safe
   cross-route inference or automatic fallback is justified.
4. **Receive integration:** static startup handoff and bounded offline
   post-start demux are implemented above. Production integration still
   needs exclusive ownership across the startup/worker boundary, verified
   wrapped-body processing bound to the correct command/device sessions,
   request correlation and bounded cancellation/cleanup. The control-only
   lifecycle helper still deliberately rejects media; neither helper is
   wired to the existing probe or a live Talk API.
5. **TLS transport qualification:** virtual dispatch and wrapper fragment
   behavior are resolved above. The wrapper can return short positive data
   on EOF/close-notify, and the worker accepts it. The SDK must retain exact
   framing and an independent deadline. Real mbedTLS/socket behavior, clock
   failure behavior and hard cancellation latency remain unqualified;
   clock/poll units are now resolved from the matching HPR library.
   Synthetic wrapper execution is not network-fragmentation or shutdown proof.
6. **Physical qualification:** no eligible-camera session, actual TLS
   close-notify, protected bidirectional media, audible playback or remote
   release was tested. The control-only probe must continue describing
   STOP as sent, not acknowledged.

## Validation

```sh
python -m pytest tests/streaming/test_tts_lifecycle.py tests/streaming/test_tts_demux.py
ruff check pyezvizapi/streaming/cloud/_tts_lifecycle.py pyezvizapi/streaming/cloud/_tts_demux.py tests/streaming/test_tts_lifecycle.py tests/streaming/test_tts_demux.py
```

The lifecycle/demux tests use only synthetic in-memory fixtures; native
proprietary binaries are not required in CI. The separate full Talk/BAV
regression suite also includes existing loopback-only TLS/TCP/UDP tests;
those are not an eligible-camera or external-relay qualification.
