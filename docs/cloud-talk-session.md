# Private injected-I/O ordinary Talk session engine

`pyezvizapi.streaming.cloud._tts_session.TtsSession` connects the existing
start builder/parser, strict codec parser, bounded demux and source-backed media
preset lookup using **injected I/O only**. It does not open connections, obtain
credentials, change public exports or wire into the control-only probe. Outside
synthetic fixtures, the default plain profile requires independently verified
TLS. The [opt-in legacy route](talk-routes.md) supplies a separate envelope
adapter and labels decoded records `legacy_compatibility`, never verified TLS.
Its START-only negotiation flags are not appended to the STOP URL. Constructing
the engine alone is neither verification nor permission for live use.

## Ownership and state

The synchronous pump has `new → starting → active → stopping → closed` local
states. One operation lock covers all startup reads, every post-start record,
and writes. There is no worker, read-ahead, queue or delivery callback.
Overlapping/reentrant start/read/send calls fail before transport access.
The adapter must not be shared with another reader or writer.

- `start(timeout=...)` writes exactly one extended START. Only the first complete
  plain `(kind=2, selector=1, status=0)` response is accepted. Notifications,
  redirects, wrapped replies, nonzero statuses and missing replies fail closed.
  The codec parser requires explicit metadata; unknown numeric enums remain
  opaque, with no default encoder.
- Acceptance is recorded **before** parsing metadata. Invalid metadata after an
  accepted reply still triggers best-effort STOP and local close.
- `read_next(timeout=...)` consumes exactly one bounded demux record. Audio
  remains encoded bytes with opaque selector/status. Microphone responses,
  including duplicates, remain unsolicited observations; there is no microphone
  command or pending mic transaction. Duplicate STARTs and unknown/wrapped
  records are terminal parser errors, not resynchronization opportunities.
- `send_audio(body, timeout=...)` requires an explicit source-backed media
  preset and writes one already-encoded full-duplex frame. Its conservative
  11,264-byte body cap is local policy, not a newly proven outbound peer limit.
  It does not encode, decode, pace, validate packet syntax or infer direction
  from a port. Unknown codecs cannot silently select a media preset.
- EOF or a plain terminal record ends the receive owner and invokes local
  cleanup. An unsolicited STOP never causes a claim that STOP was sent.
- `close(timeout=..., wait_for_stop=False)` sends at most one STOP for an accepted
  start on an intact outbound stream, then attempts local release. Optional
  grace pumping discards/counts interleaved audio and mic records until a
  terminal record, EOF, budget failure or deadline. It is not audio drain.

START matching is only a first-response wire-shape check. A STOP-shaped record
observed after the STOP write is likewise **not correlated acknowledgement**:
there is no transaction ID here, and a previously buffered/unsolicited response
cannot be distinguished. Status is preserved without interpreting success.
Notification precedence and all framing bounds come from the existing demux;
see [the native lifecycle evidence](cloud-talk-lifecycle.md).

## Deadlines and cancellation

All adapter deadlines are **absolute `time.monotonic()` seconds**, not per-read
relative timeouts. The same operation deadline covers every fragment and write.
The engine checks time/cancellation before and after each ordinary I/O call.
The adapter must implement its own interruptible/deadline-aware waits; Python
callbacks and blocking system calls **cannot be forcibly bounded by this
engine**.

`cancel()` is a sticky cooperative signal. While idle, it performs no I/O:
the caller must still close or enter an operation that observes cancellation.
After operation failure/cancellation, cleanup gets a separate
`cleanup_timeout` budget. A complete outbound stream permits one best-effort
STOP using a fresh cancellation event under that cleanup deadline; ordinary
cancellation cannot suppress this cleanup write. No further reads occur on the
error/cancellation path. If START or media writing raises, outbound framing is
uncertain and **no STOP is appended to the potentially partial frame**.

Close has one budget covering lock wait, STOP write and optional receive grace.
When another operation owns I/O, close signals cancellation and waits only for
that budget. A noncooperative blocked adapter produces a nonfinal
`owner_busy` outcome: the transport is **not closed concurrently**, no worker
is spawned, and release is not claimed. When the operation eventually returns,
its owner performs cleanup; a subsequent close collects the result. There is
no hard-cancel guarantee or detached cleanup thread.

The injected `close(deadline)` must attempt immediate local release even if its
deadline has already expired, without waiting beyond it. Its exception means
local closure is unconfirmed. A late normal return records
`deadline_exceeded=True`, not a fictional on-time shutdown.
A finalized result is cached, including failures, so repeated close calls
neither resend STOP nor repeat uncertain cleanup effects. After a failed local
close, the transport owner remains responsible for any external remediation.

## What outcomes prove

`TtsCloseOutcome` separates:

- `finalized`: the one cleanup attempt ended, not necessarily resource release;
- `local_closed`: the adapter's close returned normally;
- `start_write_completed` / `start_response_accepted`: distinct observations;
- `stop_attempted` / `stop_write_completed`: a normal write is not peer receipt;
- `outbound_intact`: a callback write failure leaves framing uncertain;
- `terminal_record`, discard count, safe reason, and cleanup deadline overrun;
- `primary_failure`: the operation's sanitized `timeout`, `cancelled` or
  `failed` cause, preserved even if STOP or local-close failure changes the
  final `reason`. Explicit close without a failed operation leaves it unset.
  In particular, TLS invalidation after read timeout/cancellation can make
  best-effort STOP fail; that secondary failure must not erase the cause.

A successful START write followed by a malformed/truncated/missing reply leaves
remote start state unknown. Even `start_response_accepted=False` cannot prove
the peer did not start. No outcome proves camera release, remote completion,
media playback, TLS close-notify or audio drain. URLs, bodies and adapter error
text are not copied into error messages or outcome repr.

## Offline validation and remaining production gaps

The tests cover byte fragmentation, exact startup handoff, finite grace
budgets, rejected/duplicate/unexpected replies, interleaved audio/mic controls,
codec rejection, inbound/outbound deadline failures, partial writes,
cancellation, exclusive ownership, noncooperative-owner reporting, cleanup
overruns/failures and idempotence. A real local socketpair exercises a
bidirectional byte exchange; it is **not** TLS or eligible-camera qualification.

The separate private [TLS adapter](cloud-talk-tls-io.md) now implements
chain/hostname-verified nonblocking I/O and cancellation over an already
connected TCP socket. The [PCM encoder](cloud-talk-encoding.md) implements the
delay-free G.711 subset. Joint loopback tests negotiate each G.711 enum, encode
synthetic PCM, send and echo five complete units over real TLS, assemble/decode
the received units, and check exact unit/sample counts and bounded companding
error. Every unit has different PCM content; a persisted first-unit-replay
mutation confirms the test detects duplicated/reordered content. They also check START/STOP wire bytes and local closure. The echo peer
is synthetic; this is sequential send/receive, not concurrent duplex or
physical audibility. A STOP-shaped reply is still not remote acknowledgement.

Remaining work includes production route/account/token/session binding,
qualified plain versus wrapped TLS controls, AAC/Opus encoding delay/trim
semantics and actual codec negotiation, actual concurrent bidirectional scheduling,
bounded backpressure/queues, pacing, token/session ownership and physical
playback/resource-release tests. The single-owner synchronous pump cannot read
while a write owns its lock; this is not a production full-duplex architecture.
No native teardown ACK semantics are invented.
