# Private bounded offline TLS Talk duplex

Development-only **finite batch** transport increment. No live route, credentials,
camera qualification or public exports. This is not a general streaming session
or a production Talk lifecycle. See [TLS I/O](cloud-talk-tls-io.md),
[session boundaries](cloud-talk-session.md) and [release gates](cloud-talk-release.md).

## Private interface

`pyezvizapi.streaming.cloud._tts_duplex` provides:

```python
@dataclass(frozen=True)
class TtsDuplexLimits:
    max_inbound_records: int
    max_inbound_bytes: int
    max_outbound_records: int
    max_outbound_bytes: int

@dataclass(frozen=True)
class TtsDuplexOutcome:
    reason: str
    records: tuple[TtsReceivedRecord, ...]  # excluded from repr
    sent_records: int
    sent_bytes: int
    received_bytes: int
    outbound_intact: bool
    local_closed: bool

def exchange_tts_tls(
    io: TtsTlsIO,
    outgoing_audio: tuple[bytes, ...],
    *,
    mode: Literal["tls_plain"],  # REQUIRED, never inferred from TLS
    limits: TtsDuplexLimits,
    deadline: float,            # finite absolute time.monotonic() deadline
    cancelled: Event,
) -> TtsDuplexOutcome: ...
```

Input is an immutable tuple of pre-encoded audio **bodies**, not full wire
frames. Empty tuple is allowed. Each nonempty body is limited to 0x2c00 bytes
and framed using the existing full-duplex audio builder. This cap is local
policy, not proof of a peer's outbound limit. No codec syntax validation,
encoding, pacing or timing model is provided.

All four limits must be positive integers (not booleans); inbound bytes must
cover a 16-byte header. Both byte limits count wire headers. Before acquiring
I/O ownership, the entire input tuple is checked against outbound count/byte
limits. Validation checks the same deadline and cancellation before scanning,
before each body and after scanning, including an empty tuple. A pre-admission
expiry/cancellation **raises** and leaves ownership/cleanup with the caller; it
does not silently consume the adapter or return an admitted-pump outcome.
No generators, iterators supplied by callers, delivery callbacks,
producer threads or mutable submission queues run inside the pump.

### Verified transport and startup handoff

Only the private verified `TtsTlsIO` transport is intended. Construct it with
the existing factory, which adopts an already-connected TCP socket and performs
system-trusted, hostname-verified TLS. The duplex function neither dials nor
handshakes; tests replace trust with a synthetic CA without weakening verification.

The caller must complete the ordinary plain START negotiation and relinquish
the sole START reader before entering this **post-start** pump. It is possible
to exercise transport-only fixtures without START, but that does not establish
session eligibility. The factory proves relay identity, not selected-camera
identity, token/session binding or authorization to use plain inner controls.
`mode="tls_plain"` is an explicit caller choice, not a verified security fact;
other profiles are rejected. No wrapped-control/ECDH downgrade is attempted.

Use a separately bounded START builder/parser handoff, not an abandoned active
`TtsSession`: the synchronous session retains its own lifecycle state and does
not track this pump's consumption. Never resume another reader/session after
entry, duplicate the descriptor, retain a lease alias or concurrently call SSL.

## Scheduling and ownership

The narrow `TtsTlsIO.consume_nonblocking()` context manager leases the already
verified nonblocking socket under the existing nonwaiting owner lock. It
**consumes and locally closes** the adapter on normal or exceptional exit.
Existing `recv`, `sendall` and `close` contracts are unchanged. A busy-owner
rejection does not disturb that owner's I/O. `local_closed` reports successful
local release; failed cleanup remains sticky.

One calling thread owns all SSL calls. Each pump iteration attempts at most
one eligible read and one eligible write before rechecking the absolute
deadline and cancellation. Reads do not wait for a complete frame before
upload can progress; writes do not drain the complete outgoing batch before
reads can progress. A peer that is silent while waiting for upload therefore
does not block writes. A backpressured upload does not prevent inbound progress.

SSL WANT_READ and WANT_WRITE track the required readiness direction separately
for read and write, including cross-direction wants. Retrying a WANT write
uses the **same immutable buffer object** until SSL reports progress. A short
write advances by exactly the returned byte count; any other write failure
ends the exchange without retransmission or appended control bytes. Successful
SSL progress causes another SSL attempt before readiness waiting so already
buffered plaintext is not stranded behind a socket-readability check.

Selector sleeps are bounded by the smaller of 50 ms and the remaining absolute
deadline. Readiness, fragments, partial writes and incoming traffic never reset
that deadline. Cancellation is sticky through the supplied Event, checked
before and after I/O and waits. There are no background workers to join.

These are cooperative bounds, not hard real-time guarantees: Python scheduling,
OS/OpenSSL calls and local close cannot be forcibly preempted. Readiness can be
spurious. This is one portable stdlib implementation, not a claim of measured
Windows or every OpenSSL-version behavior.

## Resident and lifetime bounds

This deliberately small increment retains **the whole finite input and output
batch**. The configured limits therefore bound both lifetime admission and
resident application payload; there is no independent unbounded delivery queue.
Output contains at most `max_inbound_records` records and at most
`max_inbound_bytes` wire-equivalent bytes. Incomplete records are not returned.

Only one inbound record is incrementally assembled, with its header classified
using the existing demux rules **before** reading its body. A body exceeding
the remaining byte budget stops reception without reading that body.
No read-ahead beyond the requested header/body fragment occurs. Outgoing wire
frames are built one at a time, not duplicated into a second whole batch.
Framing scratch including transient copies is bounded by two record-sized
allocations per direction (maximum body 0x2c00). Python object/container
overhead and stdlib/OpenSSL/kernel buffers are outside these application-byte
counts; this is not a whole-process RSS limit.

A slow output consumer cannot stall SSL because there is no in-loop consumer:
results arrive only after exchange completion. If incremental delivery or
unbounded-duration input is required, this API is intentionally insufficient.

## Completion and failure

The first of these conditions ends the exchange:

- A complete plain `notification` or `stop_response` record (status retained,
  not interpreted as success).
- Clean TLS EOF between records (`eof`), or clean TLS EOF mid-record
  (`truncated`). Abrupt TLS EOF is a transport `failed` outcome.
- Inbound record/byte budget exhaustion (`receive_limit`).
- Absolute deadline (`timeout`) or cooperative `cancelled`.
- Parser, transport or unexpected ordinary exception (`failed`).

Completing the outgoing batch alone **does not end reception**. Conversely, a
receive limit or terminal may stop before all outgoing bodies have been sent.
Check counters; never interpret the outcome as successful bidirectional delivery.

`sent_bytes` counts only successful SSL.send returns, not uncertain network
effects; `sent_records` counts complete locally written frames.
`received_bytes` includes partial or malformed input. `outbound_intact=False`
means a write was attempted without completing that frame, including a
pending SSL WANT. Even an intact outcome is not resumable.

Once admitted, cleanup always attempts local release, with no TLS unwrap,
network grace or retry. No START or **STOP is constructed or appended**, even
on normal completion. A STOP-shaped incoming record is unsolicited and
uncorrelated; the outcome cannot prove peer receipt, audio drain, audible
playback, camera state or resource release. A joined graceful STOP lifecycle
remains separate future work.

`local_closed=False` records cleanup uncertainty. A cleanup failure preserves
the primary `failed`, `cancelled` or `timeout` reason; otherwise the reason
becomes `close_failed` and any terminal record remains in the bounded result.
Unexpected `BaseException` (for example KeyboardInterrupt) propagates after
cleanup; cleanup failure does not mask that primary exception. Invalid
arguments, pre-admission deadline/cancellation or owner-admission errors raise
rather than becoming outcomes, and leave the existing adapter with its caller.

Outcome reasons use fixed strings; records/bodies are excluded from repr.
Callers deliberately receive opaque media bytes in `records`, so results
themselves are not safe to indiscriminately log or publish.

## Offline evidence

`tests/streaming/test_tts_duplex.py` covers:

- A silent-until-upload peer and simultaneous bidirectional TCP backpressure.
- Fragmented/interleaved input and SSL-buffered data before selector waits.
- Exact-buffer SSL WANT retries, both readiness directions, short writes and
  uncertain partial-write failure without replay or STOP.
- Interruptible pre-admission validation (including empty batches), count/byte
  admission, oversized/invalid/wrapped/duplicate-START records,
  terminal status preservation and no read-ahead beyond budget.
- Clean TLS EOF versus Talk truncation versus abrupt TLS EOF.
- Cancellation/deadlines during silence and write backpressure; absolute
  deadlines despite continuous fragmented progress and post-call expiry.
- Concurrent adapter/second-pump rejection, argument errors leaving ownership
  intact, failed local release and BaseException cleanup.

The separate `test_tts_duplex_pipeline.py` joins synthetic independent G.711
streams with verified loopback TLS and a manually bounded START handoff.
Neither fixture demonstrates actual camera acceptance or physical audibility.

Focused validation, using the existing development environment:

```bash
.venv/bin/pytest tests/streaming/test_tts_duplex.py tests/streaming/test_tts_duplex_pipeline.py tests/streaming/test_tts_tls_io.py tests/streaming/test_tts_session.py tests/streaming/test_tts_demux.py
.venv/bin/ruff check pyezvizapi/streaming/cloud/_tts_duplex.py pyezvizapi/streaming/cloud/_tts_tls_io.py tests/streaming/test_tts_duplex.py
.venv/bin/ruff format --check pyezvizapi/streaming/cloud/_tts_duplex.py pyezvizapi/streaming/cloud/_tts_tls_io.py tests/streaming/test_tts_duplex.py
.venv/bin/mypy pyezvizapi/streaming/cloud/_tts_duplex.py pyezvizapi/streaming/cloud/_tts_tls_io.py tests/streaming/test_tts_duplex.py
```
