# Private finite paced Talk lifecycle

Development-only integration, not a public/live Talk API. It joins START,
finite paced G.711 duplex and STOP on one consuming verified TLS lease.
It does not dial, fetch tokens, abandon a `TtsSession`, enable a route, or
qualify a camera or inner security profile. The existing
[native lifecycle evidence](cloud-talk-lifecycle.md) is unchanged.
See also [duplex](cloud-talk-duplex.md), [TLS I/O](cloud-talk-tls-io.md),
[session](cloud-talk-session.md) and [release gates](cloud-talk-release.md).

## Private API

`pyezvizapi.streaming.cloud._tts_paced`:

```python
exchange_tts_paced(
    io: TtsTlsIO,
    url: str,
    outgoing_audio: tuple[bytes, ...],
    *,
    timestamp: int,
    uuid: str,
    audio_code: TtsAudioCode,
    mode: Literal["tls_plain"],  # required, never inferred from TLS
    limits: TtsDuplexLimits,
    deadline: float,            # finite absolute time.monotonic() deadline
    cancelled: Event,
    max_lateness: float = 0.01, # seconds; finite, >0 and <=1
) -> TtsPacedOutcome
```

Use the existing verified TLS adoption factory with an already connected TCP
socket. This function takes an **unstarted** adapter; do not start a separate
session or perform a START handoff first. Its nonwaiting consuming lease owns
all SSL calls from START through local close. Busy-owner rejection does not
disturb that owner. No descriptor aliases, external readers/writers or reused
sessions are permitted.

The caller explicitly declares ordinary G.711 enum 1 (mu-law) or 2 (A-law)
using `TtsAudioCode`. Only an immutable tuple of exact immutable 160-byte units
is accepted: one mono 8-kHz, 20-ms G.711 unit per outbound record. Grouped units,
AAC, Opus, unknown codecs, generators and mutable buffers are refused. G.711's
every-byte code space cannot prove how the caller actually encoded a unit:
the declaration, dimensions and accepted enum are checked, not provenance.
Encoding and independent decoding remain separate operations.

The immutable `TtsDuplexLimits` bounds the whole retained input/output batch:

- Outbound record and wire-byte limits include START, every audio frame and
  STOP, reserved before ownership transfer.
- Inbound limits include the one START response and all post-START records.
  `received_bytes` includes partial/malformed input.
- Outcome `records` excludes START and contains only complete post-START
  records. Its local ordinal starts at zero; it is not a wire sequence ID.
- START metadata has the existing 64-KiB cap (also constrained by the remaining
  receive budget). Post-START bodies retain the 0x2c00 demux cap. Headers are
  classified and budgeted before any body read; there is no read-ahead.
- Whole input/output retention is bounded; there is no delivery callback,
  worker, consumer queue or unbounded producer. Framing scratch is bounded by
  a START-sized receive record and a single outgoing frame plus transient
  copies. Object overhead and OpenSSL/kernel buffers are not RSS-bounded here.

Pre-admission argument, deadline, cancellation and owner errors raise without
consuming the adapter; the caller still owns cleanup. Validation checks the
same deadline/cancellation before scanning, through both bounded scans and
after constructing controls, even for an empty batch.

## START and failure policy

Only the first complete plain `(kind=2, selector=1, status=0)` response, after
the complete START write, is eligible. Reject redirects, notifications,
wrapped replies, empty/oversized bodies and unexpected shapes. The existing
strict metadata parser must produce exactly the caller's declared G.711 enum.
No inferred/default codec or protection downgrade exists.

`start_response_accepted` records the complete accepted wire shape before
metadata parsing; `codec_matched` separately records the successful match.
An invalid/truncated body never permits media. An accepted wire shape with
invalid metadata fails; a valid metadata enum mismatch returns
`codec_mismatch`. No error text, URL, body or raw exception is placed in repr.

**Every failure path performs local-close-only cleanup**, including accepted
START with invalid/mismatched codec. This deliberately differs from the older
synchronous session's best-effort cleanup STOP. It avoids appending controls
after cancellation, failed parsing, uncertain writes or terminal records.
An accepted remote call may therefore be left to peer-side timeout; local close
does not establish remote resource release. There is no retry or reconnect.

The existing post-START demux policy applies unchanged: unknown/wrapped or
duplicate START records fail closed, plain notification/STOP is terminal,
microphone replies remain unsolicited, and audio selector/status remain opaque.
Inbound G.711 body fragmentation is retained, not silently padded or truncated
into units. A caller that needs exact inbound unit boundaries must finish the
separate bounded media assembler; returned records alone do not prove them.

## Monotonic pacing and duplex progress

The anchor is recorded after complete accepted START metadata validation.
For unit index `n`, its nominal target is `anchor + n * (160 / 8000)`.
Before a new unit is written, also require a full unit duration after the
**previous completed local write**. STOP obeys the same final-unit duration
guard. An empty batch permits STOP immediately after valid negotiation.

The extra guard prevents catch-up bursts even for tolerated lateness.
The original anchor and nominal targets never change: accumulated lateness,
including write time, is compared against the explicit `max_lateness`.
Exceeding that tolerance yields `pacing_late` and local close without STOP.
There is no silent rebase, unit drop or replay. The default is deliberately
strict (10 ms); caller-selected tolerance may be larger but is always finite
and at most one second. Long batches may fail from accumulated scheduling
overhead even where an individual delay was small; this is intentional.

Readiness sleeps consider the next send target as well as the existing 50-ms
poll bound and absolute deadline. While waiting for a target, receives keep
progressing, including buffered SSL plaintext and terminal records. No
blocking sleep or synchronous receive-all/send-all phase is introduced.

The implementation reuses the existing duplex pump's one-read/one-write
iteration, incremental bounded assembly, exact-buffer SSL WANT retries and
short-write accounting. Three private scheduler/frame methods were factored
out; the unpaced finite-batch behavior is unchanged. No arbitrary callback,
generator or worker runs in the pump. SSL calls remain serialized on one
thread, including WANT_READ/WANT_WRITE cross-direction readiness.

Deadline/cancellation checks bracket validation, I/O and selector waits;
progress never resets the deadline. Pacing checks additionally bracket media
and STOP writes. Counts retain a successful local write even if the
post-call timing check fails. Cooperative Python/OS/OpenSSL execution is not
hard real-time: a call cannot be forcibly interrupted. A readiness wait for a
blocked partial write may last up to the poll bound before observing lateness.
No further write occurs after that failure. Close is immediate local release,
not TLS unwrap or network drain.

## Local outcome and completion

`TtsPacedOutcome` extends `TtsDuplexOutcome` with:

- `start_write_completed`, `start_response_accepted`, `codec_matched`;
- `sent_audio_records`, `sent_audio_bytes` (only complete audio payloads);
- `stop_attempted`, `stop_write_completed`.

Inherited `sent_records`/`sent_bytes` include controls; bytes count successful
SSL returns and include partial writes. `outbound_intact=False` means an
attempted frame did not finish, including pending WANT. Even an intact outcome
is not resumable.

STOP is written only after every admitted audio unit and its final duration,
with no observed terminal/error, intact output, and unexpired deadline and
cancellation state. It is never sent as failure cleanup. After the STOP write,
receive until a terminal record, EOF, receive budget, cancellation or the same
absolute deadline. Thus a missing STOP-shaped reply can produce `timeout`
with `stop_write_completed=True`; it is not an absent write or an ACK failure.

Reasons include `stop_response`, `notification`, `eof`, `truncated`,
`receive_limit`, `codec_mismatch`, `pacing_late`, `timeout`,
`cancelled`, `failed` and `close_failed`. A failed local release is reported
as `local_closed=False`; it does not replace a primary failure, timeout,
cancellation, codec mismatch or pacing failure. Unexpected BaseException
propagates after lease cleanup.

A STOP-shaped record, whether before or after STOP writing, is **uncorrelated**.
Its uninterpreted status is retained. Neither this record, local closure,
completed byte counts nor nominal elapsed audio duration proves peer receipt,
camera resource release, decoded playback, physical audibility or audio drain.

## Offline validation

`tests/streaming/test_tts_paced.py` uses deterministic clocks and synthetic
nonblocking SSL schedules to cover exact nominal targets, minimum spacing on
tolerated lateness, fail-closed cumulative delay, final-duration STOP, reads and
early terminals during pacing, fragmented START/audio, strict codec matching,
invalid/duplicate/wrapped records, both-direction WANT and identical buffers,
partial failure at START/audio/STOP, shared lifetime budgets, phase-specific
deadline/cancellation, pre-admission interruption, cleanup and owner rejection.

`tests/streaming/test_tts_paced_pipeline.py` joins real G.711 encoding,
synthetic loopback TLS, strict START, paced independent send/receive, decoding
and STOP/local close for both G.711 formats. Five distinct outbound and seven
independent inbound units detect reordering/replay; mutation tests replay the
first outbound unit and verify that the content assertion fails. Delayed START
checks that media uses a fresh anchor; observed wire times enforce lower bounds
for audio and final-duration STOP. The loopback test permits a larger finite
lateness tolerance for loaded CI; deterministic tests enforce the strict
default and accumulated-lateness failure. Mismatched codec and cancellation
regressions verify local closure without STOP. The cancellation test uses a
bounded test-only rendezvous after the first completed write and includes a
deliberately delayed peer; it does not assert a wall-clock cancellation bound.
No camera, account, external
network, credentials or physical playback is involved in this work.

```bash
.venv/bin/pytest tests/streaming/test_tts_paced.py tests/streaming/test_tts_paced_pipeline.py tests/streaming/test_tts_duplex.py tests/streaming/test_tts_duplex_pipeline.py tests/streaming/test_tts_tls_io.py tests/streaming/test_tts_session.py tests/streaming/test_tts_demux.py
.venv/bin/ruff check pyezvizapi/streaming/cloud/_tts_paced.py pyezvizapi/streaming/cloud/_tts_duplex.py tests/streaming/test_tts_paced.py
.venv/bin/ruff format --check pyezvizapi/streaming/cloud/_tts_paced.py pyezvizapi/streaming/cloud/_tts_duplex.py tests/streaming/test_tts_paced.py
.venv/bin/mypy pyezvizapi/streaming/cloud/_tts_paced.py pyezvizapi/streaming/cloud/_tts_duplex.py tests/streaming/test_tts_paced.py
```

Public interface, route/account/token/session binding, inner profile
qualification, streaming production/consumption, other codec delay semantics,
cross-platform timing and eligible-hardware protection/playback/release tests
remain outside this finite offline increment.
