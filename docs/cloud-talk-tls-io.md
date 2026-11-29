# Private ordinary Talk TLS I/O

Development-only transport implementation, not a public/live Talk API or a
qualification of any camera. See [protection policy](cloud-talk-protection.md)
and [release gates](cloud-talk-release.md).

## Boundary

`pyezvizapi.streaming.cloud._tts_tls_io.adopt_verified_tts_tls` adopts one
**already-connected, plain TCP socket**, an exact ASCII TLS hostname, a finite
absolute `time.monotonic()` deadline, and a `threading.Event` cancellation
signal. It returns a `TtsTlsIO` only after the TLS handshake succeeds.

The factory creates its own stdlib `ssl.create_default_context()` using system
trust, requires certificate and hostname verification, and enforces TLS 1.2 or
newer. It accepts neither an SSL context nor a caller-asserted `verified=True`.
The hostname is passed unchanged to `server_hostname`; the adapter never
derives trust from a certificate-provided name. Tests replace context creation
with a synthetic-CA context, without disabling verification.

It does not resolve names, dial, validate relay address policy, check device
eligibility, fetch tokens, choose a command-protection profile, send Talk
messages, or enable a public route. The caller must authorize the destination
and establish TCP separately. The local tests establish loopback TCP only.

Verified TLS does **not** prove plain inner Talk is appropriate. The existing
`TtsSession` supports plain inner controls only; the native inner command
protection flag is independent of TLS being active. This adapter is generic
transport and remains unwired. Its synthetic integration test explicitly uses
plain test messages, not evidence that a selected live device accepts or safely
uses that profile.

## Ownership and failure

Ownership transfers at factory entry, including validation, handshake,
cancellation and timeout failures. On success the original TCP object is
detached by SSL wrapping. Never retain descriptor aliases, duplicate sockets,
makefiles, or another reader/writer. Previously wrapped sockets and non-TCP
sockets are rejected.

The adapter implements the existing `TtsSessionIO` methods:

- `recv(size, deadline, cancelled)`: positive bounded-size read, which may
  return a fragment. Clean TLS EOF returns empty bytes and closes locally;
  abrupt/truncated TLS EOF raises a sanitized error.
- `sendall(data, deadline, cancelled)`: complete bytes write using at most
  16 KiB per SSL send attempt. A short write advances only by its actual count;
  SSL WANT retries preserve the pending slice.
- `close(deadline)`: immediate local release, even for an expired deadline.
  No STOP construction, TLS unwrap, peer handshake, draining, or receive grace.

A nonwaiting ownership lock rejects overlapping/reentrant calls, including
close, without disturbing the current owner. This matches the session's own
single-owner cleanup discipline. It is **not concurrent duplex**. To stop an
active operation, set its cancellation event and let that owner unwind before
closing; do not close concurrently.

Any I/O exception, timeout, or cancellation invalidates and locally closes the
adapter. This includes errors after a possibly partial send or read, and
deadline/cancellation detected immediately after an SSL call. No retry, STOP,
or other application bytes may then be appended. Invalid argument types before
an operation and rejected overlapping operations do not disturb active I/O.

Local close disables inherited positive `SO_LINGER`, using the POSIX or Winsock
structure layout, and closes without TLS shutdown. A close failure is sticky:
later close calls report failure rather than letting `TtsSession` claim
`local_closed=True` after an unconfirmed cleanup. Normal close is idempotent.
Local release and completed sends prove neither peer receipt, remote release,
audio draining nor audible playback.

Transport errors use fixed messages without hostnames, certificate details,
OS exception text, credentials or media, with exception chaining suppressed.
This is not protection against a debugger inspecting locals or Python's
retained exception context.

## Deadlines and cancellation

The owned socket is nonblocking before SSL wrapping and handshake. SSL
operations run before readiness waits, so decrypted bytes already buffered in
OpenSSL are not delayed waiting for new network data. SSL WANT_READ and
WANT_WRITE select the required direction, including the opposite direction
from the application operation.

Selector waits use the smaller of the remaining absolute deadline and 50 ms.
Cancellation and deadline are checked before and after every SSL attempt and
readiness wait. The budget never resets for fragments, readiness notifications
or short writes. There are no background workers, hidden queues or thread
cancellation in the adapter.

These are cooperative bounds, not hard real-time guarantees: Python scheduling,
OS calls, OpenSSL processing and loading system trust cannot be forcibly
preempted. Deadline checks bracket context setup and TLS operations; no
application data is available through the adapter until verified setup
finishes. The polling interval bounds an individual readiness sleep, not
total scheduler latency.

## Offline validation

`tests/streaming/test_tts_tls_io.py` uses loopback TCP and ephemeral synthetic
CA/leaf certificates. It covers verified hostname/SNI, untrusted CA and wrong
hostname rejection, secure context policy, fragmented and SSL-buffered reads,
short/partial sends, real TCP backpressure, handshake/read/write cancellation
and timeout, both SSL readiness directions, post-call budget checks, absolute
fragment budgets, ownership rejection, expired-deadline close, TLS EOF versus
truncation, sticky cleanup failure, linger layouts, and the existing
single-owner session start/audio/stop sequence.

Run the focused checks from the repository's development environment:

```bash
python -m pytest tests/streaming/test_tts_tls_io.py tests/streaming/test_tts_session.py tests/streaming/test_tts_control.py
ruff check pyezvizapi/streaming/cloud/_tts_tls_io.py tests/streaming/test_tts_tls_io.py
ruff format --check pyezvizapi/streaming/cloud/_tts_tls_io.py tests/streaming/test_tts_tls_io.py
mypy pyezvizapi/streaming/cloud/_tts_tls_io.py tests/streaming/test_tts_tls_io.py
```

No external network, camera, account, token or live audio is used. Windows
linger packing is unit-tested; an actual Windows TLS runtime is not claimed.
