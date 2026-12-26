# Receive a bounded native recording

This experimental **Linux, trusted-LAN-only** API receives one camera's native
recording parts. It is separate from [local motion clips](motion-clips.md),
[alarm JPEG reception](selfhosted.md#receiving-original-alarm-pictures) and
[offline H.264 or HEVC conversion with optional AAC](native-recording.md).

For **automatic capture and conversion**, see [native motion recording](native-motion.md).
This page describes manual operation (`motion=None`). Only the explicit
`NativeMotionConfig` option enables automatic admission, rearming and MP4 retention.

`NativeRecordingServer` is an opt-in `SelfHostedServer` subclass. By default it does not
change DNS, routes, firewall rules, cloud accounts or subscriptions; discover
credentials; reboot a camera; enable recording; or decode media. Starting it
does not admit uploads. Existing server defaults and presets are unchanged.

## Before starting

- Use an already-provisioned device you own or are authorized to administer,
  a private network isolated from untrusted clients, and a pinned camera IP.
  Supply the serial and label verification code privately at runtime.
- Provide a dedicated HTTPS origin reachable by that camera, a specific LAN
  listen address and a server `SSLContext` with a certificate and explicit
  minimum TLS 1.2. Routing and certificate installation are the operator's
  responsibility. No public-internet, wildcard or plaintext HTTP listener is
  offered. A reverse proxy is **not** supported by this receiver: the actual
  TCP peer must match the configured camera address.
- Supply an existing absolute, owner-only directory (`0700`) on a filesystem
  supporting exclusive private files, rename and directory sync. Avoid
  shared/untrusted ancestors, network mounts and concurrent filesystem edits.
  Protect storage, swap and crash dumps. Encrypted native parts remain private
  recordings; a header flag is not a guarantee of confidentiality.
- Grant `RECEIVE_NATIVE_RECORDINGS` explicitly on a camera `DevicePolicy`.
  This grants reception only, not any camera command.
- For a C1C using EZIoT renewal, separately set `c1c_ecdh=True`. Other devices
  retain classic authentication unless explicitly configured otherwise.

## One explicit receive window

The following function is called only when the operator wants a capture.
All connection settings, secrets and paths are supplied by the application.
The application sets `finish_signal` when it wants to close the set, preferably
after observing at least two confirmed parts in `native_upload_status()`.
No movement cue or recording command is issued by this example.

```python
import asyncio
from pathlib import Path
import ssl

from pyezvizapi.selfhosted import (
    DeviceCapability,
    DeviceCategory,
    DevicePolicy,
    NativeRecordingServer,
)


async def receive_one(
    *, serial: str, verification_code: str, listen_address: str,
    camera_address: str, origin: str, tls: ssl.SSLContext,
    parent: Path, finish_signal: asyncio.Event,
) -> Path:
    ready = asyncio.Event()

    def connected(_serial: str, active: bool) -> None:
        ready.set() if active else ready.clear()

    # The caller loads its own certificate/key into tls before calling.
    # Set this explicitly; system OpenSSL defaults vary.
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    server = NativeRecordingServer(
        serial, verification_code,
        host=listen_address, peer_address=camera_address,
        upload_origin=origin, ssl_context=tls, http_port=443,
        policy=DevicePolicy(
            DeviceCategory.CAMERA,
            {DeviceCapability.RECEIVE_NATIVE_RECORDINGS},
        ),
        c1c_ecdh=True,
        on_connection=connected,
    )
    try:
        await server.start()
        await asyncio.wait_for(ready.wait(), timeout=30)
        server.open_native_recording(parent)
        await asyncio.wait_for(finish_signal.wait(), timeout=50)
        closed_set = await server.finish_native_recording(retain=True)
        if closed_set is None:
            raise RuntimeError("No retained recording")
        return closed_set
    finally:
        await server.stop()
```

The optional `max_set_bytes` keyword on `NativeRecordingServer` limits the
combined size of the native objects in **each** manual or automatic window.
The default is **64 MiB** (67,108,864 bytes). Supply a positive integer up to
80 MiB; for the previous budget use `max_set_bytes=16 * 1024**2`.
This includes each inline header, not multipart framing or the manifest.
Committed objects and concurrent writes share the same budget. Neither the
camera nor the manifest can increase it.

Set `max_part_bytes` separately if a camera needs larger individual objects
(default **4 MiB**, positive integer up to 16 MiB, including the inline header).
For example, use `max_part_bytes=10 * 1024**2` for a camera sending 9 MiB parts.
This does not raise the set budget, grant more slots or extend any deadline.
Each admitted request can buffer a form of up to this limit plus 8 KiB,
in addition to working copies, staged files and conversion memory. Budget
for concurrent requests across cameras. Use the same limits when opening a
retained set with the [offline worker](native-recording.md#receiver-handoff).

Port 443 may require an operator-managed service permission. Do not run the
whole application as root just to bind it. An explicitly configured alternate
port must also appear in the origin and be supported by the camera.

`open_native_recording()` binds its single-use window to the **current
authenticated DAS connection**. Replacing or losing that connection, removing
the device, stopping the server or reaching the 60-second deadline closes
admission and discards pending parts. In manual mode there is no automatic rearming.
A subsequent window requires another explicit call.

`finish_native_recording()` discards by default. With `retain=True`, called
before expiry, it validates and returns a new private `capture-…` directory.
It never replaces an existing destination, prunes earlier sets or writes an
MP4. Invalid/unconfirmed sets raise `ValueError`; filesystem failures raise
`OSError`. Once closing starts, cancellation waits for retention/discard to
finish rather than interrupting cleanup; a retention already in progress may
complete despite caller cancellation. Crash cleanup is the owner's responsibility.
Unexpected files or filesystem tampering can prevent cleanup: investigate
privately rather than deleting unrelated files or retrying a camera command.

`NativeUploadStatus` contains only active state, received bytes, uploaded parts,
confirmed parts and refused-request counts. Counters describe the current
window, not historical captures or decoded media. The inherited server's logs
can still contain caller-supplied device identifiers: redact them before
sharing. Never attach runtime credentials, tickets, manifests or footage to
public issues.

## Diagnosing failed recordings

Call `server.native_failure_counts()` on the server loop for a **copy** of
nonzero counts since construction. Compare snapshots before and after a
capture. Unlike `native_upload_status()`, these counts survive a window
closing, automatic rearming, disconnect and server stop. Each saturates at
2,147,483,647. Keys are fixed; no request values, exceptions, paths or media
are included. No new logging or remote reporting is enabled.

| Counter | Operation that failed |
| --- | --- |
| `query`, `repeat_grant` | Destination request or reply; the latter identifies a recent request repeated under another sequence in automatic mode. |
| `confirmation` | Authenticated part report. |
| `http` | Window access, HTTP framing, header or request deadline before ticket processing. |
| `ticket`, `reused_ticket` | Ticket field or lookup; the latter is a known busy, pending or confirmed ticket. |
| `upload` | Body transfer, object validation or storage after the initial ticket lookup. |
| `continuity`, `seal` | First slot or consecutive labels, versus other set validation (including integrity and expiry). |
| `manifest`, `timeline` | Reopening the sealed parts, versus parsing the packet layout and clocks. |
| `decrypt`, `remux`, `decode` | Media transform, exact PES access-unit copy, or decoded source/output and timing verification. |
| `incomplete`, `stopped` | An incomplete automatic set, or automatic admission halted on an internal or storage error. |

These are not counts of lost clips. A single failed upload can also make a
set incomplete. Traffic dropped before peer admission and intentionally
discarded sets without required motion evidence are not counted. Media stages
apply to automatic conversion, not separate offline calls. An incorrect key
may only become apparent at remux or decode; no counter proves a key is wrong.

For a private, one-shot copy of automatic inputs, see
[diagnostic retention](native-motion.md#retain-one-input-set-for-diagnosis).
It is off by default. Manual retention still requires a contiguous set.

### Grant retries and HTTP failures

Read `server.native_request_counts()` or `hub.native_request_counts(serial)`
on the server loop. Compare snapshots for one camera. The returned dictionary
is a copy of nonzero counts since construction, including after a window
closes or the camera reconnects. Each counter saturates at 2,147,483,647.
No headers, identifiers, fingerprints, tickets or media are returned.

- `grant_new`: accepted a new destination request. `grant_replay`: accepted
  the same request with the same sequence in this window and reused its
  original answer. Neither proves delivery or creates a confirmed upload.
- In automatic mode, `repeat_current` and `repeat_previous` split the existing
  `repeat_grant` failures. The request matched a grant in the current window
  under another sequence, or a recent grant in a previous window on this
  connection, respectively. Neither refusal extends the recording window
  or by itself invalidates an unused ticket.
- The following codes split the existing `http` failures **before ticket
  processing**. Failures after that still use `ticket`, `reused_ticket` and
  `upload` in `native_failure_counts()`.

| Code | Check |
| --- | --- |
| `http_window` | No usable authenticated upload window when the request started. |
| `http_empty`, `http_partial` | EOF before any first-request bytes, or during an unfinished header. A clean close between keep-alive requests is not a failure. |
| `http_timeout`, `http_read` | Deadline while waiting for the header, or another header read error. |
| `http_header_limit`, `http_request` | Header too large, or an unsupported request line. |
| `http_header`, `http_host` | Malformed or repeated header, or a missing or mismatched Host. |
| `http_unsupported` | A disallowed request header was present. |
| `http_multipart`, `http_size` | Invalid multipart type, boundary or length syntax, or a length outside the permitted form bounds. |

These are independent observations. For example, one confirmed part followed
by a repeated grant and a connection closed without a request can still
produce a verified clip if a second consecutive part is uploaded and confirmed
in time. Equal retry and HTTP counts cannot pair those events, identify lost
parts or explain why a camera stopped sending them.

For the two `http_size` checks, read `server.native_http_size_counts()` or
`hub.native_http_size_counts(serial)`. This is a copy of cumulative, nonzero
counts with the same saturation limit. `too_large` means the declared length
exceeded the **whole form** limit; `too_short` means it could not accommodate
the ticket field plus more data. Neither measures the video object. Invalid
length syntax remains `http_multipart`. These are not additional failures.

To see **how far above the form limit** a declared length was, read
`server.native_http_oversize_counts()` or
`hub.native_http_oversize_counts(serial)`. These cumulative, saturating counts
subdivide `too_large`; do **not** add them to the HTTP total. Each key is a
range of **excess bytes above the part limit + 8 KiB**, with the upper endpoint included:
`up_to_8_kib`, `over_8_to_64_kib`, `over_64_to_256_kib`,
`over_256_kib_to_1_mib` or `over_1_mib`. The body has not been read and no
ticket has been identified. This does not measure the actual video size or
associate the request with a particular part.

A pre-ticket refusal does not consume a ticket or restart quiet time. A
still-valid ticket can be retried with a compliant form. Without a retry,
an already confirmed sequence can finish on idle, so a playable clip is not
evidence that every intended part arrived. In contrast, a form that passes
the length check but exceeds the object limit fails **after admission**
at `multipart` and aborts the automatic set. Neither limit is extended.

### HTTP window refusals

For each `http_window`, the receiver records its state **before reading
the header**. Read `server.native_window_refusal_counts()` or
`hub.native_window_refusal_counts(serial)` on the server loop. The result is
a copy of nonzero counts since construction, not additional failures. Each
count saturates independently at 2,147,483,647.

| Code | State at the failed window check, in priority order |
| --- | --- |
| `no_link` | No connected, authenticated camera link, even if cleanup is pending. |
| `inactive` | A window was attached but failed validation, for example after expiry. |
| `finalizing` | No attached window; the previous set was still closing. This includes discard, waiting for a conversion slot and conversion itself. |
| `no_window` | The camera was connected with no attached window or pending cleanup. |

For example, a camera can hit `finalizing` even while
`hub.recording_available(serial)` is true. The recorder is running but cannot
admit another set yet. A later `no_window` can occur before the first grant
or between sets. Neither code proves the camera sent a grant request, or
that one was withheld. Compare grant decisions and clip outcomes separately.
An empty first connection **after** the window check passes can instead
produce `http_empty` without any change of window.

### HTTP header timeouts

To investigate `http_timeout`, compare snapshots of
`server.native_header_timeout_counts()` or
`hub.native_header_timeout_counts(serial)` on the server loop. The method
returns a copy of nonzero per-camera counts since construction. Each count
saturates independently at 2,147,483,647. These are **details of existing
timeouts**, not additional failures.

| Code | What the receiver observed at the deadline |
| --- | --- |
| `first_empty` | No bytes buffered for the first request on this HTTPS connection. |
| `first_buffered` | Bytes pending while waiting for the first header. |
| `reuse_empty` | The server sent HTTP 200 on this connection and no bytes were buffered for the next request. |
| `reuse_buffered` | Bytes pending for another header after HTTP 200 on this connection. |
| `unknown` | The reader state could not be classified safely. |

For example, `reuse_empty` is consistent with an idle keep-alive connection.
The same timeout can occur between two successful parts, after the last
confirmed part, or while a confirmation is missing. Do not subtract it
from a zero-error check or count it as a lost clip. Check uploaded and
confirmed parts while the window is active and use the final clip or error
callback for the automatic capture outcome. Buffered bytes do not establish
that a valid upload was in progress. The receiver checks only whether the
standard asyncio reader's buffer is empty when the read times out; it does
not read ahead or retain header contents for diagnostics. Unsupported reader
layouts report `unknown`. Deadlines and HTTP 400 handling do not change.
A clean close between requests and a timeout during ticket processing are
not header timeouts.

### Failures after ticket admission

Read `server.native_upload_failure_counts()` or
`hub.native_upload_failure_counts(serial)` on the server loop after the
request handler settles. An automatic `incomplete` callback can run **before**
the corresponding `upload` failure is counted. Each snapshot is a copy of
nonzero totals since construction, capped independently at 2,147,483,647.
These are details of `upload`, not extra errors. They do not include initial
ticket refusals or `reused_ticket`.

| Code | Observation |
| --- | --- |
| `body_idle` | The six-second idle timer expired waiting for more body bytes. |
| `body_eof` | The stream ended before the declared body size was reached. |
| `body_read` | The body read otherwise failed. |
| `request_timeout`, `window_timeout` | The outer timer expired. It was bounded by the request limit or by the remaining window or ticket lifetime, respectively. |
| `window_changed` | The active window or connection check failed, including possible expiry. |
| `multipart`, `ticket_recheck` | The completed form or its second ticket lookup failed. |
| `metadata`, `inline_header`, `set_limit` | Part metadata, the inline video header or the total recording size check failed. |
| `storage` | The part could not be staged in private storage. |

These codes describe the failed operation, not the cause on the camera.
For example, a camera can request space before a matching motion or person
event. In motion-triggered mode, an unmatched set that simply ages out
does not count as an upload failure. Conversely, an admitted part can fail
even without an event. A confirmed earlier part does not make the remaining
prefix publishable. Check event selection, part confirmations and upload
errors separately; none establishes what triggered the camera.

### Automatic set failures

Read `server.native_set_failure()` or `hub.native_set_failure(serial)` on the
server loop **inside the automatic recorder's error callback**. The immutable
`NativeSetFailure` is local to that camera. A new clip or unrelated automatic
error clears it. A disconnect alone does not. Manual windows return `None`.
Reading the detail neither retains media nor changes the callback reason,
failure totals or [closing rules](native-motion.md).

For an `incomplete` callback the snapshot precedes closing the upload sockets:

- `insufficient_parts`: the capture closed without the two required uploads.
- `confirmation_expired`: under `on_idle`, an uploaded part still lacked its
  exact confirmation at ticket expiry. No confirmed prefix is published.
- `drain_expired`: the bounded policy ran at or beyond the end of the four-second
  drain. Check the snapshot for outstanding work. A delayed timer can also
  reach this boundary with nothing pending.
- `upload_failed`: an admitted upload aborted the still-attached set. This
  includes cancellation; it does not identify who interrupted the transfer.

`granted_parts` counts distinct assigned video slots, not grant messages.
Compare `uploaded_parts` with `confirmed_parts` for outstanding receipts.
`incoming` counts admitted requests still in progress, including the failing
one. `reserved_bytes` counts bytes reserved for staging, not bytes on the wire.
A later socket error cannot change a snapshot already taken at expiry. Read
[upload counters](#failures-after-ticket-admission) after the handlers settle.
A read error by itself does not tell you which happened first.

For a `rejected` callback at `continuity`, the first failed check is reported
in slot order. `part` is one-based among **received** parts, not an absolute
index or an arrival position. It is `None` for an incomplete set.

| Code | Meaning of `part` |
| --- | --- |
| `first_slot` | The first received part is not the first assigned slot. |
| `slot_gap` | This part skips at least one slot after its predecessor. |
| `packet_gap` | Rolling only: packet timestamps reset, repeat or step by at least one second across this boundary, or the AAC profile changes. |
| `start_label` | This noninitial part does not start on the slot boundary. |
| `end_label` | This part does not end one second before the next part starts. |

No missing slot is filled or skipped. A discontinuous set is never decoded
as one recording, even if every received part has a matching confirmation.

With [`save_before_gap`](native-motion.md#saving-footage-before-a-gap)
(default off), a single forward jump at `start_label` or `packet_gap` can
leave an independently verified prefix. The `rejected` callback follows any
`gap_prefix` clip. Read the original failure here: counts and positions
include the discarded suffix and exclude any earlier rolling segments.
If the prefix itself fails media verification, there is no new clip; the
same single rejection reports the original gap and the media-stage detail
when available. Both `continuity` and that media stage count once. The
optional boundary measurement below does not enable prefix publication.

#### Distinguishing label offsets from packet timing

For a metadata-only investigation set `observe_boundaries=True` on the
camera's `NativeMotionConfig` (SDK, default off). For a `start_label` or
`end_label` failure, read `failure.boundary` inside the error callback. This
optional `NativeLabelBoundary` describes the same adjacent pair, in slot
order. It is `None` for other failures or when disabled.

- `previous_end_early_seconds` and `start_late_seconds` are deviations from
  the two inclusive five-second slot labels (0 through 4 each). The first
  failed check still determines `code` and `part`.
- `video_step` and `audio_step` each classify the difference from the last
  timed packet on the left to the first on the right: `nonpositive`,
  `under_250_ms`, `250_ms_to_under_1_s` or `at_least_1_s`. These are not
  missing-frame counts. A short step cannot prove seamless playback, and
  a clock reset or wrap can give a nonpositive step. Absent audio has no
  step; if the measurement cannot be made, both steps are `None`.

The recorder checks only the two confirmed objects at the rejected join
(within the part limit) on its sealing worker. It checks file integrity and
parses packet headers under a shared packet budget. It does not decrypt,
decode, repair timestamps, publish a clip, or save media for this check.
No absolute timestamps, packet bytes or identities are returned.
[Raw diagnostic retention](native-motion.md#retain-one-input-set-for-diagnosis)
remains a separate opt-in.

### Locating a timeline rejection

Inside the automatic recorder's `on_error` callback, read
`server.native_timeline_failure()` or, with a hub,
`hub.native_timeline_failure(serial)` for the camera that failed.
The callback reason stays `"rejected"`; the `timeline` counter still counts
the set once. This read does not start logging, retain inputs or retry the clip.

A `NativeTimelineFailure` describes the **first failed check** in the sealed
input, before media conversion. `part` is one-based in recording order;
`packet` is one-based within that part and includes pack and system headers.
`track` is `"audio"` or `"video"` when known. Positions or tracks that do
not apply are `None`. No timestamps, identifiers or packet contents are included.

| `code` | Check |
| --- | --- |
| `part_boundary` | First part did not start with a pack, or a later part did not start on a supported boundary. |
| `packet_framing`, `pes_payload` | Packet boundary could not be parsed, or the PES payload was invalid or empty. |
| `extra_track`, `missing_track` | Additional stream, or a part missing a required timed track. For a missing track, `track` names the absent one, or is `None` if both are absent. |
| `aac_short`, `adts_header`, `adts_length` | Short audio frame, unsupported header, or declared length different from the payload size. |
| `invalid_pts`, `duplicate_pts`, `backward_pts` | Missing or invalid presentation timestamp, or a timestamp equal to or earlier than the preceding one on that track. |
| `audio_profile` | Conflicting audio format in IMKH, program map or ADTS; changed profile or unexpected audio in a video-only clip. |
| `video_codec` | Program stream map conflicts with the declared video codec, or the first H.264 picture lacks its required parameter header. |
| `video_continuation` | Untimed fragment with no preceding timed picture in this part. |
| `packet_limit`, `timestamp_limit`, `span_limit` | Packet budget, per-track timestamp budget, or total media span exceeded. |

The read returns an immutable snapshot for the last automatic clip or error
on **that camera**, not a history or a connection status. It returns `None`
before the first result, after a successful clip, or for an error without a
classified timeline failure. A disconnect alone does not clear the result.
Read it in the callback to associate it with a particular recording.

### Locating a conversion rejection

When an automatic recording is rejected at `remux` or `decode`, read
`server.native_conversion_failure()` or `hub.native_conversion_failure(serial)`
inside that camera's `on_error` callback. The immutable `NativeConversionFailure`
has the original counter name in `stage` and a fixed `code`. The callback
reason is still `"rejected"`. This does not log media or exception text,
retain inputs, or change what the recorder accepts.

| `code` | Check |
| --- | --- |
| `source_layout` | Preparing the joined stream before opening it. |
| `source_open`, `source_close` | Opening the source reader or closing it after its header checks passed. |
| `source_tracks` | Checking for one video track and exactly the declared audio track, if any. No extra streams. |
| `source_codec` | Checking the codec named by `track`: declared H.264 or HEVC for video, AAC for audio. |
| `source_picture_parse` | Creating or running the first-picture parser failed. |
| `source_picture_packets` | The parser did not return one packet or one packet followed by a single supported access unit delimiter on flush. |
| `source_picture_parameters` | No size. A slice header was visible without all required parameter types before it. |
| `source_picture_slice` | No size. All parameter types were visible, but no slice header was found. |
| `source_picture_unresolved` | No size despite seeing all parameter types before a slice header. |
| `source_size_unavailable` | Missing source dimension without a more specific first-picture diagnosis. |
| `source_geometry` | Invalid picture dimensions or a known axis disagrees with the recovered size. |
| `source_size_limit` | The source size exceeds the [per-picture allocation limits](native-recording.md). |
| `source_probe` | The initial probe failed without a more specific location. |
| `source_decode` | Starting source decoding without a more specific checkpoint. |
| `source_decode_setup` | Creating or configuring the track decoder. |
| `source_decode_unit` | Assembling the next source access unit or preparing its packet. |
| `source_decode_packet` | Decoding a source packet. |
| `source_decode_flush` | Draining buffered frames after the last source packet. |
| `source_clock` | Checking source timing and the initial keyframe. |
| `frame_timing`, `audio_format`, `video_format` | Missing time or corrupt frame, or an unsupported decoded format or frame count. |
| `pixel_work_limit` | The next frame would exceed the [decoded video budget](native-recording.md). |
| `mp4_write`, `mp4_size`, `mp4_index` | Writing MP4 packets, checking output size, or reading the front index. |
| `mp4_decode`, `mp4_media`, `mp4_clock` | Decoding the MP4, matching media to the source, or comparing track clocks. |

The probe reports the check in progress, not the underlying cause.
The `source_picture_*` checks apply only when the initial probe lacks a
dimension. They use the **first** timed video unit and its untimed
continuations. Parameter types are SPS and PPS for H.264, plus VPS for
HEVC. Seeing these NAL types does not prove the headers or slices were
valid. No later keyframe is used. Older `source_size_unavailable` results
cannot distinguish these cases retroactively.
Earlier versions used `source_geometry` for both missing dimensions and
pictures outside the old bounds; that code alone cannot distinguish them.
Codec names and unverified dimensions are not returned.
The same header checks during packet copy or output verification retain
`mp4_write` or `mp4_decode`, not an initial probe code.

A frame check can fail while preparing the source (`remux`) or independently
decoding the MP4 (`decode`). `track` names the affected track when known.
`accepted_frames` counts output frames already accepted on that track.
For example, `source_decode_packet`, `video`, `7` means the decoder failed
after seven accepted video frames. It does not identify the input packet:
a decoder can buffer packets before emitting any frames. Zero means no
frames were accepted yet; `None` means no count is available. Older
`source_decode` results cannot distinguish these steps retroactively.

Only a pixel-work rejection includes `video_size` (width, height).
Other details are `None`. For example, `pixel_work_limit`, `900` and
`(3840, 2160)` mean that the **901st** 4K frame exceeded the budget.
The `remux` counter alone cannot establish that cause or implicate the writer.

As with timeline failures, this is the last clip or error outcome per camera,
not a history. A disconnect alone preserves it. A successful clip or an
unrelated error clears it. The read returns `None` before the first outcome
and when there is no conversion detail. A timeline rejection is reported by
`native_timeline_failure` instead. Neither read authenticates a media key.

## Admission and retention contract

- Accept only the enrolled camera's authenticated `3000/20751` requests and
  exact `3000/20753` confirmations with the supported envelope and channel 1.
  Grant replies retain the camera's compressed/base64 `3000/20752` format.
- Support either the original ten-field destination query or the observed
  H80x twelve-field variant with both `requestMode` and `feature` present as
  integer zero. Partial extensions, booleans, nonzero values and unknown fields
  are refused. These fields are not recording-state or motion indicators.
  The same identity, time, envelope, profile, replay and resource limits apply.
  A window cannot switch between the two query profiles. Extended grants require
  confirmations with integer `requestMode: 0`; legacy grants reject that field.
  The existing optional string `seclabels` remains supported. Partial, nonzero,
  Boolean and unrelated report extensions are refused before exact receipt
  matching. HTTP success still cannot replace a matching confirmation.
- Manual and bounded automatic windows expire after 60 seconds. The
  [continuous recorder](native-motion.md) with `finish_policy="on_idle"`
  instead limits each new destination to 60 seconds from issue, including
  staging and confirmation. Overlapping grants never extend a ticket. A reply
  cannot be replayed after any of its video destinations expires.
- Each active window allows four live grants, seven video slots per grant,
  twenty video slots and the configured object and set limits (4 MiB and
  64 MiB by default). Replies stop at an hour boundary. The idle policy also shortens
  the last grant to fit the remaining slots; it never adds a 21st active slot.
  Without segmentation there are at most four grants per set. In
  [rolling mode](native-motion.md#rolling-recordings), fully confirmed grants
  and replies containing retired slots become non-replayable. Retiring a
  prefix frees its slots and bytes, not its tickets. Outstanding destinations
  retain their original expiry. The last 32 retired sequence numbers remain
  blocked, separately from the grant fingerprint history.
- Use opaque single-use tickets, fresh request times, a consistent profile,
  exact callback fields and explicit HTTP lengths. Reject ambiguous JSON,
  multipart fields, transfer encodings, authentication/cookie headers,
  unsupported paths and foreign peers. At most two HTTPS clients are served
  concurrently, with up to 24 requests per connection.
- Headers and the complete first ticket field share a six-second deadline.
  Only after a valid ticket lookup may a native body keep progressing for
  longer. Each read must return data within six seconds. The whole request,
  including admission, body validation and storage, has a 20-second limit
  or the remaining window or ticket time, whichever is shorter. Progress
  never renews a grant or extends a bounded window. This does not change JPEG deadlines.
- An identical request sequence can replay its still-live original reply. A different
  request under that sequence is refused. A new overlapping request can skip
  only its already-confirmed prefix; it cannot overwrite a pending, busy or
  confirmed object.
- HTTP 200 means an accepted part was flushed to a private file, **not** that
  it is a clip. Retention additionally requires exact independent DAS
  confirmation, consistent IMKH headers, consecutive assigned buckets, hashes
  and an exact file set. The required header URL is advertised for protocol
  compatibility; separate-header uploads are unsupported.
- The supported receive profile embeds the 40-byte IMKH v1.1 header in every
  five-second part. Inclusive whole-second labels allow a one-tick first or
  last part. The second relative offset is 1–5 seconds; the final label span
  is 0–4 seconds. Neither value defines decoded duration.
- A negative missing-event sentinel in multipart is normalized to `-1`;
  the confirmation must match that canonical value exactly. Zero is not
  silently treated as missing.
- Retention supports consistent H.264 or HEVC headers, not arbitrary formats.
  The separate converter checks **H.264 or HEVC with optional mono or stereo AAC-LC**.
  Retention alone does not prove that either track can be decoded.

Process a retained set **outside the receiver event loop**, using the
[offline worker](native-recording.md). First inspect it without a key, then
supply the recording-time media key privately if conversion is authorized.
No key is inferred from a label or saved beside the recording.

## Combined original pictures and native uploads

`NativeRecordingServer` also accepts `alarm_pictures` and an independent
`image_password`. Add `RECEIVE_ALARM_PICTURES` to the explicit native camera
policy and configure the existing `AlarmPictureListener`; its callback, event
selection, TLS/proxy rules and exact JPEG confirmation are unchanged. The two
upload paths share one authenticated device connection, not tickets, credentials
or permission grants. Closing or replacing the connection retires both paths.
Omitting these options preserves the native-only defaults.

See [combined configuration and example](native-motion.md#pictures-and-video-on-one-connection).
No recording enable, account operation or network configuration is implicit.

## Standalone C1C authentication adapter

For authentication without the upload listener, opt individual registered
devices into `SelfHostedServer(..., ecdh_devices=frozenset({serial}))`.
The default is empty; classic devices retain their original behavior.
The adapter implements EZIoT P-384 renewal of an existing 32-byte device
identity, not new-device enrollment. It validates the label-wrapped curve
point and fresh exchange proof before issuing a single-use DAS key. A first
successful renewal learns the existing ID; subsequent renewals must preserve
it. Session/master keys are not persisted by this adapter.

An opted-in device's empty MQTT client ID is accepted only with both the
registered serial and renewed ID inside the correctly encrypted Will on a
supported identity topic. Replayed CONNECTs and incorrect identities fail.
Classic devices do not receive this relaxation; opted-in devices do not
silently fall back to classic full authentication.

**Legacy protocol warning:** firmware requires a fixed GCM nonce, a very
low-iteration label KDF and an MD5-derived session master. These are
compatibility constraints, not modern cryptographic recommendations. ECDH
here does **not** make LBS/DAS TLS, prevent hostile-LAN attacks or qualify
internet exposure. The HTTPS media listener does not secure the separate
control/authentication connection. Keep the whole arrangement isolated and
operator-controlled. See [protocol security notes](codeql-triage.md#eziot-device-renewal).

## Evidence and limits

Repository tests use invented identities, generated ephemeral keys and
certificates, loopback-only clients and generated media. They cover
authentication, grants, HTTP refusals, replay, exact confirmation, expiry,
connection replacement, cancellation, private retention and inclusive labels.
The full generated HEVC/AAC flow runs over TLS 1.2 and 1.3 and verifies decoded
pictures and samples after offline conversion. No real capture or credentials
are included.

An attended C1C test of [revision 8741342](https://github.com/RenierM26/pyEzvizApi/pull/538)
authenticated, acknowledged one local all-day enable, matched a provisional
`picture_request`, and accepted and exactly confirmed two native parts. The
resulting 5.45-second, 1920×1080 HEVC/AAC clip passed independent strict audio/video
decoding. One reported 192 ms audio timing gap was preserved, not filled or hidden.
No independent ON report arrived. Normal service, DNS and routing were restored,
and both external recording flags were OFF in the return checks. Original and
clear media from that test were discarded. No fresh cloud-clip comparison was
performed. The private scoped routing/receiver arrangement is not shipped here.

The instrumented run also distinguished six TLS connections closed before any
HTTP-header bytes from malformed HTTP requests. Six new-sequence repeats of an
already granted set remained rejected. These observations do not identify the
cause of an earlier incomplete run with only broad counters, and no parsing,
replay, expiry, continuity or media-verification rule was relaxed.

A separate H80x control-only trial authenticated to the normal local SDK endpoint
and supplied a twelve-field `20751` query with `requestMode: 0` and `feature: 0`.
It opened no upload listeners and issued no upload grants. In a later bounded
trial, the query-extension candidate admitted three video parts (6,053,008 bytes).
All three camera confirmations included `requestMode: 0` and were rejected by
that candidate's older exact receipt shape, so no native set or playable clip was
verified. The camera also requested `SmartHumanDet` pictures with `feature: 0`;
no JPEG upload was accepted. Control logging hit its 128-record safety cap, so
that trace's tail is incomplete. Media was discarded and ordinary service restored.

The extended request/receipt pair is covered by generated HEVC/AAC uploads,
exact confirmations and playback over TLS 1.2 and 1.3. A later owner-approved
retained H80x trial exactly confirmed six parts (15,927,668 bytes). The
[packet-preserving offline reader](native-recording.md#evidence-and-camera-compatibility)
verified 449 video frames at 3840 × 2160 and 467 mono AAC frames with exact
content and relative timing. This does not change the discarded earlier result
or establish unattended capture or automatic person-to-clip matching.

The retained trial's picture upload was rejected at metadata binding before
decryption; that failed result remains preserved. A later picture-only window
accepted a full-profile H80x JPEG with HTTP 200 and captured a matching named
receipt instead of `4101`. [Person-picture support](selfhosted.md#person-detection)
replays the sealed pair and tests its callback path with generated peers. A
subsequent combined public-SDK test also delivered a confirmed 1280 × 720 person
JPEG through the actual hardware callback and the named receipt. That same
connection accepted and exactly confirmed four native video parts (10,880,572
bytes), but no verified clip callback completed. The private controller's
callback-only A/V export retained no video inputs from that run, so its video
result cannot be replayed offline. See the
[combined qualification](native-motion.md#pictures-and-video-on-one-connection).
A local enable acknowledgment alone does not prove recording state or a successful
upload, and confirmed parts alone do not prove a playable automatic recording.

In a later instrumented H80x run, one valid native part took 7.37 seconds
to transfer with no observed read gap over 60 ms. A six-second **total**
timeout can therefore lose valid footage. Replaying the four confirmed inputs
with fresh grants and comparable pacing reproduced the old second-part cutoff.
The bounded progress policy accepted all four, while stalls, trickles over
budget, expired windows and short bodies remain refusals. The separate
[short audio edit](native-recording.md#evidence-and-camera-compatibility)
also had to be resolved for playback. This does not explain every older HTTP
counter or establish unattended operation.

A separate instrumented H80x run confirmed six parts before the seventh
upload exceeded the former 16 MiB aggregate limit. The receiver discarded
the incomplete set. Offline playback of the confirmed prefix does not prove
a complete camera event or a live callback with the new default.

One verified motion-matched clip is not an unattended multi-event or long-recording
qualification. It does not establish physical motion causality, persistent
recording configuration, gap-free original audio, full event coverage or
subscription independence. Request generation, HTTP acceptance, DAS confirmation,
reported state and playable media are different claims.
