# Automatic native motion recording

Use this experimental Linux recorder on an **isolated, trusted LAN** to save
verified H.264 or HEVC video with optional mono or stereo AAC-LC from one or [multiple provisioned cameras](#continuous-multi-camera-service).
It requires no continuous RTSP stream. The camera must actually request native
upload destinations. A motion indication alone cannot supply video.

For video-only recording from a separate feed, see [local motion clips](motion-clips.md).
For encrypted parts instead of clear MP4s, use the [manual receiver](native-upload.md).
Without `motion=NativeMotionConfig(...)`, that receiver still defaults to no
admission, automatic capture, conversion or deletion.

## Run the example

Use the [source example](../examples/native_motion.py) from a matching checkout.
Install the SDK's `streaming` extra. PyAV's linked FFmpeg libraries must
support the video codec and, when present, AAC. This recorder does not require
the `ffmpeg` executable.
Use a dedicated, unprivileged and resource-limited service account. Provide
the [receiver prerequisites](native-upload.md#before-starting), including
camera-specific routing to the local LBS/DAS service, direct HTTPS with a
trusted server certificate and the actual pinned peer address. This example
uses C1C renewal, not initial provisioning. It does not configure networking,
forward proxy headers, fetch credentials or change a cloud subscription.

Create an empty **0700** absolute local directory dedicated to this camera.
Keep a private **0600** TOML file outside the checkout and recording directory.
Use trusted parent directories. Replace every placeholder privately:

```toml
serial = "<camera serial>"
verification_code = "<label verification code for authentication>"
media_key = "<configured recording-time encryption password>"
listen_address = "<specific private server IP>"
camera_address = "<camera IP>"
upload_origin = "https://recorder.example.invalid:8443"
certificate = "/path/to/server-chain.pem"
private_key = "/path/to/private-server-key.pem"
directory = "/path/to/private-clips"
keep = 20
max_part_bytes = 4194304  # optional, 4 MiB per part by default
max_set_bytes = 67108864  # optional, 64 MiB by default
trigger = "motion"
event_types = ["motion"]
match_seconds = 30
idle_seconds = 10
finish_policy = "on_idle"  # example default; "bounded" for a short trial
```

Set `max_part_bytes` (positive integer, maximum 16 MiB) and `max_set_bytes`
at the TOML root or pass them to `NativeRecordingServer`
in Python. The [per-set budget](native-upload.md#one-explicit-receive-window) covers
up to 20 native parts. It accepts positive integers
through 83,886,080 bytes (80 MiB). Use `16777216` for the former 16 MiB
budget. Allow space for staging, optional diagnostic files and retained
MP4s, plus memory for conversion. This is not a disk or process memory limit.

### Rolling recordings

For continuous uploads without an alarm requirement, set these keys **instead
of** the corresponding settings above, or in an individual camera table:

```toml
trigger = "native_request"
finish_policy = "on_idle"
segment_parts = 6
```

This opt-in mode can publish several independently verified MP4s from one
long upload. The example targets six parts (about 30 seconds at five seconds
per part), not a time cutoff. Omit `segment_parts` for one MP4 per set. Use
an integer from 2 to 10. Rolling requires the two settings shown above and
cannot be combined with raw diagnostic retention.

- The receiver keeps the camera connection and unused destinations open.
  It hands off a confirmed prefix only after at least two consecutive,
  confirmed parts are available for the next file. It checks both sides
  of the cut, including slot labels, the media profile and packet clocks.
  A missing confirmation cannot be skipped. A reset or a step of one second
  or more across parts on either track rejects that set or remaining tail.
- The next part must start with a program-stream pack and show in-band
  parameter sets and a random-access picture in its first video unit. These
  are hints, not proof. Every file goes through the ordinary source and MP4
  playback checks. No partial part is copied, repeated or discarded to find
  a cut. If no usable boundary appears, the existing staging and decoder
  limits still apply; long recordings can still fail.
- Each camera can receive another bounded batch while its previous one
  converts. Allow up to twice the configured raw set budget per camera plus
  conversion space and retained files. A slow worker can fill the 20-slot
  active window. When fewer than seven free slots would remain, the receiver
  can wait up to 250 ms per incoming part for conversion to catch up, within
  the original request deadline. If another set closes while the first is
  still processing, no new set can open until both drain. This is not a guarantee of gapless
  capture. `native_upload_status()` counts only the active, unsealed tail.
- Normal quiet time closes the final tail. Disconnect or stop discards
  unsealed data but waits for sealed work. Already verified MP4s remain
  subject to `keep`, which counts files, not events. A later failure does not
  invalidate a previous file or imply the whole event was recorded. Do not
  concatenate across a rejection or infer an end-of-event message.

#### Saving footage before a gap

By default a discontinuity rejects the whole remaining set. For rolling
recordings only, add `save_before_gap = true` (SDK: `save_before_gap=True`)
to try saving the continuous part **before** a single forward jump. This
does not change normal rolling cuts or allow recording across a gap.

At normal idle close, every uploaded part must have its exact confirmation.
The recorder checks the entire remaining set, including the files it will
discard. It requires consecutive slots, consistent profiles, a random-access
hint at the start and at least two whole parts before the jump. The previous
part must end on its expected label. Video and audio (if present) must each
step forward by at least one second at the same boundary. A late start label
alone, a clock reset, a second bad join or missing timing is not enough.

For example, if both tracks jump between parts four and five of nine, only
parts one through four are eligible. They must pass the usual independent
playback checks. The recorder never shifts timestamps to close the gap or
publishes parts five through nine. On success, `on_clip` receives
`end_reason="gap_prefix"` **before** `on_error("rejected")` reports the
original gap. This partial file counts toward `keep`. See
[automatic set failures](native-upload.md#automatic-set-failures) for the
diagnostics, including what happens if the prefix fails verification.

The example requires a private owner-only TLS key file. The HTTPS listener
uses the origin's port (443 if omitted); the camera must support that port.
The label code authenticates the camera. The independently supplied media key
decrypts **both** tracks. Never put either value on the command line, in logs,
in an issue or in Git. Protect the configuration, keys, recordings, backups,
swap and crash dumps. The result is **decrypted** audio and video.

From the source root, first validate settings, TLS material, directory and
dependency presence without starting listeners or changing camera settings.
This does not test reachability, port permissions, codecs or the media key.

```sh
python examples/native_motion.py --check /path/to/private.toml
```

For a camera already sending native requests, run in receive-only mode:

```sh
python examples/native_motion.py /path/to/private.toml
```

Only if you explicitly intend to **replace the channel-1 schedule** with the
[captured all-day plan](selfhosted.md#experimental-cloud-recording-command),
the single-camera example supports the separate flag `--enable-all-day-once`. It grants the
additional permission and sends one command after authenticated connection,
not once per motion or reconnect. A new invocation with the flag requests it
again: **do not leave the flag in an auto-restarting service**. If it times
out, check the camera independently before retrying. An acknowledgement does
not prove that the setting changed. Stopping does not send OFF or restore a
prior schedule. Ctrl-C or SIGTERM closes pending admission and drains work
already being finalized.

## Continuous multi-camera service

Use one process with one LBS port, one DAS port and one HTTPS video port
for all enrolled cameras. The service listens until stopped, including when
no camera is online. **Always listening is not continuous video recording.**
Each camera still has to request uploads; the per-clip timing, size,
[decode limits](native-recording.md) and event matching rules still apply.
There is no promise of gapless coverage.

Use the same owner-only TOML file and commands as above, but put shared
settings first and give each camera its own `[[cameras]]` table. Set
`finish_policy` per camera, not in the shared settings. Do not mix the two file layouts. For example:

```toml
listen_address = "<specific private server IP>"
upload_origin = "https://recorder.example.invalid:8443"
certificate = "/path/to/server-chain.pem"
private_key = "/path/to/private-server-key.pem"
max_conversions = 1

[[cameras]]
serial = "<first camera serial>"
verification_code = "<first label code>"
camera_address = "<first camera IP>"
media_key = "<first recording password>"
directory = "/path/to/first-private-clips"
event_types = ["person"]
keep = 20

[[cameras]]
serial = "<second camera serial>"
verification_code = "<second label code>"
camera_address = "<second camera IP>"
media_key = "<second recording password>"
directory = "/path/to/second-private-clips"
event_types = ["motion"]
keep = 10
```

- Reserve a unique, stable source IP for each provisioned camera. All
  connections must arrive directly from that address on the trusted LAN.
  No shared NAT or proxy addresses, forwarded headers or fallback to a
  different camera by ticket or serial. Authentication is still required.
  As in the single-camera example, C1C renewal is the default here. Set
  `c1c_ecdh = false` only on a camera using classic authentication.
- Each camera gets its own existing 0700 directory, media key, callbacks,
  event selection, session and retention count. Set `max_part_bytes`,
  `max_set_bytes`, trigger
  and timing options within its table. Plan for simultaneous staging and
  retained MP4s across **all** cameras. `max_conversions` limits concurrent
  MP4 conversions after sealing, not concurrent uploads or total disk usage.
  Unless [rolling](#rolling-recordings) is enabled, a camera can have only one
  set open or finalizing and refuses grants during its own conversion or
  while waiting for a conversion slot.
- Optional original pictures use a shared `[pictures]` table with hostname,
  port and event types as [below](#pictures-and-video-on-one-connection).
  Place `image_password` **inside each opting-in camera table**, not in the
  shared table. Use direct TLS and a distinct picture port. Other cameras
  receive no image grant. The example reports JPEG counts, not files.
- The default is receive-only. The single-camera flags `--enable-all-day-once`
  and `--retain-media` are not supported in this layout. To enable recording
  automatically for a specific camera, see [enable on connection](#enable-on-connection).
  A disconnect or an incomplete event on one camera does not reset another.
  An unsafe recording directory halts that recorder,
  reported by its one-based position in the file. Fix storage privately
  and restart. All directories and ports must be available at startup.
- Validate with `--check` first. For unattended operation run the same
  foreground command under a supervisor, with a dedicated user, a private
  umask and a restart delay. For example, the service section of a Linux
  systemd unit for an installed SDK and matching source example could use:

```ini
[Service]
Type=simple
User=recorder
UMask=0077
ExecStart=/opt/recorder/venv/bin/python /opt/recorder/examples/native_motion.py /etc/recorder/private.toml
Restart=on-failure
RestartSec=10
TimeoutStopSec=65s
```

On SIGTERM the example closes admission and camera connections, discards
unfinished uploads and waits for sealed conversions before unlocking storage.
Size the supervisor's hard timeout for **all** queued and active conversions.
For example, 65 seconds leaves five seconds beyond a 60-second drain budget
for a tested 1080p and 4K pair. Allow more for slower hardware or more cameras.
A forced stop may lose pending clips and leave private staging data. Confirm
process exit and inspect storage before reusing it. Never run two processes
over the same directories.

In an application, `await hub.stop(timeout=60)` bounds the wait for the
**whole hub**, not each camera. On `TimeoutError` the original drain continues:
keep the loop running and call `await hub.stop()` to join it before restarting.
Concurrent callers share one drain. Timing out does not kill a codec thread,
release its lock or prove a clip was saved. Use a separate process supervisor
for a hard deadline. The default `await hub.stop()` waits for full cleanup.

The example exits with an error on failed startup or if all recorders halt.
A service manager, network routes and certificates are not installed by the SDK.

### Enable on connection

**This replaces the camera's channel-1 recording schedule with an all-day
plan on every login.** Only if you want this behavior, add this line inside
each selected `[[cameras]]` table (not at the top level):

```toml
enable_all_day_on_connect = true
```

After each authenticated DAS login, the service waits **two seconds** before
sending one [enable command](selfhosted.md#experimental-cloud-recording-command).
Each camera then has its own ten-second reply timeout. The status is
`pending` during both waits. Other cameras and incoming traffic continue
normally. Disconnecting or stopping the hub cancels a pending send. A new
login, including fast re-authentication, a replacement without a disconnect
or login after a service restart, starts a fresh two-second wait.

A key exchange alone, heartbeat, motion event, or status report never triggers
it. Even a previous ON report or successful reply does not suppress the next
login's command. There is no retry on the same connection. A rejection or
timeout does not stop either recorder. The example prints a camera number
and command status, not credentials. `--check` does not start the service.

Omit the option or set it to `false` and restart to prevent future sends.
This does **not** send OFF, undo an earlier enable or restore a previous plan.
Check the schedule independently, especially after a timeout.

### Multi-camera Python API

Import `NativeCameraConfig` and `NativeRecordingHub` from `pyezvizapi.selfhosted`.
Pass one configuration per camera, each with `subserial`, `verification_code`,
`peer_address`, `motion=NativeMotionConfig(...)` and an explicit camera `policy`
granting `RECEIVE_NATIVE_RECORDINGS`. Set `c1c_ecdh=True` explicitly when needed
(the SDK default is false). For JPEGs add `RECEIVE_ALARM_PICTURES`, a separate
`image_password` and a shared TLS `alarm_pictures=AlarmPictureListener(...)`.
See `make_hub` in the [example](../examples/native_motion.py) for construction.

```python
from pyezvizapi.selfhosted import NativeRecordingHub


async def run_recorders(cameras, host, tls, stop):
    hub = NativeRecordingHub(
        cameras,
        host=host,
        upload_origin="https://recorder.example.invalid:8443",
        ssl_context=tls,
        max_conversions=1,
    )
    await hub.start()
    try:
        await stop.wait()  # application-owned asyncio.Event
    finally:
        await hub.stop()
```

On the running event loop, use `hub.subserials` and check each serial separately.
`recording_available(serial)` means the recorder is running and not halted,
not that a camera is online or recording. Use `state(serial).connected`,
`recording_observation(serial, max_age=30)`, `native_upload_status(serial)`
and `native_failure_counts(serial)` for the distinct link and upload evidence.
Inside the camera's `on_error` callback, read
[`hub.native_timeline_failure(serial)`](native-upload.md#locating-a-timeline-rejection)
to distinguish a framing, track, timestamp or budget rejection without saving media.
For a later conversion failure, read
[`hub.native_conversion_failure(serial)`](native-upload.md#locating-a-conversion-rejection)
to separate source decoding, pixel limits, MP4 writing and playback checks.
For automatic enable, set both `enable_all_day_on_connect=True` on that
`NativeCameraConfig` and `DeviceCapability.SET_CLOUD_RECORDING_ALL_DAY`
in its policy. Supplying only one is rejected. Read
`hub.recording_enable_status(serial)` in `on_update`: the current link's
result is `pending`, `acknowledged`, `rejected`, `timeout` or `failed`, or
`None` if disconnected or not opted in. Acknowledgement is not a camera
state report or proof of a successful upload.
Keep identifiers, keys, filenames and raw media out of shared logs.


## Pictures and video on one connection

The same `NativeRecordingServer` can also receive original alarm pictures.
Explicitly pass `alarm_pictures=AlarmPictureListener(...)`, a separate
`image_password=...`, and add `RECEIVE_ALARM_PICTURES` to its camera policy.
The original picture and native-upload paths share the authenticated LBS/DAS
connection, but keep separate credentials, receive permissions, event selections,
HTTPS listeners, tickets and confirmations. One rejected picture does not
invalidate an otherwise valid video set. Retiring the connection revokes both.

The example supports this through an optional `[pictures]` table. Append it
**after all root settings** in the private TOML file:

```toml
[pictures]
hostname = "recorder.example.invalid"
image_password = "<explicitly configured image encryption credential>"
port = 443
event_types = ["person"]
```

The root `event_types` still selects video triggers independently; set it to
`["person"]` too if that is the intended H80x selection. Omitting the table
keeps video-only behavior. Omitting either event selection keeps its motion-only
default. No recording-write permission is added by enabling picture reception.

The picture URL advertises HTTPS on **443**; `port` selects only the local
picture bind port, not the advertised URL. Its hostname must resolve to that
listener and be covered by the configured certificate. The example uses the
same TLS context for both listeners. On one listen address, use distinct local
ports (for example native 8443 and pictures 443), or provide an explicit trusted
port mapping. It cannot bind two services to the same address/port. The native
listener keeps its direct TLS and pinned-camera requirements; the picture API
retains its documented [TLS or loopback-proxy contract](selfhosted.md#receiving-original-alarm-pictures).

`--check` validates both configurations without opening listeners. The example
prints only dimensions and byte counts for a confirmed picture; it does **not**
save JPEGs. Supply a bounded, nonblocking `on_picture` consumer if the application
needs private JPEG storage. The native recorder's retention settings apply only
to native parts and MP4s, not pictures. Neither path changes camera settings on
reconnect or automatically retries an enable command.

**Qualification:** generated authenticated peers deliver a confirmed full-profile
person JPEG and a verified HEVC/AAC clip on the same connection in either order,
over TLS 1.2 and 1.3. Tests cover independent credentials, partial bind rollback
and connection retirement.

A subsequent attended H80x run on one authenticated connection verified the
public picture callback using a real named receipt and an independently decoded
1280 × 720 JPEG (282,667 bytes). Four native parts (10,880,572 bytes) were
accepted and exactly confirmed, but **no verified native clip callback completed**
before the bounded run stopped. The first person indication arrived 996 ms after
the native query, within the configured 30-second matching window. A late hint
does not explain this result. One HTTP-stage refusal was counted, without enough
transport detail to assign its cause or blame playback.

The private controller exported A/V only after a completed clip callback, so no
A/V input files from this run were retained for offline replay. A later test
saved the inputs independently of conversion; that does not qualify the
earlier uploads as playable. The confirmed JPEG remains retained privately.
The earlier separate six-part playback evidence is unchanged.

One explicitly authorized local enable was acknowledged; no independent local ON
report arrived. Immediate return readings were OFF, while a later read was ON.
Neither establishes persistent state after re-authentication. Temporary routing
and the receiver were removed and the camera was online. An initial full-settings
read timed out; a separate later read-only comparison matched switches, plan
flags, tone, sensitivity and grid. The original timeout remains recorded, and no
compensating setting command was sent. Automatic H80x person-to-clip capture,
unattended rearming and full recording-state restoration remain unqualified.

### H80x exchange and replay checks

A later **instrumented** local test retained one confirmed 1280 × 720 JPEG
and four exactly confirmed native parts (11,287,560 bytes). Camera requests,
HTTP acceptance, device confirmations and decoded callbacks were counted
separately. The upload, alarm and picture indications are three signals from
one test, not proof of three distinct people or events. The picture callback
passed; the live video callback failed strict audio verification. Private
control logging omitted sensitive-looking messages, so this was not an
exhaustive control trace. Recording flags changed from OFF to ON after a
single authorized enable; no independent local ON report arrived.

**Offline**, an authenticated test peer sent the retained video bytes at the
observed per-part durations, with new grants and synthetic control messages
and JPEG. The stock six-second request timeout stopped the second transfer.
With [bounded progress](native-upload.md#admission-and-retention-contract)
and the [AAC timing fix](native-recording.md#evidence-and-camera-compatibility),
the combined receiver delivered a confirmed picture and a verified person-matched
clip. Generated tests also exercise two successive captures and a third after
reconnection, rejecting stale tickets. These are software checks, not another
physical walk-by, proof of event causality or unattended reliability.

## Retain one input set for diagnosis

The default removes temporary uploads, even if conversion fails. To keep
**one** private copy of the original audio/video parts for offline inspection,
use the separate `--retain-media` switch (SDK: `NativeMotionConfig(retain_media=True, ...)`):

```sh
python examples/native_motion.py --retain-media /path/to/private.toml
```

This does **not** enable recording on the camera or relax motion matching.
It can be combined with `--check` (no writes) or, separately, with the explicit
all-day command. Retention cannot be turned on via TOML in this example.

- The first qualifying set is copied **before conversion** under
  `diagnostic-media/` in the recording directory. It survives success,
  a wrong key or a failed decode. It uses the same 20-part and per-set byte
  limits as intake, independent of MP4 pruning. Later sets cannot replace it.
  Starting with retention enabled refuses an existing destination, including
  a symlink.
- The set needs the configured trigger, a timely close, no outstanding writes,
  at least two uploaded parts, exact confirmations for all of them and valid
  file, hash and header checks. Unmatched, incomplete or tampered inputs are
  not saved. A discontinuity is the one exception to normal set acceptance:
  the copy has a **diagnostic.json** index marked `diagnostic-only`, not a
  playable manifest. No MP4 is produced for it. Never relabel it as valid.
- After stopping, use the [offline worker](native-recording.md) on a set with
  **manifest.json** to inspect or retry verification with the correct key.
  The index uses relative slot names and millisecond offsets; it contains no
  key, device identifier, URL or ticket. The original bytes are **sensitive**:
  do not assume the camera encrypted all content. No extra clear MP4 is saved.
- Only the owner should access the directory (`0700`) and files (`0600`).
  Keep them outside source control, sync, backups and support bundles. Inspect
  privately after shutdown and remove the entire diagnostic directory when
  finished. The recorder never prunes it. After a crash, treat files without
  a completed index as incomplete.

## How the recorder decides to save

- **Motion mode (default):** the same authenticated link must deliver a valid
  channel-1 motion indication within `match_seconds` on either side of the
  first accepted native request. This can be a provisional `upload_request`
  (`2000/4103`), C1C `picture_request` (`2000/20747`) or an `alarm_report`
  (`2000/4101`). The two request sources are distinct; `20747` never causes
  a picture-upload reply or proves a recording-state flag. The recorder may stage
  private uploads **before** the indication arrives; it discards unmatched
  sets rather than decrypting them. A hint is consumed by one set. Additional
  observations during it coalesce. Matching is by local arrival time, not an
  alarm ID, proof of physical motion or a guarantee of full event coverage.
- **Person-event matching (opt-in):** set `event_types = ["person"]` in the
  example TOML, or `NativeMotionConfig(event_types=frozenset({"person"}), ...)`.
  Both types can be selected explicitly. This matches the observed channel-1
  `SmartHumanDet` requests as **person** hints; it does not relabel them as
  generic motion. The trigger remains `"motion"` for backward compatibility,
  but the selected event type is retained on `NativeMotionClip.event_type`.
  The same time, connection, receipt, media and resource checks apply. An empty
  selection cannot match any event. This flow is software-qualified with
  generated media. [Retained H80x playback](native-recording.md#evidence-and-camera-compatibility)
  is verified offline, not physical automatic person-to-clip matching.
- **Request-only mode:** some sessions may issue a video request without a
  recognized motion indication (including C1C trials on earlier software). Explicit
  `trigger = "native_request"` saves eligible camera-requested sets even if
  unrelated to motion. Do not use it as a motion detector.
- An authenticated `3000/20751` requests destinations. The server answers
  with ticketed `3000/20752` grants, receives HTTPS parts and checks exact
  independent `3000/20753` confirmations. The same [receiver bounds](native-upload.md#admission-and-retention-contract)
  apply. HTTP success alone never produces a clip. Invalid requests do not arm
  a capture. On a given link the last 32 grant fingerprints guard against
  starting another set from a retransmission.
  Use [request counters](native-upload.md#grant-retries-and-http-failures)
  to distinguish same-sequence replies from refused repeats and HTTP failures
  before ticket processing. None of those retries refreshes the idle timer.
  For `http_window`, use the [window refusal breakdown](native-upload.md#http-window-refusals)
  to distinguish a recorder still finalizing its last set from a connected
  camera with no open set. A refused connection is not proof of a lost clip.
  Compare [header timeout counts](native-upload.md#http-header-timeouts)
  to distinguish an empty wait after HTTP 200 from a wait with bytes pending.
  Neither proves a part was lost.
- **Completion:** the supported camera messages have no verified end-of-recording
  marker. A confirmation covers one part. A requested destination count is not
  a promised clip length, and an HTTPS connection can close between parts.
  Neither a short final time label nor use of every destination establishes
  that no more parts are coming.
- **Continuous example default: `finish_policy = "on_idle"`.** There is no
  fixed cutoff measured from the first grant. After at least two uploads,
  wait for every admitted body and write to finish, every stored part to
  receive its exact confirmation and then `idle_seconds` of quiet (default 10).
  A new accepted grant, upload or confirmation restarts the quiet interval.
  The server closes admission before final validation of the tail.
  With rolling enabled, earlier segments can already have been verified. Choose an interval longer than typical gaps between five-second
  parts. This is a heuristic: a late part can be missed, and nearby events can
  share a set. Both timing options must be positive and less than 55 seconds;
  these bounds on delay settings are not a clip duration limit.
- Each new destination in this mode has its own non-renewable 60-second
  lifetime. Confirmed parts can still be sealed after their tickets expire.
  An expired outstanding confirmation discards the set, as does 60 seconds
  of inactivity with fewer than two parts. Motion matching, individual HTTP
  deadlines, the 20-slot and byte budgets, and [decoder work limits](native-recording.md#receiver-handoff)
  still apply. For example, the verified 3840 × 2160 profile allows 900 frames,
  regardless of upload time.
- **Bounded option: `finish_policy = "bounded"`.** This is still the default
  for direct `NativeMotionConfig` callers for compatibility. At **55 seconds**
  the recorder stops issuing grants and admitting uploads,
  including unused tickets on existing HTTPS connections. An upload is admitted
  only after the full ticket field passes validation. A matched set can take up
  to **four more seconds** to finish already admitted transfers, writes and
  their exact camera confirmations. It closes as soon as ready, without waiting
  for another idle interval. Progress never resets this deadline. At **59 seconds**,
  unfinished sets are discarded. Sealing must still pass the
  original 60-second expiry check.
  For an incomplete or discontinuous set, inspect the
  [set failure snapshot](native-upload.md#automatic-set-failures) in
  `on_error` rather than inferring a cause from how long the window lasted.
- A limit-ended clip is a bounded segment, not proof the event ended or a
  guarantee of gapless recording across windows. Unused destinations are not
  missing confirmations. The recorder never publishes a pending, unconfirmed,
  discontinuous or single-part set, or one missing its required motion hint.
  Integrity and decoded-media checks still apply.
- Replacing or losing the authenticated connection discards unsealed work,
  clears pending observations and requires fresh authentication. The next
  eligible request automatically opens a new window. No command is replayed.
  Without rolling, grants during conversion are refused, not queued.
  Already closing work can finish after disconnect or stop.
- Conversion runs off the server loop and uses the [offline worker's](native-recording.md)
  decoded picture, sample and timing checks before publishing. It preserves
  gaps without re-encoding. Each recording selects H.264 or HEVC independently;
  read `clip.info.verified_video_codec` for the verified format. The same
  camera may change formats between clips, but not within a clip.
  `clip.info.verified_audio_sample_rate` and `clip.info.verified_audio_channels`
  describe decoded AAC-LC. For [video-only clips](native-recording.md)
  both fields and the audio offset are `None`. Missing declared audio or a
  missing starting keyframe still rejects the recording.

## SDK and storage

Pass a `NativeMotionConfig` as `motion=` to `NativeRecordingServer` together
with the explicit `RECEIVE_NATIVE_RECORDINGS` policy. The server owns automatic
windows from `await server.start()` through `await server.stop()`. Manual
open/finish methods reject mixed use. The constructor also forwards the base
server's `on_event`, `on_update` and `on_connection` hooks. Keep callbacks
synchronous and fast. For example:

```python
from pyezvizapi.selfhosted import NativeMotionClip, NativeMotionConfig


def completed(clip: NativeMotionClip) -> None:
    # clip.path is private. Never include it in a shared diagnostic.
    print(clip.source, clip.end_reason, clip.info.parts, clip.info.verified_size)


def recorder_options(private_directory, media_key):
    return NativeMotionConfig(
        directory=private_directory,
        media_key=media_key,
        keep=20,
        finish_policy="on_idle",
        on_clip=completed,
    )
```

`on_clip` receives the path, first-grant receipt time in UTC (`requested_at`),
source (`upload_request`, `picture_request`, `alarm_report` or `native_request`) and verified
`NativeRecordingInfo`. Its keyword-only `event_type` is `"motion"` or `"person"`
for the matched indication, and `None` in request-only mode; a video request alone
does not establish an event type. Its `end_reason` is `"idle"` after the configured quiet
interval, `"limit"` when the bounded policy’s hard cutoff came first,
`"segment"` at a rolling cut, or `"gap_prefix"` for a verified partial file
[before a gap](#saving-footage-before-a-gap). Segments of the same upload share `requested_at`
and have a one-based `segment_index` (one for an unsegmented clip). A failed
segment may leave an index missing. Any file may cover only part of the event. `on_error` receives a fixed reason: `incomplete`,
`rejected` (for example unsupported media or failed verification), or
`stopped` (admission halted; inspect storage privately before restarting).
An unsupported codec feature rejects only that clip; the recorder can accept
the next capture. The callback strings are unchanged. Read
[`server.native_failure_counts()`](native-upload.md#diagnosing-failed-recordings)
for fixed categories. For example, if a ready set returns `rejected`, compare
the `continuity` and `seal` counts with the media-stage counts before
investigating the key. Read again after pending HTTPS handlers finish to
include the request that caused an `incomplete` callback.
For automatic timeline rejections,
[`server.native_timeline_failure()`](native-upload.md#locating-a-timeline-rejection)
gives the failed check and relative location when available.
For `remux` and `decode`, use
[`server.native_conversion_failure()`](native-upload.md#locating-a-conversion-rejection)
in the same callback.
A storage error after linking can leave a valid file even without a callback.
For original inputs see [diagnostic retention](#retain-one-input-set-for-diagnosis).

Use a fast, synchronous `NativeMotionConfig(on_coverage_warning=...)` callback
to notice `too_large`, `too_short`, `ticket` and `confirmation` refusals even
if a subsequent file plays. The example prints each reason at counts 1, 2,
4, 8 and so on. A request can fail before it can be matched to a recording;
a retry might succeed. This is a warning, not a missing-part count. An idle
close cannot detect an unsent tail. Keep
[alarm delivery](selfhosted.md#durable-alarm-delivery) independent of
`on_clip`, `on_error` and coverage warnings.

The directory is locked to one cooperating writer. Automatic mode removes
its own staging files after success or failure. It creates a private marker
and names MP4s with a random namespace, persistent sequence, UTC timestamp
and random suffix, never a serial or alarm ID. After successful publication
it keeps the newest `keep` matching private clips (1–10,000) across restarts,
using sequence rather than filesystem times. Never share this directory
between cameras, move its marker, edit active files or rely on name matching
as protection against a hostile local writer. Unrelated files and LAN clips
are not pruned. Use quotas and investigate crash leftovers privately.

## Evidence

In a generated two-camera test the hub verified H.264 and HEVC uploads
concurrently. A mislabeled set failed on one connection without blocking
the other. The next clip succeeded on the same connection.

The combined tests use generated credentials, TLS certificates and HEVC/AAC
media on loopback. They exercise the command and independent state reports,
both motion/request orderings, verified publication and rearming. See the
[separate hardware evidence](native-upload.md#evidence-and-limits) for what
was observed with a prototype. These tests are not an unattended hardware or
subscription-independence claim. The C1C `20747` motion fields were verified
in a separate metadata-only trial. Generated media tests cover this new
source in both arrival orders, repeated captures with fresh motion hints,
stale-grant rejection, and recovery after unmatched or unconfirmed sets.
A later attended C1C test matched this source to one independently decoded
HEVC/AAC clip; see the [hardware result and limits](native-upload.md#evidence-and-limits).
Independent ON reporting and unattended multi-event or long-recording reliability
remain unverified. An acknowledged command or a passing simulation does not
establish any of those claims.

In a paired, attended C1C and H80x test, both cameras acknowledged an enable
sent two seconds after login. Each confirmed eight parts, with overlapping
recording windows. The C1C produced a verified 32.68-second 1080p clip.
The H80x set failed timeline validation before decoding. That run predates
the per-check diagnostics and did not retain media, so the specific failure
is unknown. The planned hardware reconnect did not run.
