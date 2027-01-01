# Changelog

Release history is below; current `main` may contain unpublished changes.
See [the release procedure](docs/releases.md) for the version/tag contract.

## Unreleased

### Fixed

- Raise `InvalidHost` from `TestRTSPAuth` when the camera or its network is
  unreachable, not only for refused connections and unresolved host names.
  Home Assistant aborted camera setup on the raw `OSError`.

## v3.1.0 - 2026-12-27

### Added

- [Interpret camera clocks](docs/home-assistant-contract.md#comparing-individual-push-and-poll-timestamps)
  with `parse_camera_timezone` and `parse_alarm_timestamp` without mistaking
  the host timezone for an explicit camera setting.
- [Select push alarm pictures](docs/image-decryption.md#selecting-a-push-alarm-for-multiple-viewers)
  with `AlarmPicture` and `decode_alarm_records`. Keep the push source separate
  from the requested lens, including for channel zero and untagged snapshots.

### Changed

- Parse each downloaded alarm picture envelope once and skip runs of stuffed
  JPEG bytes more efficiently without changing frame boundaries.
- Separate alarm picture selection from JPEG decoding and share immutable
  metadata handling. Existing imports from `pyezvizapi.devices.images` still work.

## v3.0.0 - 2026-12-26

[Upgrading from 2.x](docs/release-3.0.0.md)

### Breaking changes

- [Stacked lens JPEGs](docs/image-decryption.md#stacked-jpeg-snapshots) now use
  TurboJPEG instead of Pillow. Reinstall `pyezvizapi[images]` and install the
  native `libturbojpeg` library on standalone systems. Aligned views are cropped
  losslessly; other views keep exact row boundaries. Separate JPEGs and
  channel records no longer need an image extra.
- Python 3.13 or newer is required. Upgrade Python and recreate your virtual
  environment before upgrading the SDK. For Python 3.12, stay on
  `pyezvizapi==2.9.1`. We recommend Python 3.14 for new environments.
  CI covers Python 3.13, 3.14 and 3.15.

### Added

- Select [alarm pictures by channel](docs/image-decryption.md#selecting-an-alarm-image)
  with `download_alarm_image_records` and `select_alarm_image`. Preserve repeated
  pictures and different resolutions, and split known vertical stacks using
  explicit row counts instead of assuming equal heights.
- Decode [Channel-99 leave messages, device updates and system messages](docs/channel99.md#notification-decoding)
  using the account's regional layout. Keep [call updates](docs/intercom.md#call-updates)
  separate from alarms and use the mainland alarm ID only as a fallback.
- Read [v3 lock status codes](docs/channel99.md#lock-status-reports) from
  objects or JSON strings without inferring a physical state.
- Compare [delivery counts](docs/channel99.md#counting-delivery-stages) and
  [callback summaries](docs/channel99.md#summarizing-a-test-callback) without
  sharing identifiers or raw messages. Default health output is unchanged.
- Opt into [persistent alarm retries](docs/selfhosted.md#durable-alarm-delivery)
  for self-hosted camera reports. Monitor refused native uploads and
  confirmations with `on_coverage_warning`, independently of clip playback.
- Optionally [save verified footage before a forward gap](docs/native-motion.md#saving-footage-before-a-gap)
  in rolling native recordings. `save_before_gap` defaults to off. The partial
  MP4 is marked `gap_prefix`; the original continuity rejection still fires.
- Set [native video part limits](docs/native-upload.md#one-explicit-receive-window)
  per camera with `max_part_bytes` (4 MiB by default, up to 16 MiB).
  Larger parts still share the existing set budget and playback checks.
- Locate native source decoding failures during setup, packet preparation,
  decoding or flush. Report how many frames the affected track had already
  accepted without retaining media or returning decoder messages.
- Opt into [rolling native recordings](docs/native-motion.md#rolling-recordings)
  with `segment_parts` on an idle-based, native-request recorder. Keep
  receiving while a confirmed prefix converts. Each file must pass playback
  on its own; a later rejection does not undo a verified file.
- Recover missing native video dimensions when the first picture parser
  emits a separate trailing access unit delimiter. Distinguish parser,
  packet and header failures in [conversion diagnostics](docs/native-upload.md#locating-a-conversion-rejection)
  without skipping frames or publishing unverified output.
- Inspect [native upload refusals](docs/native-upload.md#diagnosing-failed-recordings)
  with per-camera form-size excess counts and opt-in relative packet timing
  for rejected slot labels (`NativeMotionConfig(observe_boundaries=True)`).
  Neither check changes admission or saves rejected video.
- Finish [automatic native recordings](docs/native-motion.md) after confirmed
  uploads go quiet with `NativeMotionConfig(finish_policy="on_idle", ...)`.
  The continuous example defaults to this policy. Manual reception and the
  SDK's default bounded policy retain their original deadlines.
- Select H.264 or HEVC for each [native recording](docs/native-recording.md)
  from its inline header. Copy video with optional mono or stereo AAC-LC to
  MP4 without transcoding. Report `verified_video_codec`, `verified_audio_sample_rate`
  and `verified_audio_channels` after playback checks. For video-only clips
  `audio_offset_seconds` is `None`; missing declared audio is still an error.
- Bound the wait for [multi-camera shutdown](docs/native-motion.md#continuous-multi-camera-service)
  with `NativeRecordingHub.stop(timeout=...)`. Close camera connections before
  waiting for sealed clips. A timed-out caller can rejoin the same drain.
- Inspect [incomplete and discontinuous native sets](docs/native-upload.md#automatic-set-failures)
  with `native_set_failure()` and distinguish too-large and too-short HTTP
  forms with `native_http_size_counts()`. Both methods also accept a camera
  serial on the hub. No changes to admission, deadlines or retention.
- Inspect [failures after ticket admission](docs/native-upload.md#failures-after-ticket-admission)
  with `native_upload_failure_counts()` on a server or
  `native_upload_failure_counts(serial)` on a hub. Distinguish stalled or
  interrupted transfers, window changes and rejected parts without recording
  request contents or changing upload limits.
- Distinguish [HTTP window refusals](docs/native-upload.md#http-window-refusals)
  during finalization, between windows, without a camera link or with an
  unusable window. Read `native_window_refusal_counts()` on a server or
  `native_window_refusal_counts(serial)` on a hub. Admission is unchanged.
- Break down [HTTP header timeouts](docs/native-upload.md#http-header-timeouts)
  by first or reused HTTPS request and whether bytes were pending, with
  `native_header_timeout_counts()` on a server or
  `native_header_timeout_counts(serial)` on a hub. Existing totals are unchanged.
- Inspect [native grant decisions and pre-ticket HTTP failures](docs/native-upload.md#grant-retries-and-http-failures)
  with `native_request_counts()` on a server or `native_request_counts(serial)`
  on a hub. These counters do not expose request values or change admission.
- Distinguish [native recording conversion failures](docs/native-upload.md#locating-a-conversion-rejection)
  with `native_conversion_failure()` on the server or `native_conversion_failure(serial)`
  on the hub. Distinguish source opening, track layout, per-track codec,
  video dimensions, reader close and decoded pixel limits without changing
  recording acceptance, callback reasons or failure counters.
- Identify the first failed [recording timeline check](docs/native-upload.md#locating-a-timeline-rejection)
  with `native_timeline_failure()` on the server or `native_timeline_failure(serial)`
  on the hub. Return a fixed code, track and relative part and packet numbers
  when available, without retaining media or changing callback reasons.
- Run the [native recorder](docs/native-motion.md#continuous-multi-camera-service)
  continuously for multiple cameras with shared listeners, independent
  authentication, storage and retention, and bounded concurrent conversion.
  `NativeRecordingHub` defaults to receive-only. Opt in per camera with
  [`enable_all_day_on_connect`](docs/native-motion.md#enable-on-connection)
  to replace its channel-1 schedule two seconds after each authenticated
  login. The existing single-camera API and example configuration still work.
- Make the native recording set limit configurable with `max_set_bytes` on
  the [receiver](docs/native-upload.md), recorder example and offline workers.
  The default increases from 16 to **64 MiB** for larger 4K recordings.
  The limits of 4 MiB per part and 20 parts per set remain unchanged.
- Add a passive `recording_observation()` snapshot for self-hosted cameras.
  A recent per-channel setting and a confirmed native video part are separate
  observations on the current connection. No camera polling or cloud fallback.
- Allow explicit original-picture reception on `NativeRecordingServer` through
  the existing `AlarmPictureListener`, an independent image credential and the
  separate picture capability. The recorder example accepts an opt-in picture
  table, with independent event selection and no implicit recording command.
  Generated peers verify both media paths on one authenticated connection,
  connection retirement and partial-start cleanup. A later H80x test verified
  the actual picture callback; its native video callback remained unqualified.
  See [combined configuration](docs/native-motion.md#pictures-and-video-on-one-connection).
- Confirm an already validated full-profile H80x person JPEG using its exact
  authenticated `IntelligentTag` receipt. Bind the current file ID and image
  checksum, preserve existing deadlines, reject unsolicited or stale reports,
  and consume each pending picture once. A real HTTP-accepted image/receipt
  pair is verified by offline replay; generated TLS peers cover callbacks.
- Accept complete supported PES boundaries after the first native program-stream
  part. Validate pictures by pixel count and decode work instead of
  landscape resolution limits or a special 4K profile. Recover missing
  source dimensions from the first picture, while keeping independent MP4
  verification. The same work ceiling allows 900 frames at 3840 × 2160
  in either orientation. Copy every timed access unit
  from strict PES boundaries instead of relying on generic program-stream
  demuxing, preserving three previously omitted units in a retained H80x set.
  All 449 4K video frames and
  467 AAC frames now verify against the source without re-encoding. See
  [native recording limits](docs/native-recording.md#receiver-handoff).
  Decode the source once and copy packets in timestamp order without buffering
  the full packet list. An unsupported PyAV feature rejects that clip without
  stopping subsequent captures. The native recorder no longer requires a
  separate FFmpeg executable.
- Accept the observed complete neutral person-picture metadata profile only
  when it binds the current issued reference and file ID. Preserve one-use
  tickets, explicit image credentials and matching DAS confirmation. The
  retained H80x JPEG decoded independently; later HTTP acceptance and its
  named receipt are verified separately without relabeling the initial rejection.
- Recognize the exact H80x `SmartHumanDet` request forms as distinct provisional
  `person` events. Person pictures and native matching require explicit
  `event_types` selection; existing motion-only defaults remain unchanged.
  Picture confirmation stays bound to a validated pending JPEG and its issued
  reference, not an assumed vendor alarm-ID format. Native clips expose the
  matched event type. See [person detection](docs/selfhosted.md#person-detection).
- Bind the observed zero-mode native receipt extension to the corresponding
  query profile. Preserve exact metadata matching and reject profile changes,
  unknown fields and Boolean/nonzero extension values. Retained H80x playback
  is verified offline; the person-picture named receipt has separate qualification.
- Accept the observed zero-valued `requestMode`/`feature` extension to native
  upload queries without changing identity, replay, upload or media checks.
  H80x confirmed native uploads and verified retained playback are separate
  from person-picture receipt qualification; see
  [the receiver evidence](docs/native-upload.md#evidence-and-limits).

- Recognize the observed C1C `2000/20747` channel-1 motion format as a distinct
  provisional `picture_request` source in [camera events](docs/selfhosted.md#passive-camera-events).
  Existing opt-in native/LAN recorders and the still example accept it. Keep
  picture-upload replies limited to `4103`, leave recording state untouched,
  and treat `cloudEnable` as an opaque integer rather than a boolean flag.
- Automatically save verified H.264 or HEVC MP4s with optional AAC using [native motion recording](docs/native-motion.md).
  Match motion before or after the video request or explicitly choose request-only
  capture. Add private count-based retention, completion callbacks, automatic
  rearming and a runnable Linux example. Verified segments can close on idle
  or at the fixed time limit; callbacks distinguish both. Inspect bounded
  `native_failure_counts()` to distinguish upload, sealing and media failures
  without exposing payloads or keys. Opt in with `--retain-media` or
  `retain_media=True` to keep one private input set for offline diagnosis,
  separate from verified MP4s. No implicit camera commands.
- Add an opt-in [native upload receiver and C1C authentication adapter](docs/native-upload.md).
  Direct TLS, an explicit per-camera receive grant and a single authenticated,
  bounded window are required. Only exactly confirmed private sets may be retained;
  no automatic command, routing, subscription or decoding changes are made.
- Accept inclusive native-recording edge labels: a 1–5-second second offset
  and a 0–4-second final label span. Keep media clocks, hashes, exact confirmations
  and decoded verification independent of those labels.
- Add an explicitly permitted [C1C cloud-recording command](docs/selfhosted.md#experimental-cloud-recording-command)
  and read-only per-channel reports to the self-hosted server. The experimental
  command replaces the channel-1 flag and all-day plan; acknowledgement does not
  prove application or recording. The command itself grants no uploads or subscription changes; presets stay unchanged.
- Record [local motion clips](docs/motion-clips.md) using a self-hosted
  camera trigger and a separate LAN feed. Opt in to startup filtering,
  configurable pre/post-roll and count-based retention. Add an optional
  connection callback for authenticated link changes, including replacements.
- Inspect and convert [confirmed native recordings](docs/native-recording.md)
  on Linux. Verify an existing set in memory, or explicitly save a
  private MP4 without overwriting another file. Reception remains a separate, explicit API.
- Add a [passive camera event callback](docs/selfhosted.md#passive-camera-events)
  and a [Channel-99 motion helper](docs/channel99.md#reading-motion-notifications).
  Distinguish provisional picture requests from alarm reports without
  enabling commands, replying to upload requests or changing device state.
- Opt in to [original motion JPEGs](docs/selfhosted.md#receiving-original-alarm-pictures)
  on the self-hosted server. A separate listener, per-camera permission and
  image password enable a one-use upload and matching alarm callback.
- Add an opt-in [mainland China account profile](docs/channel99.md#mainland-china-accounts)
  for password login, refresh and Channel-99 registration. Select the login form
  from the app's three rollout flags and support explicitly requested trusted-device
  codes in the Python API. A [live Y3000FVX test](https://github.com/RenierM26/pyEzvizApi/issues/507#issuecomment-7674396362)
  confirmed explicit v3 login and Channel-99 callbacks. A
  [follow-up test](docs/channel99-evidence.md#y3000fvx-videolock) confirmed
  saved-session reuse and a doorbell call. Package delivery remains unverified.
- Capture a [single JPEG over the LAN](docs/media-saving.md#one-local-jpeg-without-a-stream)
  with `HcNetSdkPurePythonClient.capture_jpeg()`. No preview, cloud call, vendor
  library or optional media package is needed. Verified on Air Husky.
- Add a [self-hosted LBS/DAS server](docs/selfhosted.md) that lets `ezDevSDK`
  devices such as the CS-T30 smart plug run without the EZVIZ cloud, using only
  the label serial and verification code.
- Add [per-device command policies](docs/selfhosted.md#per-device-capabilities)
  for self-hosted cameras and plugs. Accept reports without granting controls
  and enable individual commands by device. Existing presets are unchanged.
- Add an opt-in camera profile for local status LED commands. The CS-T30
  remains the default; command acknowledgments do not imply reported LED state.
- Add two [experimental camera profiles](docs/selfhosted.md#choosing-a-device-profile).
  One accepts numeric boolean switch IDs with replies and reports on domains
  1100 and 3100. The other reads motion sensitivity and requests Soft or
  Silent alarm mode with a caller-supplied operation code. Both distinguish
  command results from independent reports and reset reported state on reconnect.
- Extend the [camera settings trial](docs/selfhosted.md#reading-the-motion-grid)
  with channel-1 motion grid queries and [full replacements](docs/selfhosted.md#replacing-the-motion-grid).
  Expose read-only snapshots of switches,
  named settings (including day/night), alarm span, defence, auto-online
  schedules, custom voice counts, storage progress, disk summaries and
  device plans. Reports alone never enable writes.
- Add an experimental [wide dynamic range command](docs/selfhosted.md#setting-wide-dynamic-range)
  to the camera settings trial. It requires matching switch and mode reports
  and independent confirmation that backlight compensation is off.
- Add [full image level replacement and automatic day/night sensitivity](docs/selfhosted.md#adjusting-picture-settings)
  to the camera settings trial. Each command needs a fresh report for that
  setting. Neither command selects a preset or changes the schedule.
- Allow [per-device switch routes](docs/selfhosted.md#per-device-switch-routes)
  on the camera settings trial. Each additional switch ID must be configured
  with its expected result domain. No automatic writes or cloud calls.
- Add [offline camera DAS diagnostics](docs/selfhosted.md#inspecting-camera-captures-offline)
  to recognize 85 direction-specific topics observed on an H80x Dual and
  inspect decoded messages without exposing values or enabling commands.
- Read [Channel-99 device status reports](docs/channel99.md#reading-any-device-status-report)
  with `DeviceStatusEvent` and opt-in boolean switch, status LED and defence
  helpers. Preserve feature domains, unknown keys, JSON types and timestamps.
  Trace message structure without logging raw topics or payloads.

### Changed

- Extend native motion regression coverage to repeated provisional events, stale
  grant retries and recovery after discarded sets. Update the
  [C1C hardware evidence](docs/native-upload.md#evidence-and-limits) while keeping
  single-clip playback separate from independent ON reports and unattended reliability.
- Include the device queue in self-hosted command deadlines and prevent queued
  commands from moving to a replacement connection.

- Omit device and message identifiers from MQTT payload debug logs. Skip
  malformed direct notifications without restarting the connection.
- Return read-only snapshots from the self-hosted device state API. Fetch a
  fresh snapshot after an update instead of retaining a live state object.

### Fixed

- Reject conflicting or invalid device IDs before assigning a Channel-99
  alarm or image to a [camera channel](docs/camera-channels.md). Raw callbacks
  and legacy channel-only notifications remain available.
- Include `cryptography` and `tzdata` in the pinned runtime dependency list.
  The base package already declared both dependencies.
- Keep conflicting Channel-99 device IDs from misdirecting alarms, calls,
  motion or status updates. A conflicting outer ID no longer overwrites
  cached messages. Raw callbacks still run.
- Reject malformed numeric codes instead of reporting false rings or calls.
- Prevent intermittent “address already in use” errors when a
  [native recording hub](docs/native-motion.md#multi-camera-python-api) mixes
  fixed and automatically assigned listener ports.
- Restore cloud live-stream setup for `apirus.ezvizru.com` and `api.ezvizru.com`
  when EZVIZ omits `authAddr` or returns a null value. An address supplied by
  EZVIZ still takes precedence.
- Preserve H.264 and HEVC pictures when a start code or NAL header spans
  multiple PES packets in a [native recording](docs/native-recording.md).
  Use the verified AAC sample rate if the program stream probe omits it.
- Give [automatic native recordings](docs/native-motion.md) up to four
  seconds after the 55-second admission cutoff to finish pending uploads
  and receive confirmations. The 60-second expiry is unchanged.
- Preserve repeated HEVC parameter sets after large pictures in confirmed
  [native recordings](docs/native-recording.md), including pictures split
  across multiple PES packets.
- Keep changing HEVC parameter sets in [native MP4 recordings](docs/native-recording.md)
  instead of losing the replacement headers during packet copy. Unchanged
  sets keep the usual `hvc1` track.
- Allow a progressing native upload to exceed six seconds only after ticket
  admission. Keep six-second idle and pre-admission limits, cap the request at
  20 seconds and never extend the original window. Preserve the last AAC block
  when audio starts less than one block after video, without re-encoding or
  relaxing playback verification. See the
  [H80x exchange and replay checks](docs/native-motion.md#h80x-exchange-and-replay-checks).
- Stop CLI account commands before login when their token file cannot be read
  as a nonempty JSON object; an unreadable snapshot is not a fresh login.

- Recover international EZVIZ Channel-99 sessions once after supported long-link
  authentication refusals, retaining saved device keys and avoiding redundant
  push registration on reconnect.
- Include the terminal name on saved-session refresh, follow a validated
  international region handoff once, and handle HTTP and business-code
  401/403 expiry consistently.

- Preserve `imageFlipStyle` and other reported settings when changing
  [IoT Image Flip](docs/image-controls.md#iot-image-flip) by `enabled`. This now
  reads the selected feature first and refuses to write on invalid readback.
  Explicit replacement payloads still skip the read.

## v2.9.1 - 2026-12-06

### Fixed

- Preserve the original channel-specific plug switch rows in typed inventory snapshots, including power-loss recovery state. Device-wide relay behavior is unchanged ([#514](https://github.com/RenierM26/pyEzvizApi/pull/514)).
- Reject stale alarm-destination approvals if the observed configuration has changed before writing.

## v2.9.0 - 2026-12-05

### Added

- Add [cloud PTZ presets and panorama controls](docs/ptz-app-controls.md).
  Existing movement calls default to channel 1 and accept an explicit channel.
- Add resource-scoped [AI settings](docs/ai-detection.md), [camera image
  controls](docs/image-controls.md), and [app-backed camera
  controls](docs/camera-app-controls.md), including supported motion grids.
- Add helpers to [upload and manage custom alarm recordings](docs/audio-controls.md).
  The SDK sends supplied audio without recording or transcoding it.
- Add [CP2 settings](docs/pagelist-state.md#cp2-screen-and-wi-fi-sleep-controls)
  for screen brightness, timeout and Wi-Fi sleep mode. Only reported settings
  on the selected device are writable; an acknowledgement is not readback.
- Allow an explicit chime write channel on HP5/HPD5 indoor monitors.
  [Intercom helpers](docs/intercom.md) preserve the observed chime fields.
- Expose numeric cloud rejection codes as `EzvizApiError.code` on devconfig
  writes and other operations using the shared response checks. Existing
  `PyEzvizError` handlers and retry behavior are unchanged.
- Add an opt-in [LAN alarm listener and decoder](docs/ha-lan-alarm.md) for
  integrations, plus a metadata-only receiver CLI. The two verified Air husky
  upload layouts identify channel-one motion, not unique incidents or motion end.
- Add a getter and explicitly confirmed setter for the camera's primary IPv4
  alarm destination. Starting a listener does not change this setting.
- Add pure-Python LAN network diagnostics for DHCP, IPv6 mode, IPv4 DNS
  servers and the configured HTTP port. See the [LAN guide](docs/lc1c-lan-commands.md#read-network-diagnostics-verified-on-air-husky).

- Add port-8000 LAN controls for camera-name position, timestamp date/hour
  format and weekday display. Read and edit motion areas, positive sensitivity
  levels and individual local arming intervals. See the
  [LAN guide](docs/lc1c-lan-commands.md#motion-arming-schedule) for verified
  device layouts and limits.

- Add a direct-local basic-info query for camera identity and firmware on port 9010.
- Add IPC capability discovery, current imaging-mode reads, grouped picture adjustments,
  scheduled day/night imaging, 50/60 Hz anti-flicker control, white-balance lock,
  normal and expert noise reduction, automatic day/night thresholds and filter time,
  WDR strength, backlight region, configured gain and automatic exposure ceiling
  controls to the port-8000 LAN client. It can also read the microphone noise
  filter, toggle the camera-name overlay and move the timestamp.
- Add an explicitly confirmed LAN camera reboot that checks device identity and
  never retries a lost acknowledgment. See the [LC1C command and evidence guide](docs/lc1c-lan-commands.md).

- Add opt-in Beans View account and channel-99 push support via
  `EzvizClient(..., brand="beansview")` or CLI `--brand beansview`. Branded
  push registration, saved keys, and MQTT topics stay separate from EZVIZ (#486).

- Add weekly scheduled-light window editing and smart-outlet weekly timers,
  countdown, and energy history. Window edits preserve sibling windows.
- Add a guarded vehicle-lingering duration setter for cameras reporting a
  single standard parking rule 10. Multi-rule configurations remain read-only.
- Add camera helpers to read, set, or clear the sunrise/sunset lighting
  location without changing scheduled brightness or weekly timer windows.
- Add guarded per-event recording control for active Video/1 detection algorithms
  on cameras with working storage and an eligible recording mode.
- Add Android-backed battery telemetry and health, capability-aware work modes
  and Custom schedules, timed wake-up and time-lapse, charge history and
  remaining-life estimates, Peak mode, and battery accessory management.
- Add Android-backed intercom and RF-chime speaker volume helpers and the
  doorbell Talk Mode picker.
- Add capability-aware warning-tone options and a checked setter, an existing
  warning-sound plan toggle, and base-station siren enable/duration controls.
- Add explicit experimental Talk route selection: existing local-direct AAC,
  opt-in ordinary legacy relay with documented weak protection and a separate
  BC1C AAC send/receive check, and an explicit incomplete P2P/DTLS route. No automatic
  fallback, microphone capture or secure camera-identity claim.
- Add pure-Python LAN two-way talk for the supported H9c AAC profile, with
  caller-supplied encoded audio and no vendor SDK or media-tool dependency.
  A CV310 Husky speaker check also passed at the operator's existing 90% volume,
  after accepting its older login layout; a separate incoming recording was
  decoded and operator-confirmed. Concurrent duplex and remote release remain
  unqualified. Status labels report
  `h9c_profile_cv310_send_receive_checked` and `bc1c_aac_send_receive_checked`,
  not whole-model or secure-media qualification. No automatic volume change.

### Changed

- Reduce redundant inventory and alarm polling with [scoped device
  reads](docs/pagelist-api.md) and bounded alarm prefetch.
- Update the PyCryptodome dependency lock.
- Share the experimental relay's cancellation-aware unit wait between send
  pacing and final close, without changing its no-replay or deadline policy.
- Centralize explicit audio-code validation for media assembly, PCM encoding
  and finite paced exchanges; malformed source labels fail consistently.
- Separate experimental PR review readiness from the broader release matrix,
  and consolidate current hardware observations in the Talk route guide.

### Fixed

- Fix [UnifiedMsg alarm history pagination](docs/unified-message-list.md).
  When paging manually, pass the last row's raw `time` as `end_time`, not
  its `msgId`.
- Do not acknowledge a rejected v3 operation just because the same response
  also contains legacy `resultCode: 0`. Legacy-only responses are unchanged.
- Read HP7 Do Not Disturb from the alarm suppression flag when the main flag
  is absent. Keep string `"0"` distinct from `"1"` in push-notification status.
- Omit CAS response bodies, keys and operation codes from debug logs and
  result representations. Missing or incomplete CAS sessions now raise
  `EzvizApiError` with the numeric CAS result in `code`, when provided.
  No credential retry or change to the raw response API.
- Correct the V30 network interface stride and address fields on the qualified
  492-byte layout. The legacy `nfs_ip` is empty (no such field in this layout);
  the retained, potentially sensitive raw configuration is omitted from repr.

- Report camera alarm notifications as off for global defence status 32, matching Android.

- Keep HP5 and other camera status readable when the device reports an
  unknown alarm sound mode; retain the raw status value (#497).
- Match Android audio key/value and audition query encoding and send the
  complete wired-chime form.
- Release relay sockets and key references when final pacing is interrupted,
  preserving the caller's original exception. Interrupted connection setup
  also closes its socket without trying another address.
- Preserve the first complete experimental relay Talk response header through
  cleanup and include its numeric fields in generic startup errors. No reply
  bodies or credentials are exposed, and rejection, retry and fallback policies
  remain unchanged. This improves intermittent-start diagnostics, not hardware
  qualification or battery wake-up behavior.

## v2.8.0 - 2026-11-24

### Added

- Add channel-aware camera switch writes and readback, with dedicated People
  detection and all-day recording endpoints. Existing generic switch methods
  retain their behavior.

### Fixed

- Detect incomplete or inconsistent EZVIZ device inventory pagination rather
  than publishing a partial device snapshot.

### Changed

- Update the PyCryptodome dependency.

## v2.7.0 - 2026-11-22

### Added

- Automatically detect encrypted MPEG-PS video headers during live playback.
  Startup probing is bounded by time and bytes, reuses the same connection,
  and preserves explicit header overrides.

## v2.6.0 - 2026-11-21

### Added

- Add a closeable live MPEG-TS reader for integrations, with bounded startup
  and teardown, cloud MPEG-PS and supported RTP playback, and explicit cloud
  substream selection. Home Assistant integrations must opt into this API.

- Add immutable reported camera channels, app-backed point routing, explicit
  notification-channel normalization and strict batch image-channel selection.
  Keep routing/framing out of Home Assistant adapters, with no implicit I/O,
  background consumers, guessed RTSP paths or last-lens image fallback. Existing
  positional image APIs remain compatible. See [camera channels](docs/camera-channels.md).

- Local PTZ over the command port: `HCNETSDK_COMMAND_PORT_PTZ_CONTROL_COMMAND_ID`
  (`0x00030203`), `hcnetsdk_ptz_control_command_port_template`,
  `HcNetSdkPurePythonClient.ptz_control` and `lan ptz up|down|left|right`. The body
  tail is channel, signed command and speed; a stop is sent as `-(command + 1)`.
  Observed on a CS-C6N-R101-1G2WF. The CLI bounds the run time and always sends
  the stop; an acknowledgment does not establish that the camera moved. The
  duration counts from when the start frame is written, and a late or lost start
  acknowledgment does not delay the stop: `ptz_control` and `execute_template`
  take `on_sent` and `ack_timeout` for this, plus `deadline` to bound a whole
  call. Each CLI stop attempt is bounded by `--timeout`.

### Fixed

- Enforce the 1 MiB CAPTCHA decoded-body limit during HTTP streaming, stopping
  on the first excess chunk instead of buffering against the shared 8 MiB
  bootstrap cap. Other scoped requests keep their 8 MiB limit. This is response
  limit hardening, not behavior-neutral cleanup; no retries or delivery are added.
- Explain when no usable bound phone is reported for SMS/phone verification,
  without sending a message or silently switching to email.
- Revalidate retained MFA delivery selections after channel discovery refreshes,
  blocking withdrawn methods before login, push migration or message delivery.
- Reject changed or missing saved channel-99 feature identities during CAPTCHA
  reauthentication before replacing credentials or persisting push state.

### Added

- Human-completed image CAPTCHA recovery for login and MFA delivery requests,
  with ephemeral context-bound handles, explicit cancellation, bounded image
  fetches and CLI prompts. No automatic solving or replay after failure.
- Explicit regional/business MFA channel discovery. Server-advertised voice,
  WhatsApp and Zalo require a usable phone and current-region policy before
  selection; preserve the app's separate delivery/login channel mapping.

### Fixed

- Do not block reported MFA email/SMS contacts merely because a login challenge
  also advertises terminal/security verification alternatives. Use the app's
  channel-aware unlogin code-request API for metadata-backed contacts, preserve
  the metadata-free legacy path, and stop on request-side CAPTCHA challenges.
  Keep token-only recovery app-required; no temporary token is persisted.

- Use the app-compatible RSA-wrapped password on `login/v6`; distinguish
  incorrect credentials (`1226`) from public-key, system-clock and lockout errors.
  Key fetch/encryption failures no longer silently downgrade to v5. Explicit
  `EzvizClient(..., login_api="v5")` remains for known legacy regions. Fixes #401.
- Preserve MFA codes as strings, including leading zeros and `000000`, and
  accept explicitly selected SMS/email channels. Separate challenge, request,
  submission and explicit resend; never automatically resend during submission.
  Contact metadata stays in memory, not exported tokens. See
  [authentication and recovery](docs/auth/login-recovery.md) for compatibility
  changes, stable error reasons and app-required recovery flows.

- Validate MFA channel/contact selections atomically and report code-request
  acceptance only for the active contact. Changed server contact metadata does
  not automatically resend a code.

### Changed

- Share login/push-migration authentication preflight while preserving intentional
  web-to-Android identity replacement. Keep immutable regional channel grants
  separate from ephemeral contacts/request receipts; use typed CAPTCHA contexts
  and named forward-only CLI challenge stages with the same image/OTP limits.
- Harden channel discovery, CAPTCHA and code requests with one-attempt HTTP
  cleanup/redaction and total deadlines including token-lock wait and response
  processing. Reject HTTP redirects without following them; no new retries or
  message delivery are introduced. See the authentication guide for exception
  compatibility and deadline semantics.

- Share CLI verification handling between account login and push migration,
  separate challenge actions from side-effect-free login error classification,
  use a bounded regional redirect loop, and reuse static error/key lookup tables.
  Request limits, RSA/key refresh behavior and public authentication options remain
  unchanged; no key caching or automatic retries are added.

## v2.5.1 - 2026-11-16

See [release notes](docs/release-2.5.1.md).

### Fixed

- Match the retained app's complete point-PTZ payload, including `zoomType=zoomIn`,
  and reject boolean/non-numeric coordinate inputs before transport. Preserve
  normalized 0–1 bounds, existing route defaults/overrides and error propagation.
  See [point PTZ contracts](docs/ptz-point-control.md).

## v2.5.0 - 2026-11-15

See [release notes and compatibility changes](docs/release-2.5.0.md).

### Added

- Add non-camera `DBScreen` monitor snapshots and capability-qualified intercom
  relay, chime and nameplate-light helpers. Preserve reported resource indices,
  compound-setting siblings and ordinary doorbell scales; never try a different
  relay after rejection.
- Normalize evidenced doorbell/lock-unlock events without translated names or
  credential identity guesses. Add opt-in, bounded intercom history with isolated
  non-auth failures and a reserved polling budget. See [intercoms](docs/intercom.md).

### Fixed

- Match the app's unified ring subtype fallback and preserve channel-99 alarm
  customerType/subType metadata. Decode call and JSON-control notifications with
  their own layouts; retain historical standard-alarm aliases and keep unknown
  CSV layouts opaque. Invalid notifications no longer stop the push worker.
- Reuse the category-based chime range (DBScreen 0–7, BDoorBell 0–100) rather
  than deriving volume scale from relay capability. Share the strict relay gate
  across discovery and commands; missing history lists are not successful polls.
- Do not interpret known ringing/unlock alarm codes as motion. Existing generic
  alarm behavior is retained for unclassified codes.

## v2.4.0 - 2026-11-14

See [release notes](docs/release-2.4.0.md).

### Added

- Decode clear or encrypted `hikpic`, `hiklittlepic` and `mutichhiklit`-family
  envelopes alongside `mutichhikpic`, with route-specific declared bounds and
  auxiliary-data handling. Structured `decode_image_records` output preserves
  channel IDs, repeated records, opaque headers/trailers and bounded detection
  footer data; existing bytes-returning APIs remain available.
- Add explicit `ImageKeyMode.HEX` for 16-byte raw hexadecimal image keys and
  caller-owned text `key_candidates` selected by the embedded hash. No key-mode
  guessing, default-password fallback, credential persistence or key rotation is
  performed. See [image decoding](docs/image-decryption.md) for support limits.

### Fixed

- Restrict JPEG frame splitting and heuristic composite cropping to JPEG-signatured
  payloads, preserving already recognized PNG records whose pixel data happens to
  contain JPEG marker bytes. Non-JPEGs are not guessed to contain multiple lenses.
  This is a decoder dispatch guard, not evidence of PNG cloud snapshot responses.
- Unpack clear multi-image envelopes and select concatenated/composite JPEG
  lenses even without a password. Channel-indexed records require an exact
  channel/occurrence instead of silently returning another lens.
- Size text AES keys after UTF-8 encoding, matching the app's 16-byte truncation
  and zero padding. ASCII behavior is unchanged; non-ASCII device credential
  acceptance remains firmware-dependent and is not claimed by synthetic tests.
- Parse length-delimited `mutichhikpic` image records before AES decryption so
  opaque inter-record bytes and trailers are not mistaken for ciphertext. Validate
  record/block bounds, encryption magic and alignment; retain password and PKCS7
  padding checks and fail the whole response on malformed later frames. Unknown
  metadata and declared trailer bytes remain opaque; no fixed trimming or padding
  bypass is used. Legacy unframed image handling remains compatible.

## v2.3.0 - 2026-11-14

See [release notes](docs/release-2.3.0.md).

### Added

- Add application-independent audio, capability, port-security, linked-tracking,
  intelligent-app and multi-lens image helpers, with an optional `images` extra
  for Pillow ([#438](https://github.com/RenierM26/pyEzvizApi/pull/438)).

### Fixed

- Retain visited decoded port containers during traversal so reused Python object
  IDs cannot hide later JSON-encoded siblings as false cycles.
- Preserve sibling settings in microphone writes instead of inventing speaker
  volume 100; reject missing microphone configuration and non-finite writes.
  Preserve enclosing port-enable flags and unknown fields in fresh/cached port
  updates, and avoid splitting EXIF thumbnails into separate JPEG frames (#438).

### Changed

- Organize device helpers into focused capabilities, metadata, ports, tracking
  and lens modules. Keep `devices.controls` as a compatibility facade with the
  same public objects and call signatures.
- Share port-payload traversal while preserving normalized-read versus lossless-
  write projections, wrapper precedence, enable hints and detached write objects.
- Decode audio configuration once per operation, reuse shared JSON/scalar
  conversion where compatible, and retain distinct chime/voice/microphone rules.
- Explicitly close decoded images and cropped frames after multi-lens processing;
  preserve decode fallback and error propagation without changing global Pillow
  policy. No new device commands are introduced by the refactor.

## v2.2.0 - 2026-11-14

### Fixed

- Preserve the primary HTTP error cause when both modern PUT and legacy POST
  switch endpoints fail. Consumers can distinguish primary permission denials
  and gateway timeouts without mistaking the fallback status for the first
  request. Fallback success, API errors and cache update semantics are unchanged.

## v2.1.0 - 2026-11-14

See [release notes](docs/release-2.1.0.md).

### Fixed

- Select the explicitly advertised `Video` resource for `BDoorBell` intercom
  gate/door actions instead of an unrelated first resource such as `global`.
  Reject ambiguous intercom video routes before IO; retain legacy routing for
  other device categories or discovery data without a `Video` entry. Candidate
  correction for [#432](https://github.com/RenierM26/pyEzvizApi/issues/432);
  physical HPD7 confirmation remains pending.

### Added

- Support opt-in persisted client identities through `feature_code` on
  `EzvizClient`, `MQTTClient` and `EzvizCAS`, with a read-only
  `EzvizClient.feature_code` property. Applications can persist the identity before
  first login and reuse it after container MAC changes; the SDK does not manage
  identity storage. See [persisted client identity](docs/auth/persisted-client-identity.md).
- Preserve MAC-derived identity defaults when no identity is supplied. Saved
  channel-99 credentials must still match the selected identity; this does not
  bypass token expiry, revocation or MFA requirements.

## v2.0.0 - 2026-11-08

See [upgrade and release notes](docs/release-2.0.0.md).

### Push migration (breaking)

- Replace obsolete push registration with channel-99, durable complete-token
  persistence through `on_token_updated`, and worker health monitoring through
  `raise_if_failed()`. Polling remains independent of push.
- Reauthenticate when the host MAC-derived push identity changes.

- Expose the existing LAN-only RTSP service control as `lan rtsp status|enable|disable`
  with private-file credentials, preservation of unrelated services, strict switch
  validation and configuration read-back. No cloud fallback or automatic write
  retries; configuration success does not establish streaming support. Document
  canonical SDK imports and credit @cgaspard3333's C3X observations in issue #345.

- Align plug channel selection and firmware status with the native app: explicit
  device channel0 cannot be overwritten by other channels; positive update codes
  report availability; reboot/wait/download remain in progress. Expose normalized
  firmware status/phase consistently across device families, leaving unknown and
  model-specific phase meanings unguessed.

- Add bounded `poll_devices()` with immutable typed snapshots, detached dictionary
  adapters, per-device health and pure family selectors; keep legacy loaders intact.
- Preserve unknown detector semantics and isolate malformed device renders without
  losing current siblings or silently declaring retained data fresh.


- Add read-only gateway-linked Detector support and `load_detectors()`, based on
  Simone Rescio (@srescio)'s [PR #99](https://github.com/RenierM26/pyEzvizApi/pull/99).
  Parse contact, water, siren, battery and radio properties from `FEATURE_INFO`;
  keep detectors out of camera status/alarm-prefetch paths.

- Use typed LAN/cloud recording route configurations and transfer limits;
  LAN-only catalog/batch commands no longer construct an account client or
  load account tokens. Existing batch arguments and receipts remain compatible.

- Separate recording catalog values, cloud discovery, batch orchestration and
  manifest persistence while retaining existing imports and receipt formats.

- Share native LAN SD login/logout ownership and route-neutral clock/validation
  helpers without changing wire selectors, playback parsing or public entrypoints.

- Add account-free native LAN SD recording discovery and route-tagged catalogs,
  with finite search bounds and explicit channel/timezone handling.

- Add cloud SD catalog snapshots and resumable sequential batch downloads over LAN, cloud relay, or both, with explicit timezone, bounded catalog queries and hash-verified receipts.

### LAN SD downloads

- Add account-free LAN SD recording downloads (`save clip --source local-playback`,
  `LocalPlaybackClipSource`, `download_lan_sd_recording`) using explicit camera
  IP/device credentials and UTC-to-camera-timezone selectors. Bounded native
  completion, complete MPEG-PS/PTS validation and atomic path publication;
  existing live/cloud routes remain unchanged.


### Documentation

- Reorganize the README and task-based guides, index all documentation, and
  separate current guidance from pinned research/qualification evidence.
- Correct CLI syntax, canonical import ownership and HA push prerequisites;
  add offline documentation link/anchor/CLI checks to CI.
- Keep one Unreleased section for release preparation and move the misplaced
  alias-removal note into that section.

### Breaking compatibility changes

- Remove 66 unused flat module aliases; canonical replacements are listed in
  `docs/module-map.json`. Old imports and pickles through removed paths break.
- Remove the two redundant streaming legacy facades and the unused
  `EzvizCamera.alarm_detection_sensibility()` alias; use
  `alarm_detection_sensitivity()` instead.
- Keep only HA-required exports in `feature`, `mqtt`, `utils` and `test_cam_rtsp`.
  Client methods, status keys, root public exports and CLI commands are unchanged.
- Move repository tests, tools and examples to canonical imports; see
  `docs/ha-compatibility.md` for the pinned consumer contract.

### HA native validation

- Add an opt-in temporary HA integration with a loopback-capability HTTP source,
  explicit track config flow, bounded admission and joined unload/disconnect cleanup.
- Verify real HA H.264/AAC and HEVC/AAC HLS ingestion in an isolated pinned runtime.
- Keep original native callback failures sticky across backend retries and hide
  private callback exception text from native-library error printing.

### Fixed

- Bound stream reads, startup, keepalives, and shutdown to capture deadlines; make rapid local receiver-port reopen safe without reusable Windows bindings.
- Share RTP/IDMX processing and FFmpeg cleanup across stream paths and expose grouped typed clip options; use the canonical imports documented in the module map.
- Auto-select cloud resources for multi-lens cameras, refresh stale local/ECDH routes, and use automatic local NAL-header detection and clean-window recovery.
- Preserve MFA codes across region redirects.
- Reject empty, incomplete, discontinuous, or ambiguous bounded cloud RTP video with typed errors instead of publishing partial output. Retain explicit `no_media`/proxy HTTP 502 when upstream delivery is unavailable.
- Reject materially truncated timed decrypted cloud MPEG-PS clips with `EzvizIncompleteMediaError`; privately stage bounded cloud saves to preserve existing destinations on capture/remux failure.

- Preserve valid UTC alarm epochs when DST-localized or stale companion strings
  disagree with a camera's configured offset. Retain local-clock-encoded epochs
  only when corroborated by the companion wall clock. This addresses mixed
  epoch/string cases related to #314; string-only fixed offsets cannot identify
  a DST timezone and are not guessed from the host.

- Correct the native SD selector clock contract: keep public UTC inputs and add
  an explicit playback timezone (CLI, typed source and copier), reject ambiguous
  DST ranges, and expose effective native selectors. Native `Z` is literal, not
  proof of UTC; default UTC behavior is retained without host-local guessing.

- Preserve existing SD download paths on write/flush/replace failures with
  same-directory atomic publication; spool transport and output staging to disk.
- Expose SD relay refusals as `EzvizPlaybackNegotiationError.result_code`
  without automatic retries or assumptions about code 6520.
- Share MPEG-PS/AAC helpers and playback budgets/range validation while retaining
  compatibility imports and the whole-range omitted-duration default.

- Extract pure SDK/client/packet responsibilities and command-specific CLI builders; share device helpers and make resolver ownership explicit.

- Bound scoped bootstrap HTTP caller waits and response sizes; collect pagelists iteratively with progress guards.

- Bound RTSP authentication framing and I/O, close sockets deterministically, and retain the legacy import path.

- Handle non-finite number/time values and invalid offsets, validate image padding, and honor empty diagnostic tails.
- Extract coherent utility implementations while preserving legacy helper imports.

- Preserve offline status and tolerate malformed device records; validate API objects and omit raw response values from client errors.

- Require positive integer packet/byte counts and finite numeric durations in typed capture limits.

- Reject application-level lock, unlock and PTZ command failures instead of reporting API acceptance.

- Preserve exact source PTS during development-only AAC sample-format conversion, including 90-kHz timestamps not representable on the 16-kHz sample clock.

### Added

- Cloud-mediated SD-card playback download via `save clip --source cloud-playback`
  and `CloudPlaybackClipSource`, adapted from Alejandro Dirgan (@adirgan)'s PR #266,
  with explicit UTC ranges, bounded transfers, media-span verification and
  output preservation on capture failure.

- Optional PyAV 19 continuous local MPEG-PS source owner with incremental video decryption, current-session PES-ID H.264/HEVC plus AAC stream copy, bounded output credits and joined sync/async cancellation. No implicit session duration cap, player or listener; an HA-hosted route and frontend validation remain separate work.

- Read-only explicit fleet capability inventory with redacted reports, separate saved-sample codec/decode evidence, and finite headless H.264/HEVC plus AAC track-copy output for Home Assistant adapter development. Continuous native SDK-to-HA delivery and frontend compatibility remain unverified.

- Explicit attended `two-minute-gaps` LAN profile with fixed single/cumulative padding bounds, shared A/V credits, distinct evidence binding and isolated full source/padding verification; existing default and strict two-minute profiles are unchanged.

- Explicit development pending-capture API audio-gap integration with earlier padding targets, unchanged original media targets, shared bounded lookahead credits and separate verified padding receipts; attended launcher defaults remain strict.

- Development-only scheduled audio-gap output adapter with separate padding/source targets, byte acknowledgements and retained cancellation ownership; not enabled by default in live A/V playback.

- Development-only constant-state whole-block audio-gap planner with explicit single/cumulative padding budgets, exact source/PCM verification and transactional decisions; no padding is written and playback defaults remain unchanged.

- Opt-in standalone local A/V host-submission scheduler with one shared source-derived host anchor, bounded independent video/PCM jobs and explicit output/cleanup receipts; not physical synchronization or a camera connector.

- Development-only standalone local HEVC/AAC timeline planner with exact-rational lens pairing, one shared source origin, explicit unmatched pictures and preserved audio gaps/overlaps.

- Developer-only bounded per-attempt decoder backend summaries and an offline raw-event audit, with explicit pending-attempt and completeness diagnostics.

- Explicit parsed-frame app-compatible HEVC/AAC playback timing and stream-copy remux helpers, with per-session track origins, configured discontinuity repair and paired-picture reuse. Includes an explicit `app_relative_clock` opt-in for bounded single-source native HEVC/16 kHz AAC live capture, with strict provenance checks and staged high-level output. The typed native app-relative profile accepts explicit HEVC parameter-set decryption for encrypted SDK streams. Default timestamp policies are unchanged.

- Camera-negotiated PlayM4 stream-header descriptors, field-specific SDK codec/FPS/bitrate normalization, and bounded caller-owned discovery reuse for automatic live playback.
- Explicit native LAN discovery login profiles, including verified TLS command-port transport, without credential enumeration or cloud dependencies.

- Read-only, cloud-free `discover_hcnetsdk_stream_details()` and `HcNetSdkPurePythonClient.stream_details()` queries for camera-reported main/sub configuration and supported profiles, retaining each resolution's dimensions and associated frame-rate/bitrate limits.
- Metadata-first automatic streaming (`source="auto"`, `AutoClipSource`, and context-managed `open_stream`), with capability-guided local protocol selection and pre-output connection fallback to cloud.
- A strict offline playback policy using caller-supplied local credentials; no account discovery, registration, key renewal, or cloud fallback. Explicit legacy/ECDH sources also accept supplied credentials.

### Fixed

- Keep compressed-reference codec prerequisites across long native selection gaps without copying explicitly unselected outputs; preserve delayed-output identity and strict selection/checkpoint guards. Collapse identical native header observations while rejecting conflicts.

- Release unused reference-capture snapshot copies after the final permitted pair is fully emitted, preserving pending and partially emitted selections. This does not claim to fix the intermittent native decoder failure.

- Isolate MPEG-PS clear-header H.264/HEVC decryption state by video stream, preserve timestamped AES continuations across interleaved audio, and recognize new-picture parameter sets without weakening legacy tail-lookalike safeguards.

- Detect repeated legacy RTP/PS on ECDH-requested sessions and report an actionable protocol mismatch instead of generic no-media; add a bounded, sanitized `probe_local_stream` API with explicit source recommendations.

- Remove the native one-byte prefix from unfragmented local MPEG-PS records, restoring Gate video continuity and AAC without trimming received media.
- Keep IDMX video, audio, and metadata sequence counters independent when native transport provenance and the fixed RTP source marker are present; preserve shared-counter continuity checks for ordinary RTP.
- Use encoded HEVC timing for native media-wrapper records instead of assuming a 90 kHz clock or forcing 25 fps.
- Parse X80 one-byte-prefixed RTP records and remove declared padding before HEVC decryption, preventing fragment-tail corruption and retaining supported AAC.

### Changed

- Recover expired push-only HTTPS sessions before registration retry; expose fatal persistence/recovery failures through `MQTTClient.raise_if_failed()` and stop automatic retries.
- Handle invalid saved channel-99 identities inside the CLI error boundary and use Paho's public callback-enum import for current type checking.

- Stop publishing application replies to direct channel-99 JSON notifications; those replies cause the live broker to disconnect immediately after event delivery.

- Return independent token snapshots, retain the Android profile on HTTP-session reset, and install CLI persistence before authentication. CLI token writes are atomic/private and fail explicitly; MQTT migration handles MFA directly.
- Add Python 3.14 to the CI test matrix.

- Use the host MAC-derived `FEATURE_CODE` consistently for login, push and CAS; saved channel-99 credentials from a different host identity require a fresh login.

- Replaced legacy push HTTP registration with Android channel-99 LBS/MQTT negotiation and reconnect handling. Existing push users must migrate with `EzvizClient.enable_channel99()` and provide a durable token persistence callback; see [the migration guide](docs/channel99.md).
- Save rotated credentials through `on_token_updated` before service discovery and preserve the existing device ID during push-key renewal. Channel-99 requires Paho MQTT 2.0 or newer.

### Added

- Added credential-free channel-99 worker/session diagnostics for integrations to report connection, retry, acknowledgement, and fatal-error health without exposing endpoints or identities.
- Added HCNetSDK `NET_DVR_STDXMLConfig` request-shape helpers and local EZVIZ ISAPI builders for `servicesSwitch`, `connectMode`, and `netConfigAndVoiceFileUpload`.
- Added HCNetSDK local PTZ and preset request-shape helpers based on the EZVIZ Android `ptzControlLan` mappings.
- Added HCNetSDK `NET_DVR_GetDeviceAbility` request-shape helpers, EZVIZ LAN ability XML builders, and PTZ ability parsing.
- Added HCNetSDK local device soft/hardware and playback-conversion ability request/parsing helpers.
- Added HCNetSDK `NET_DVR_GetDVRConfig` / `NET_DVR_SetDVRConfig` request-shape helpers for local Wi-Fi, EZVIZ access-domain, audio, video-coding, video-effect, WDR/backlight, day/night, image/OSD, disk, and user-password settings.
- Added HCNetSDK `NET_DVR_FormatDisk`, `NET_DVR_GetFormatProgress`, and `NET_DVR_CloseFormatHandle` request-shape helpers for local SD-card format flows.
- Added offline SADP activation and network-parameter request/result helpers for EZVIZ LAN batch flows.
- Added HCNetSDK `NET_DVR_SetupAlarmChan_V30` / `V41`, `NET_DVR_CloseAlarmChan_V30`, and `NET_DVR_SetSDKLocalCfg` request-shape helpers.
- Added offline HCNetSDK lifecycle/error/version/logout helpers and SADP discovery/logging/V40 network-edit request-shape helpers.
- Added offline HCNetSDK `NET_DVR_FindFile_V30`, `NET_DVR_FindNextFile_V30`, and `NET_DVR_FindClose_V30` request-shape helpers for LAN playback file search.
- Added offline HCNetSDK playback-by-time, playback-control, capture, and local file-download request-shape helpers for LAN playback flows.
- Added offline HCNetSDK playback callback and playback secret-key request-shape helpers for LAN playback flows.
- Added direct EZVIZ LAN `servicesSwitch` setter helpers for changing individual local switches such as `web` while preserving the rest of the current state.
- Added a pure-Python HCNetSDK command-port control client for generated login/control calls, including `NET_DVR_GetDeviceAbility` execution without native HCNetSDK libraries, trace-backed `NET_DVR_STDXMLConfig` execution, and `servicesSwitch` GET/state/SET helpers that preserve existing switch fields before PUT.
- Added trace-backed pure-Python `NET_DVR_GetDVRConfig` command-port helpers for binary config reads, including the app-observed `GET_HD_CFG`/`NET_DVR_HDCFG`, Wi-Fi AP-list, and camera-parameter `NET_DVR_CAMERAPARAMCFG` paths.
- Added trace-backed pure-Python DVR config reads/parsers for Wi-Fi connection status, audio input, audio output volume, video compression, and image/OSD picture config.
- Added compatibility-preserving native accessors for all traced `NET_DVR_COMPRESSION_INFO_V30` blocks and `NET_DVR_PICCFG` video/image/OSD fields.
- Added the sidecar-traced read-only `NET_DVR_PICCFG_V30` command-port alias and a legacy picture-config client convenience method.
- Added pure-Python client convenience methods for trace-backed DVR config reads that return typed parser results directly.
- Added a typed pure-Python `NET_DVR_HDCFG` parser and client convenience method for traced local storage config reads.
- Expanded the traced `NET_DVR_HDCFG` parser with decoded disk-table entries and malformed table validation.
- Accepted live command-port size-word variants across traced size-prefixed DVR config parsers, and decoded binary IPv4 fields in traced `NET_DVR_NETCFG_V30` responses.
- Expanded the traced `NET_DVR_CAMERAPARAMCFG` parser with the remaining video-effect bytes exposed by the native structure.
- Added compatibility-preserving `NET_DVR_CAMERAPARAMCFG` accessors for traced WDR, day/night, and backlight fields.
- Added the trace-backed command-port mapping for read-only `NET_DVR_WIFI_CFG` reads, plus a non-secret summary helper that avoids decoding credential-bearing fields.
- Added trace-backed command-port mappings for read-only network and record-schedule DVR config reads.
- Added trace-backed command-port mappings for read-only time, NTP, and device V40 DVR config reads.
- Added typed pure-Python parsers and convenience reads for traced DVR time, NTP, and device V40 config.
- Added a typed pure-Python parser and convenience read for traced DVR network config.
- Added a typed pure-Python parser and convenience read for traced DVR record schedule config.
- Added a trace-backed command-port mapping for read-only EZVIZ access DVR config reads, plus a non-secret summary helper that avoids decoding access/security strings.
- Added a redacted typed pure-Python parser and convenience read for traced EZVIZ access DVR config flags, domain, and network mode.
- Added typed pure-Python parsers and convenience reads for safe HCNetSDK `AccessProtocolAbility` and `VideoPicAbility` XML fields.
- Added a typed pure-Python parser and convenience read for safe HCNetSDK `AudioVideoCompressInfo` stream/audio ability fields.
- Added a typed pure-Python parser and convenience read for safe HCNetSDK `CAMERAPARA` image/front-parameter ability ranges.
- Added pure-Python client convenience reads for safe HCNetSDK soft/hardware, playback-conversion, and PTZ ability fields.
- Added binary-confirmed command-port mapping plus decoded and summary helpers for `NET_DVR_USER_V30` user/password/right-table reads; decoded password bytes are hidden from default object reprs.
- Added APK-matched HP7/doorbell helpers for `REMOTE_UNLOCK`, parsed `ChimeMusic` status optionals, chime type/duration info, and the chime indicator-light switch.
- Added local SDK ECDH public-key preview support, ChaCha20 stream decoder helpers, and client/CLI MPEG-PS dump paths for encrypted local LAN media paths.
- Exposed local SDK ECDH stream helpers through the generic `local_stream` namespace while keeping the focused ECDH implementation module available.

### Fixed

- Route local and cloud RTP/IDMX media by descriptor-owned payload types instead
  of assuming video payload type 96. Live cloud remuxing now accepts delayed and
  repeated descriptors, rejects unsafe midstream route mutations, and reports
  sanitized codec/ownership profiles without exporting additional audio codecs.

- Preserve descriptor-backed AAC-LC audio in decrypted cloud RTP/IDMX MPEG-TS
  exports. Bounded dumps and `save_clip` remux captured AAC beside H.264/HEVC,
  while the HTTP proxy streams audio through a bounded loopback FFmpeg input;
  descriptor-free or unsupported audio continues to fall back to video-only.
- Route cloud VTM MPEG-PS, MPEG-TS, and RTP/IDMX payloads through the correct
  export path. Cloud RTP H.264/HEVC is now depacketized before MPEG-TS remuxing,
  supports EZVIZ's headerless HEVC FU continuations, and works through CLI
  dumps, the HTTP proxy, and `save_clip`; incompatible MPEG-PS requests now
  fail explicitly instead of writing mislabeled bytes.
- Use cloud-specific automatic NAL-header detection for CLI `save clip`
  decryption while retaining the legacy encrypted-header default for local
  stream sources.
- Fixed `TestRTSPAuth` crashing with `UnicodeDecodeError` when a camera's RTSP
  reply contains bytes that are not valid UTF-8 (seen on an EZVIZ C8C). Replies
  are now decoded as latin-1, so realm and nonce offsets still match the raw
  bytes.
- Fixed direct-local SDK CAS bootstrapping for local SDK ECDH devices by adding
  app-style P2P session registration before local-sdk CAS lookups, with opt-out
  switches for diagnostics and normal retry-limit handling for refreshed
  sessions.
- Fixed direct-local SDK CAS lookups against EZVIZ CAS endpoints that present
  expired public TLS certificates by tolerating WebPKI expiry for the CAS socket
  only after normal TLS verification fails specifically for expiry, while still
  requiring the expired peer certificate to match the CAS hostname.
- Fixed CAS cloud request compatibility with the Android app by defaulting CAS
  XML requests to `ClientType=3`, exposing an explicit `EzvizCAS` client type
  override, and reading complete framed CAS socket responses instead of relying
  on a single partial `recv()`.

- Fixed the DVR config sidecar to exit nonzero on failed `NET_DVR_GetDVRConfig` reads before emitting output buffers.

## v1.0.5.0 - 2026-06-20

### Added

- Added direct-local SDK streaming support for cached local-SDK credentials, including CAS probing, stream bootstrap, and FFmpeg remuxing for local live-view captures.
- Added local IDMX HEVC stream handling for encrypted EZVIZ local payloads, converting media-wrapper frames to Annex B and decrypting encrypted HEVC NAL prefixes for `--decrypt-video` captures.
- Added an HCNetSDK command-port multi-socket plan backend for native-style port-8000 flows that open short control sockets before the media socket.
- Added native-Python HCNetSDK command-port login frame generation, RSA challenge decoding, login proof generation, and login-session parsing with the follow-up command auth seed.
- Added native-Python HCNetSDK command-port auth word generation, complete `0x63` control-frame generation, and reusable control-template extraction for post-login port-8000 commands.
- Added generated HCNetSDK command-port multi-socket save support, including fresh login, session-relative plan rendering, and CLI JSON loading via `--hcnetsdk-command-generated-plan-file`.
- Added built-in `app-lan-live-view` HCNetSDK command-port native-plan support for channel 1, exposed through `hcnetsdk_command_port_native_lan_live_view_plan()` and `--hcnetsdk-command-native-plan app-lan-live-view`, so app-observed LAN preview captures no longer require a separate generated-plan JSON file.
- Added a generated-plan `body_tail_transform=play_login_today` option for refreshing captured native `0x111040` play-login date words during live command-port rendering.
- Added offline `stream hcnetsdk-command-plan-generate` support to convert concrete port-8000 socket plan JSON into reusable generated-plan JSON.
- Added sanitized command-port exchange metadata, bounded command-body tail word samples, media-socket keepalive timing, sampled packet timings/hashes, and bounded IDMX/H.264 frame-shape summaries with RTP-like sequence/timestamp continuity to local stream metadata output and `save clip --hcnetsdk-command-metadata-output` for generated-plan diagnostics.
- Added sanitized H.264 Annex-B NAL-unit and IDR-window summarizers, plus an offline `stream h264-annexb-summary` CLI, for comparing native player dumps with generated command-port diagnostics without storing media contents.
- Added offline `stream hcnetsdk-command-dump-summary` support for summarizing Frida command-frame, inbound-media, and PlayM4 input dump artifacts without printing frame bodies or credentials.
- Added optional IDR-window FFmpeg decode checks to `stream hcnetsdk-command-dump-summary` so native command-port dumps can show startup corruption and later clean windows directly.
- Added `tools/apk-re/bin/hcnetsdk-command-live-check`, an owner-run port-8000 compatibility matrix runner that loads ignored inventory secrets, runs the built-in native LAN live-view plan, validates MPEG-TS output with FFprobe, and writes per-camera verdicts without exposing passwords, serials, or encryption keys.
- Added `EZVIZ_FRIDA_WITH_STREAM_TRANSFORM=1` support to the command-shape Frida runner so command-port and PlayM4 input artifacts can be captured in one native session.
- Added `EZVIZ_HCNETSDK_FORCE_PREVIEW_AFTER_LOGIN=1` for Frida command-shape diagnostics that need to route a LAN login into the native preview activity.
- Added Frida command-shape runner env injection for target and dump settings, and fixed TCP-shape fingerprint logging on Frida runtimes without `Uint8Array.slice()`.
- Added an experimental `read_first_media_immediately` command-plan flag for HCNetSDK startup-order diagnostics.
- Added an experimental `delay_after_commands_seconds` command-plan field for matching native HCNetSDK command-port startup pacing during diagnostics.
- Added an experimental `keepalive_initial_delay_seconds` command-plan field for matching native HCNetSDK media-socket keepalive pacing during diagnostics.
- Added `--hcnetsdk-h264-skip-initial-idr-windows` to drop corrupt startup IDR windows before remuxing clear H.264 IDMX command-port captures.
- Added `--hcnetsdk-h264-trim-to-clean-idr-window` to decode-check sampled startup IDR windows and remux clear H.264 IDMX command-port captures from the first clean window.
- Added `--hcnetsdk-h264-clean-idr-preroll-seconds` to overcapture before clean-IDR trimming so generated command-port clips can keep more requested clean duration after startup corruption is discarded.
- Added `--hcnetsdk-h264-clean-idr-max-windows` to raise the clean-IDR decode-check search limit for long unstable command-port startups.
- Added `--hcnetsdk-h264-wait-for-clean-idr-window` and `--hcnetsdk-h264-clean-idr-wait-seconds` to discard corrupt H.264 IDMX startup media before starting the requested capture duration.
- Added generic `--hcnetsdk-video-*` clean-window aliases so H.264 and HEVC command-port captures can use the same recovery options.
- Added regression coverage for RTP dump decryption when `--decrypt-video` is used with explicit encrypted-header codec modes.

### Changed

- Refreshed CAS service metadata only for CLI CAS flows and preserved cached-session reuse behind stricter `sysConf` checks.
- Updated RTP stream dumping so user-selected decrypt-codec modes control the decrypt offset while transport detection still drives RTP depacketizing and remuxing.
- Bumped `requests` from 2.33.1 to 2.34.2.

### Fixed

- Fixed cloud and direct-local stream timeout handling so unreachable/offline cameras raise clear `DeviceException` errors instead of leaking raw timeouts.
- Fixed direct-local encrypted-header decryption to preserve PES boundaries and avoid H.264/HEVC RTP payload overlap during stream remuxing.
- Fixed HCNetSDK command-port media framing by parsing port-8000 `$` length words as little-endian total frame lengths, and added clear H.264 IDMX remuxing for those media packets.
- Fixed generated HCNetSDK command-port `0x63` control bodies to serialize the login session id in native network order, matching auth-word generation and avoiding no-body `0x1e` responses.
- Fixed bounded local-stream capture duration accounting so generated-login/bootstrap latency does not reduce the requested media capture window.
- Fixed HCNetSDK command-port response reads to tolerate native short no-body ack headers used during play-login draining.
- Documented and regression-tested the stable generated HCNetSDK media-step shape: plan JSON media sockets default to leaving the native `0x30000` IMKH reply on the media socket as prefix data instead of consuming it as a control response.
- Fixed clear H.264 IDMX extraction to require the native RTP payload type 96 before treating IDMX bodies as H.264 NAL/FU-A media, leaving 104/112 startup prelude records out of the Annex-B remux even when their bytes look video-shaped.
- Documented the practical generated-plan capture recipe for warning-free native-style command-port H.264 remuxes: preserve the media-prefix behavior, refresh play-login date words, and skip the first startup IDR window.
- Fixed Frida command-shape TCP fingerprint helpers to avoid global-name collisions when the stream-transform hook is loaded in the same session.
- Improved HCNetSDK command-port multi-socket errors with socket-step, frame, command id, and first-media context.
- Preserved partial HCNetSDK command-port bootstrap metadata when the media socket resets before the first packet.
- Fixed partial CAS probe writes and base64 local-SDK CAS key handling.
- Fixed HCNetSDK command-port HEVC remuxing by preserving IDMX packet boundaries, handling direct/RTP/HRUDP media wrappers, carrying HEVC parameter sets into clean IRAP probes, and remuxing raw HEVC with an explicit input rate.
- Fixed `ptz_control_coordinates()` to use the app-matched `PTZManualCtrl/CtrlPTZ3DPosition` IoT action endpoint with `positionPoint.x/y`, restoring y-axis tilt coordinate moves.
- Fixed PTZ coordinate validation to reject negative coordinate values and omitted zoom hints from point moves so focus/zoom metadata is left unchanged.

## v1.0.4.9 - 2026-05-10

### Added

- Added cloud stream bootstrap helpers for VTM pagelist metadata, VTDU token retrieval, VTM/VTDU packet framing, `ysproto` URL handling, limited stream protobuf parsing, RTP payload extraction, and transport detection.
- Added VTM server public-key extraction plus native VTDU protobuf helpers for `GetVtduInfo`, `StartStream`, `PeerStream`, and `StopStream` stream-control messages.
- Added a sanitized VTM trace harness and CLI command for live stream diagnostics without exposing packet bodies, tokens, or keys.
- Added experimental VTM stream dump/proxy CLI commands and README usage for writing VLC-friendly one-minute MPEG-TS captures by default, raw payload dumps on request, or serving a local FFmpeg-remuxed MPEG-TS URL.
- Added Hikvision/EZVIZ MPEG-PS video payload decryption for `stream dump --decrypt-video` and `stream proxy --decrypt-video`, covering battery-camera streams that keep the VTM channel clear but encrypt HEVC/H.264 NAL bodies.
- Added cloud video list/detail client helpers plus `cloud_videos` and `cloud_video_download` CLI commands for exploring and saving EZVIZ cloud clip media when the API returns a direct HTTP(S) URL.
- Added `get_camera_ticket_info()` for the `/v3/cameras/ticketInfo` ticket used by the native cloud-storage download path.
- Added pure-Python cloud `.tmp` PS/NAL decryption through `cloud_video_decrypt`.
- Added pure-Python EZVIZ cloud replay download support for regular cloud-storage `streamUrl` clips, so `cloud_video_download` can fetch encrypted `.tmp` bytes without Android tooling and decrypt them locally.
- Added SD-card playback record helpers plus the `sdcard_videos` CLI for probing the EZVIZ app's v2/common/intelligent record-list endpoints.
- Added alarm image download/decrypt helper support for EZVIZ/Hik encrypted snapshot payloads.

### Changed

- Updated CI, CodeQL, and Dependency Review pull-request path filters so tests-only changes trigger the required checks, and excluded the captured pagelist fixture from Codespell because it preserves upstream cloud/device strings verbatim.

### Fixed

- Fixed VTM tracing to parse delayed `StreamInfoRsp` packets after earlier control packets so redirects are still followed.
- Fixed encrypted alarm image detection to search the full payload for the encryption marker before deciding whether to decrypt.
- Fixed VTDU token lookup when EZVIZ service URLs return a null `authAddr` by deriving the auth host from `api_url`.
- Fixed `--decrypt-codec h264` to remain the backwards-compatible clear-header H.264 mode, with `h264-encrypted-header` for H.264 streams whose NAL header is encrypted.

## v1.0.4.8 - 2026-05-03

### Added

- Added sanitized full pagelist fixture coverage for `get_device_infos()` and `load_devices(refresh=False)` so the parser is tested against a realistic cloud response without live EZVIZ credentials.

### Changed

- Updated remote unlock to prefer terminal-derived bind codes from the EZVIZ terminals API while preserving legacy bind-code fallback behavior.

### Fixed

- Fixed `set_floodlight_brightness()` to accept `luminance=100`, matching the documented 1-100 range and allowing Home Assistant brightness sliders to reach full brightness/color night-vision mode.

## v1.0.4.7 - 2026-04-27

### Added

- Added manual release dispatch to the trusted PyPI publish workflow so releases can be published by running a workflow with the requested version.
- Added `codespell`, `pip-audit`, and Pyright checks to CI for extra spelling, dependency vulnerability, and static typing coverage.

### Changed

- Widened camera key/auth verification-code argument typing to accept string codes from Home Assistant forms without forcing callers to cast.
- Reworked device wrapper construction through a dedicated factory to remove client/device module import cycles while preserving existing wrapper behavior.
- Lazy-load top-level `pyezvizapi` package exports to reduce eager import graph pressure while keeping convenient imports such as `from pyezvizapi import EzvizClient`.
- Tightened `EzvizClient` JSON payload typing with a shared `JsonDict` alias and fixed Pyright-reported optional-token and MQTT-client typing issues.
- Updated release automation so the prepare step opens a changelog PR and the publish step validates, builds, smoke-tests, uploads to PyPI, and creates the GitHub release.

### Removed

- Removed the superseded manual-release workflow in favor of the trusted PyPI publish workflow dispatch path.

## v1.0.4.6 - 2026-04-27

### Added

- Modern package build checks in CI, including wheel install, CLI smoke tests, and supported Python version matrix coverage.
- Offline tests for utility helpers, feature parsing, device parsing, MQTT decoding, pagelist pagination, HTTP helpers, auth/token lifecycle behavior, camera/light/smart-plug status helpers, alarm parsing, CLI command dispatch, load-device aggregation, unified-message request building, device add/security flows, devconfig/network helpers, IoT feature/action helpers, device maintenance/admin helpers, voice/whistle/chime helpers, PTZ/panoramic helpers, camera key/2FA flows, managed-device/status/P2P helpers, time-plan/search helpers, lower-tail client helpers, CAS helpers, RTSP helpers, and MQTT demo tooling.
- PEP 561 `py.typed` marker so downstream type checkers can consume inline package types.
- Example wrappers for MQTT listening and RTSP authentication testing.

### Changed

- Added CI coverage reporting, coverage XML artifacts, and a conservative 85% coverage floor.
- Added CI `pip check` validation for both editable development installs and built-wheel smoke-test installs.
- Added release workflow wheel smoke testing with `pip check` and CLI help checks before PyPI publishing.
- Added a manual release-check workflow for dry-run package builds, optional tag/version verification, wheel smoke testing, and artifact upload before publishing.
- Added CodeQL security-and-quality scanning for Python on relevant pull requests, pushes, scheduled runs, and manual dispatch.
- Added Dependency Review checks for dependency and workflow changes, failing high-severity vulnerable dependency updates before merge.
- Documented the development validation workflow, artifact cleanup commands, and offline-test policy in the README.
- Added contributor, support, security, PR checklist, and issue-template documentation for safer reports and easier maintenance.
- Added editor and Git line-ending defaults, plus Ruff cache ignores, to reduce generated-artifact and formatting drift.
- Added package metadata links for documentation and changelog discoverability on PyPI.
- Added Home Assistant integration contract documentation for stable APIs, status payloads, auth exceptions, MQTT behavior, and release coordination.
- Limited alarm prefetching to camera devices so smart-plug/socket serials are not queried as camera alarm targets.
- Added PyPI keywords and Trove classifiers for supported Python versions, typed-package status, Home Assistant/EZVIZ discovery, and CLI/library usage.
- Consolidated package metadata into `pyproject.toml` while keeping `setup.py` as a compatibility shim.
- Restored the installed `pyezvizapi` console script via `project.scripts`.
- Replaced CLI table rendering dependency on pandas with a small stdlib formatter.

### Removed

- Removed pandas from the runtime dependency set.

## Release procedure

See [the release procedure](docs/releases.md) for version selection, changelog
preparation, publication and separate downstream integration updates.
