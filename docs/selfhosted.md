# Self-hosted LBS/DAS server

EZVIZ devices built on `ezDevSDK` (verified: **CS-T30** smart plug, firmware
V1.0.1 build 200806) expose no control port on the LAN. They authenticate to
an LBS (`litedev.<region>.ezvizlife.com:8666`), are redirected to a DAS and keep
an encrypted MQTT 3.1.1 session open, over which they push state and receive
commands. `pyezvizapi.selfhosted` implements the server side of that link so a
LAN host can replace the cloud for supported operations. It reuses the
key derivation and AES helpers in `push/longlink/`, but the device link is
not the mobile Channel-99 notification feed.

## Usage

```python
import asyncio

from pyezvizapi.selfhosted import SWITCH_RELAY, SelfHostedServer


async def main() -> None:
    server = SelfHostedServer(
        {"Q12345678": "ABCDEF"},  # sub-serial -> label verification code
        das_address="192.168.1.10",  # this host, as reachable by the device
        host="192.168.1.10",  # bind only the trusted device-facing interface
    )
    await server.start()  # binds TCP 8666 (LBS) and 8820 (DAS)
    try:
        await asyncio.sleep(30)  # wait for the device to connect
        await server.set_switch("Q12345678", SWITCH_RELAY, True)
    finally:
        await server.stop()


asyncio.run(main())
```

Redirect the device's LBS host name to that address (DNS override or NAT).
Scope the redirect to enrolled devices and restrict listener access to a trusted
device network. Do not expose these ports to the internet. The proprietary
payload encryption is not TLS.
`DeviceState` exposes `connected`, `switches` (`{type: enabled}`), `info` (the
device's `devinfo`) and `network`. `set_switch()` waits for the device's
`Result`; it raises `DeviceNotConnected` or `DeviceCommandError`, or
`TimeoutError` if the result does not arrive in time. Success acknowledges the
request; only an independent device report updates the server's switch state.

For all profiles, the command timeout covers waiting for earlier commands on
the same device, sending the request and receiving its reply. A queued call
cannot move to a replacement connection. A timeout after sending leaves the
outcome unknown. Check the device before deciding whether to retry.

`state(serial)` and `add_device()` return read-only, point-in-time
`DeviceState` snapshots. Call `state(serial)` again after an `on_update`
notification rather than caching a snapshot as a live view. The mappings are
read-only; nested device-info arrays are tuples. A missing switch key is
unknown, while `False` is a reported off value. Disconnecting keeps the last
reported values but sets `connected` to false; treat those values as stale.
If a device has been removed, `state(serial)` raises `KeyError`; a snapshot
obtained before removal remains unchanged.

## Experimental cloud recording command

A camera policy (including a report-only policy) and the settings-trial preset
can receive the C1C `1002/10` JSON `Cloud` report.
`server.state(serial).cloud_recording` is a read-only mapping of explicit
channel numbers to booleans. Missing channels are **unknown**, not OFF.
A complete valid report replaces this mapping; omitted channels are not inferred.
Invalid reports leave the last valid snapshot unchanged. Disconnect makes it
stale; a new authenticated connection clears it. This is device-reported
configuration, not subscription status, upload permission, or proof of a clip.

For **current-link evidence**, read a snapshot on the server event loop.
This works on both `SelfHostedServer` and `NativeRecordingServer` with a
camera policy or the settings trial profile. It sends nothing to the camera or
the cloud and does not grant any permissions:

```python
seen = server.recording_observation(serial, channel=1, max_age=30)
if not seen.connected:
    print("No current camera connection")
elif seen.reported_enabled is None:
    print("Recording setting unknown")
else:
    print("Camera reported", "ON" if seen.reported_enabled else "OFF",
          seen.report_age_seconds, "seconds ago")
if seen.confirmed_part_age_seconds is not None:
    print("Last confirmed video part:", seen.confirmed_part_age_seconds, "seconds ago")
```

- `max_age` is a positive finite number of seconds. Ages use the local monotonic
  clock at receipt, not a camera timestamp. Read again to refresh the snapshot.
  Evidence at or beyond the limit is absent. A report can itself be delayed:
  receipt time is **not** the time the camera sampled its setting.
- Only a valid `1002/10` Cloud report supplies a setting for channel 0 or 1.
  A new sequence can refresh the same value without a change notification.
  A retry of one of the last 32 report sequences neither refreshes nor replaces
  a newer observation. If it conflicts with the **original report for that
  sequence**, the setting becomes unknown. The historical `state()` view is unchanged.
- Only the native receiver can report video activity, on channel 1. A matching
  camera receipt for an accepted part is required. A request, HTTP success alone,
  a picture, or a command acknowledgment is insufficient. This evidence survives
  window closure on the same link; it proves neither the switch nor playback.
- Disconnect, replacement, or sending the all-day command resets both observations.
  Responses do not restore old values. A report received between send and reply
  is still visible. Never use missing evidence as an automatic re-enable trigger.

On the tested H80x, the vendor's device-level cloud storage read returned
"not supported". The retained local exchanges included enable acknowledgments
and actual video receipts but no independent Cloud switch report. An active
CloudPlay getter is **not** established for this model; do not substitute the
all-day video mode, the schedule request or the account's cached reading.

The captured C1C command writes a flag **and an all-day plan**. To request that
exact operation, grant `DeviceCapability.SET_CLOUD_RECORDING_ALL_DAY` in a
camera `DevicePolicy`, then explicitly call:

```python
# Only after an independently authorized device connection and baseline check:
await server.set_cloud_recording_all_day(serial, True, timeout=10)
# Wait for an independent report; acknowledgement alone does not update this.
reported = server.recording_observation(serial, max_age=30).reported_enabled
```

`False` requests OFF using the same plan. Both operations replace a custom
schedule with the captured channel-1 `planStatus: 3` / `00:00`–`00:00` plan;
there is no schedule-preserving toggle or schedule getter here. Use this only
when that replacement is intended. The method accepts only a boolean. No
existing preset grants this command, and receiving a report never grants it.
It sends once on the current authenticated link, with the ordinary queue/deadline
and reconnect rules. After a timeout, inspect the device rather than blindly
retrying.

Wire contract: JSON `1002/20288` with `BusiID: 3000`, `Data.Cloud` containing
channel 1, status, recordPlan and planStatus, plus an empty `Data.TypeList`.
The request uses `CmdVer: "2.0"`; only a same-sequence `1002/20289` integer
`result` under the observed V2 reply envelope completes the call. A nonzero
result raises `DeviceCommandError`. No operation code, compression field,
subscription API or account action is involved.

**Evidence boundary:** a decrypted C1C cloud/app OFF→ON sequence supplied these
JSON requests, zero-result replies and subsequent reports for channels 0 and 1.
Both channels changed despite the request naming channel 1. Transitional reports
initially held the old values; do not treat the first report as confirmation.
The cloud flow also sent a separate XML command, whose nonzero replies do not
qualify it as a working setter; this API does not send that XML command.
A separate attended C1C request-only test used the JSON-only operation through
an isolated prototype authentication adapter. A separately opted-in
[public C1C renewal adapter](native-upload.md#standalone-c1c-authentication-adapter)
is now available; this historical run was not a test of the packaged API. After
an independently checked OFF baseline, one local enable received a zero-result
reply. One authenticated native recording request (`3000/20751`) arrived
22.643 seconds after the cue marker (22.812 seconds after the reply). No
independent ON report arrived, and no upload destination was issued: zero media
objects were admitted or retained. The test receiver and temporary routing were
removed; original service was independently verified with both cloud flags OFF.

This is evidence of local command acknowledgement followed by request generation,
**not full hardware qualification**. It does not establish a reported ON state,
persistent configuration, the request's physical cause, a saved clip, or
subscription-independent recording. Missing reports remain unknown; neither a
request nor a successful reply may be substituted for device-reported state.
Loopback tests validate serialization, permission isolation, reply matching,
report ordering, timeouts and reconnects. Other models, including Air Husky,
remain unqualified.

A later separately authorized attended run acknowledged a local enable and
retained five uploads with exact camera confirmations, including an inclusive
one-tick last part. It still produced no independent ON report, and playback
of that new set was not verified. The original service and OFF flags were
checked after scoped cleanup. This extends the evidence to confirmed uploads,
not the full OFF → reported ON → playable-new-clip chain.

For an always-on receiver with shared ports and per-camera recording state,
see the [multi-camera service](native-motion.md#continuous-multi-camera-service).
It can [enable on connection](native-motion.md#enable-on-connection) for
individually selected cameras, including on re-authentication. This replaces
the channel-1 schedule at every login and is off by default.

For repeated capture, [native motion recording](native-motion.md) coordinates
grants, confirmed uploads, verified conversion and rearming. It does not
issue this command. The runnable example can request it separately.

This command method does not start a receiver or grant upload admission.
The optional [native receiver](native-upload.md) needs a separate explicit
capability, authenticated link and bounded window. The
[native recording worker](native-recording.md) still needs a closed, confirmed
set. Verify reported state, uploads and playable media independently.

## Protocol summary

| Step | Frames |
| --- | --- |
| Full authentication | `0x10` AUTH-I, `0x20` AUTH-II, `0x40` AUTH-III, `0x60` AUTH-IV (device ID and session key under the derived master key) |
| Fast re-authentication | `0x70` with saved device ID and master key, `0x80`, `0x90` |
| DAS redirect | `0xa0` request, `0xb0` response with the DAS address |
| DAS session | MQTT CONNECT (client ID = device ID, user = sub-serial, Will = encrypted `devinfo`), SUBSCRIBE `/<sn>/#`, encrypted PUBLISH envelopes |

All keys derive from the sub-serial and verification code (`share_key`), or are
generated by the server. Nothing is persisted: after a server restart the
device's DAS CONNECT is answered with return code `0x0B` and its fast
re-authentication with status 4, and the device performs a full
authentication by itself.

Serial and device ID travel in clear, so they never authorize a DAS session on
their own. Each LBS authentication issues a single-use key (a few recent ones
are kept), and the next DAS CONNECT must carry the `devinfo` Will encrypted with
one of them. CONNECTs without a Will, with an invalid Will or replaying a
consumed key are answered with `0x0B`, which sends a genuine device back to the
LBS; a CS-T30 does that and reconnects within a second. Issuing a key never
touches the live DAS connection, which keeps the key it proved: only a proven
CONNECT replaces it, so a replayed or lucky LBS exchange cannot drop the device.
Commands pending on a replaced or stopped connection fail with
`DeviceNotConnected`, and `stop()` reports devices as disconnected.

Device topics handled: `/1100/12355` switch report (`Type` 14 relay, 3 status
LED), `/1100/12354` network status, `/1100/12319` time query (answered on
`/<sn>/1100/12320`), `/<sn>/1100/18699` set switch, answered on `/1100/18700`
with the same `Seq`. The camera profile sends LED commands on
`/<sn>/1001/18699` and uses the same result topic.

## Validation boundary

Offline tests run an emulated device built from the client codec. The
handshake, DAS session, commands, pushed state and restart recovery were also
verified live against a CS-T30 on a LAN without internet access. For
Husky validation and limitations, see below. Other models are unqualified.

## Inspecting camera captures offline

Use `pyezvizapi.selfhosted.diagnostics` to compare the structure of device
DAS messages, not the phone's Channel-99 notifications. These helpers run
only when called. They do not start a server, change authentication, update
`DeviceState` or enable a command.

`camera_route` works on a topic alone, even when the body is encrypted.
Supply the direction and sub-serial from the connection. Numeric topics
from the device do not identify it. Unknown routes, extra path components
and mismatched device prefixes return `None`. Only routes from the H80x Dual
capture below are recognized.

```python
from pyezvizapi.selfhosted import codec
from pyezvizapi.selfhosted.diagnostics import camera_route, inspect_camera_publish

serial = "Z00000001"  # Synthetic example
topic = f"/iot/{serial}/global/0/basic/shadow/set"
assert camera_route(topic, subserial=serial, direction="to_device") == "iot/basic/shadow/set"

# In an offline analysis use the DevicePublish returned by codec.decode_publish
# for an already authenticated session. This example uses a synthetic body.
packet = codec.DevicePublish(
    topic, 0, None, None, {}, b'{"state":{"desired":{"value":{"enable":true}}}}'
)
shape = inspect_camera_publish(packet, subserial=serial, direction="to_device")
assert shape is not None and "$.state.desired.value.enable:boolean" in shape.fields
```

Use `direction="from_device"` for the other side of the connection.
Inspect the returned shape, **not the original packet**, which contains
identifiers and plaintext. JSON paths distinguish objects, arrays and
scalar types. XML paths use `@` for attributes; repeated elements stay
in order. A JSON object or array inside an XML `Value` is expanded.
Unrecognized names become `?` and their contents are omitted. No field
values, arbitrary keys, serials, resource IDs or sequence numbers are returned.

The [offline fixtures](../tests/selfhosted/test_camera_diagnostics.py) show
how to distinguish a single shadow object from an array, a direct patrol
path from a wrapped one, and a panorama progress reply with repeated
`Picl` entries from a result-only reply. The inspector preserves the
structure it receives rather than requiring one of those layouts.

Sixteen sensitive or unrelated routes are header-only (`format="omitted"`).
Unsupported or malformed bodies, duplicate JSON keys and bodies exceeding
16 KiB, 12 nesting levels or 256 projected fields return `format="unparsed"`
with no partial fields. Only integer `MsgType` 1 and 2 yield `report` and
`reply` hints; otherwise the role is `unknown`.

One H80x Dual capture supplied **544 headers on 85 direction-specific
routes** (28 to the device, 57 from it). The bodies were encrypted.
Examples and tests use synthetic bodies informed by LC1C and Husky field
names, not confirmed H80x schemas. Keep shadow set, set reply and report
separate; do not infer a lens from domain 7000. A matching shape is not
a successful write. Verify the request, same-session reply with matching
sequence, and an independent report or read-back separately.

## Choosing a device profile

Choose a [per-device policy](#per-device-capabilities) or an existing preset
with `profiles={serial: ...}` in the constructor or `profile=...` in
`add_device()`. Omission still selects the **CS-T30 smart plug** preset, not
a report-only device. The server does not detect a profile from traffic.
Adding the same serial again replaces its configuration and connection.

| `DeviceProfile` | Available commands |
| --- | --- |
| `CS_T30` (default) | Smart plug switches |
| [`CAMERA`](#opt-in-camera-status-led) | Status LED only |
| [`CAMERA_SWITCH_TRIAL`](#experimental-camera-switch-routing) | Channel-0 boolean switches by numeric ID |
| [`CAMERA_SETTINGS_TRIAL`](#experimental-camera-settings) | Status LED, [configured switches](#per-device-switch-routes), motion sensitivity and grid reads and writes, [picture levels and day/night sensitivity](#adjusting-picture-settings), [wide dynamic range](#setting-wide-dynamic-range), Soft/Silent alarm tone requests |

A camera profile selects command routes. It does not imply support for every
camera. For example, the H80x capture establishes topics, not local control.

Both trial profiles are experimental. They start each new connection with
empty switch state and no reported settings. They send no commands to
change a setting on connection.

## Per-device capabilities

Use `DevicePolicy` to select the device category and allow only the commands
you need. An **empty policy** accepts reports but allows no user commands,
not even the status LED. It does not disable protocol replies such as time
synchronization. For example, this camera can query motion sensitivity but
cannot write it, and this plug can switch its relay but not its LED:

```python
from pyezvizapi.selfhosted import (
    DeviceCapability,
    DeviceCategory,
    DevicePolicy,
    SelfHostedServer,
)

camera = DevicePolicy(DeviceCategory.CAMERA, {DeviceCapability.GET_MOTION_SENSITIVITY})
plug = DevicePolicy(DeviceCategory.PLUG, {DeviceCapability.RELAY})
server = SelfHostedServer(
    {"Q12345678": "ABCDEF", "Q12345679": "GHIJKL"},  # Synthetic labels
    das_address="192.0.2.1",
    profiles={"Q12345678": camera, "Q12345679": plug},
)
# A third device can report state but cannot be controlled.
server.add_device("Q12345680", "MNOPQR", profile=DevicePolicy(DeviceCategory.CAMERA))
```

| Category | Independent `DeviceCapability` grants |
| --- | --- |
| Either | `STATUS_LED` |
| Plug | `RELAY` |
| Camera switches | `CONFIGURED_SWITCHES` **and** an explicit [route per switch](#per-device-switch-routes) |
| Camera motion | `GET_MOTION_SENSITIVITY`, `SET_MOTION_SENSITIVITY`, `GET_MOTION_DETECTION_AREA`, `SET_MOTION_DETECTION_AREA` |
| Camera picture | `SET_IMAGE_PARAMETERS`, `SET_DAY_NIGHT_SENSITIVITY`, `SET_WIDE_DYNAMIC_RANGE` |
| Camera alarm | `SET_ALARM_TONE` |
| Camera recording | `SET_CLOUD_RECORDING_ALL_DAY` — [experimental channel-1 flag and plan replacement](#experimental-cloud-recording-command) |
| Camera uploads | `RECEIVE_ALARM_PICTURES` **and** an [upload listener and image password](#receiving-original-alarm-pictures) |

A camera policy receives the same passive reports as the settings trial.
A plug uses the CS-T30 wire format. These are local permissions, not
discovered hardware features. Reports never add grants or routes. Setters
do not imply getters or vice versa. Operation codes, input validation and
fresh-report checks still apply. To verify a write with a getter, grant
both explicitly.

The policy copies and freezes the grant set. Unknown members, mismatched
categories and invalid routes raise `ValueError` before replacing an existing
device. To change permissions, register the device again with the new policy.
Existing presets require no migration. Unlike `CAMERA_SWITCH_TRIAL`, a custom
policy never authorizes arbitrary switch IDs.

## Passive camera events

Pass a fast, synchronous `on_event` callback to receive typed camera observations on
the server's event loop. Any camera preset or policy works, including an
empty command policy. Plugs never emit camera events. For example, to react
to **early indications only**, without enabling camera commands:

```python
from pyezvizapi.selfhosted import CameraEvent, DeviceCategory, DevicePolicy, SelfHostedServer


def handle_event(event: CameraEvent) -> None:
    if event.event_type == "motion" and event.provisional:
        print("Provisional motion indication on channel", event.channel)


server = SelfHostedServer(
    {"Q12345678": "ABCDEF"},  # Synthetic label
    das_address="192.0.2.1",
    profiles={"Q12345678": DevicePolicy(DeviceCategory.CAMERA)},
    on_event=handle_event,
)
```

**Choose sources deliberately.** More than one source can describe the same
incident, but a request has no alarm ID and a report can arrive alone. To use
only one protocol form, filter by `source` rather than `provisional`:

- `upload_request` (device `2000/4103`): the camera requested picture upload
  details for `motiondetect`. `provisional` is true. This is not proof of an
  upload. There is no event timestamp or alarm reference.
- `picture_request` (C1C device `2000/20747`): the observed channel-1 request
  explicitly identifies `motiondetect` and the authenticated device.
  `provisional` is true, with no timestamp or alarm reference. The exact
  five-field JSON form requires integer `alarmEnable == 1`. `cloudEnable`
  must be an integer but is **opaque**, not a boolean recording-state report.
  Neither field is exposed in the event. The server sends **no picture reply**
  for this source: neither `4104` nor `20748`, even with picture reception enabled.
- `alarm_report` (device `2000/4101`): the camera reported `motiondetect` with
  a matching device, channel and alarm ID ending in `-10002`. `timestamp` is
  local wall time without a timezone; `alarm_ref` is the device's `alarmId`.
  This does not establish motion start, end, or ongoing occupancy.

The server ignores unknown forms. On each connection it remembers the last
32 accepted observations to suppress repeats. Identical provisional events
also require the same sequence to count as repeats. Reports do not. A new
connection starts fresh. There is no time-based or cross-source merging.
Events do not trigger `on_update`, satisfy commands, or set motion or recording
state. The additional `picture_request` source is additive: callbacks that filter
only `upload_request` remain unchanged. Existing opt-in native/LAN recorders and
the still example accept both provisional forms; none starts without its own
explicit configuration.

A metadata-only C1C build-230616 trial verified the `20747` identity,
`motiondetect`, channel 1, role/version and exact field set on one authenticated
link. A fresh channel-1 video request followed 941 ms later. A local all-day
enable was acknowledged, but no ON report arrived; external recording flags
were OFF after recovery. This verifies a provisional motion indication, not
persistent enable, physical motion, an upload or end-to-end automatic recording.
The opaque `cloudEnable` integer was not a 0/1 flag.

### Durable alarm delivery

For one camera, pass an opt-in `AlarmOutbox.on_event` to the receiver. It
queues **alarm reports** without waiting for a JPEG, a recording or a remote
response. A provisional request can be the only observation: the outbox counts
these separately, **not** as confirmed alarms. If early indications matter,
also handle `event.provisional` in your callback and label them as provisional.
The outbox does not change the server’s event filtering or wire replies.

```python
from pyezvizapi.selfhosted.alerts import Alarm, AlarmOutbox


async def run_receiver(make_server, stop, directory, serial, inbox):
    # The application supplies the server factory, stop event and durable inbox.
    async def deliver(alarm: Alarm) -> bool:
        return await inbox.accept_once(alarm.key, alarm.channel, alarm.event_type, alarm.timestamp)

    async with AlarmOutbox(directory, serial, deliver) as outbox:
        server = make_server(on_event=outbox.on_event)
        await server.start()
        try:
            await stop.wait()
        finally:
            await server.stop()
            await outbox.flush()
    return outbox.counts()
```

Use a dedicated, initially empty, absolute POSIX `Path` (mode 0700, trusted
parents, local storage, no links) per camera and recipient. Keep it private:
SQLite holds channel, event type, camera-local timestamp and opaque hashes,
not media, raw references or credentials. Use one writer. Reopen the same
directory with the same serial to retry pending reports. Stop event intake
before closing. A fast callback enqueues a write; **only a completed commit
survives restart**. `flush()` waits for submitted writes, not delivery.

The asynchronous sink must be cancellation-safe, deduplicate by `alarm.key`
and return exactly `True` only after acceptance. This is not proof of a human
seeing the alert. Exceptions, timeouts and missing acknowledgements retry
behind ready alarms (defaults: 5 s timeout and 5 s retry delay). A crash
after delivery but before recording the acknowledgement can repeat a send.
The key covers serial, alarm reference, channel, event type and timestamp.
An acknowledgement removes the payload; only a bounded set of keys remains
for replay suppression.

Monitor `counts()` during operation. `committed`, `acknowledged`, `duplicate`
and `unconfirmed` are cumulative **per run**, not a queue depth. Check
`queue_full`, `store_full`, `write_failed`, `storage_failure`, `unsupported`
and `not_admitted` urgently. Capacity (default 1024) bounds outstanding
writes, pending reports and retained acknowledgement keys separately.
A full queue or failed insert can lose a **new** report, not evict a pending
one. Warnings log fixed reasons at counts 1, 2, 4, 8 and so on. No transport
is enabled automatically; the outbox cannot recover an event that never
reached the callback.

### Person detection

The exact H80x channel-1 `4103` and `20747` request forms with
`SmartHumanDet` and integer `feature: 0` produce **`event_type="person"`**, not
`"motion"`. Both are provisional and carry no exposure time or alarm reference.
Unknown fields, nonzero or Boolean feature values, other channels and unknown
event labels remain unsupported. The opaque `cloudEnable` integer is not a
recording-state flag. Channel-99 normalization is unchanged.

Passive callbacks need no picture permission and send no upload reply. The
picture listener and native recorder both default to
`event_types=frozenset({"motion"})`. Explicitly select
`event_types=frozenset({"person"})`, or both types, to opt into person pictures
or native event matching. An empty frozenset disables event selection. The LAN
motion recorder and still example remain motion-only.

**Experimental person pictures:** a selected `4103` may receive a `4104` that
echoes `SmartHumanDet` and uses this receiver's existing server-assigned
reference format. This is not a decoded vendor person-alarm ID convention.
`20747` still receives no picture reply. A person JPEG must meet the existing
multipart, encryption-label, size and baseline-image checks. Its normalized
metadata must exactly bind the serial, channel, status, event type, timestamp
and issued reference. An exact same-connection `4101` matching that
validated pending JPEG releases the picture and its `person` report callback.
The complete profile also supports the strict named receipt described below.
Unsolicited person reports are not normalized from an assumed alarm-ID suffix.

The reader accepts the compact person metadata or the observed complete neutral
profile. In the complete profile, `customFlags` and `recordState` must be integer
zero; `customInfo`, `customType`, `location` and `relationId` must be empty;
`describe` must match `SmartHumanDet`; and `recordUrl` must be the issued
reference plus `-2-1`. That field is a file reference, not a URL to fetch.
Partial, unknown or non-neutral extensions are rejected before decryption.
Both profiles keep the same ticket, connection, deadline and DAS-report checks.
Only an explicitly configured image credential is tried; no fallback key
selection or credential update occurs.

**H80x named receipt:** only after a full-profile person JPEG validates, the
same connection may confirm it on the exact device-specific topic
`/iot/<serial>/global/1-global/model/event/report/IntelligentTag/IntelligentTag`.
Its observed envelope contains only integer `Seq`, not the numeric route's
`MsgType`/`CmdVer` fields. The exact body requires one `human` tag, the current
file ID, the validated image checksum, the issued bucket/cloud/lifecycle values
and `crypt: 1`. The neutral service fields and local storage profile must match;
unknown fields, non-neutral extensions and malformed timestamps are refused.
The storage identifier is bounded opaque text, never a path or URL to fetch.
Camera wall time must lie within the declared, at-most-one-minute tag interval;
its offset-bearing timestamps must agree. This is not a measured motion interval.

The existing 12-second upload and 30-second report deadlines are unchanged.
No pending JPEG, compact metadata, an expired/replaced connection, a mismatched
file or a changed checksum means no callback. A valid named receipt consumes
the pending picture once and emits the existing `alarm_report`-source event
using the JPEG's camera timestamp and issued reference. It is not translated
into a fabricated `4101`. Unsolicited named tags do not become passive person
events, modify settings, or authorize uploads. `4105` alone is not confirmation.

The request fields and full image metadata were observed on an authenticated
H80x local connection. An initial HTTP rejection remains preserved. A later
picture-only run, with no recording or schedule writes, accepted a real full-profile
upload with HTTP 200. The camera sent the matching named receipt 0.7 seconds
later, but that older server did not dispatch it. The new handler's offline replay
of the sealed image/receipt pair verified the exact issued grant and checksum,
rejected a duplicate, and independently decoded the 1280 × 720 JPEG. Generated
peers exercise the complete callback path over TLS 1.2 and 1.3.

A subsequent attended test used the public combined receiver on one authenticated
H80x connection. It delivered one confirmed `person` picture through the named
receipt handler and the public `on_picture` callback: **1280 × 720**, **282,667
JPEG bytes**, independently decoded. No fabricated `4101` was used. Four native
video parts were also accepted and exactly confirmed, but no verified video clip
callback completed during that bounded run. This qualifies the picture callback,
not automatic H80x person-to-clip recording.
[Earlier retained native A/V playback](native-recording.md#evidence-and-camera-compatibility)
is verified separately and does not fill the combined run's video gap.

To use pictures alongside native video, the
[combined public receiver](native-motion.md#pictures-and-video-on-one-connection)
accepts an explicit picture listener and independent image credential on
`NativeRecordingServer`. The picture permission and person selection must
still be granted separately. Generated peers verify both callbacks together;
the physical test above verifies the picture callback only. See the
[combined result and remaining limits](native-motion.md#pictures-and-video-on-one-connection).

### Local motion and notification cooldown

In a 140-second session with a report-only policy, one Air Husky sent
three channel-1 `2000/4103` requests labelled `motiondetect`.
Each had a distinct sequence number and triggered an `upload_request`
callback. The server sent no upload setup reply (`2000/4104`), and the
camera sent no `2000/4101` alarm report. In a separate cloud session we
saw all three messages in that order. **A local callback does not need an
upload reply.** Do not rely on an alarm report following it.

The requests arrived 65.775 and 45.941 seconds apart. The
[cloud notification cooldown](channel99-evidence.md#notification-cooldown)
was 60 seconds before and after the test. Do not assume it sets a
minimum gap between local events. There were two deliberate walk-bys;
the three requests do not establish three distinct incidents.

The Husky has a separate [camera-side repeat check](channel99-evidence.md#camera-reporting-interval).
The SDK stores the reported `AlarmSpan` but does not use it to throttle
`on_event` or to space picture offers. A new motion indication can still
reach `on_event` while an earlier picture is pending or when a second
picture would reuse the same ID.

For a local motion sensor, start or restart a timer for that device and
channel on each accepted indication. Clear the sensor when the timer
expires. This is an application policy, not a motion-ended signal from
the camera. If you need fewer alerts, rate-limit notifications separately
so that suppressed alerts still refresh the sensor.

By default the server neither replies to upload requests nor handles media.
[Diagnostics](#inspecting-camera-captures-offline) remain header-only for these
routes, even with uploads enabled. The [Channel-99 helper](channel99.md#reading-motion-notifications)
produces the same event type independently.

For a host-side video buffer triggered by these requests, see
[local motion clips](motion-clips.md). The optional recorder uses a separate
local video track, not the camera's picture or cloud recording upload.

If a separate trusted receiver has already confirmed and closed a set of
native video parts, the [offline converter](native-recording.md) can verify
that set and optionally save an MP4 with sound. The default server does not
produce that handoff; the [opt-in native receiver](native-upload.md) is a
separate API. Neither a motion request nor a confirmed alarm JPEG qualifies
as a native recording.

### Motion pictures and fresh local stills

In one cloud-connected Air Husky exchange, the camera asked for one picture
destination (`4103`). The matching `4104` response arrived 179 ms later with
an event ID and signed HTTPS upload details. The separate `4101` alarm
arrived 2,059 ms after the request. It contained metadata for a single JPEG,
not the image. Its `recordUrl` matched the **picture ID**, not a playback
URL. No separate video destination was present. The broker trace alone
could not confirm delivery of the image.

#### Original alarm picture: Air Husky hardware test

An Air Husky sent its **original alarm pictures** to a local HTTPS receiver,
first with a prototype controller and then with the SDK. The SDK delivers
confirmed pictures through `on_picture`. Its `on_event` callback receives
events, not image bytes.

Elapsed times in the tables start when the server handles each channel-1
`2000/4103` request, not at physical motion or exposure.

**Prototype controller:**

| Elapsed | Observation |
| ---: | --- |
| 0 ms | The camera requested a picture destination. |
| 9 ms | The controller replied with `2000/4104` and a one-use HTTPS destination. |
| 954 ms | The validator received the complete multipart upload. |
| 997 ms | The camera's `2000/4101` alarm report matched the upload. |

The receiver validated the picture and returned HTTP 200 with an empty
body **before** the alarm report arrived. The controller matched the
`4104` event ID (`eventId`) to `4101.alarmId` and the picture ID (`fileId`)
to `4101.capturePictures[0].fileid`. The channel and timestamp also matched
the upload metadata. This one exchange does not show that every camera
requires a successful upload before reporting an alarm.

The encrypted file was 26,592 bytes. After decryption, the form's `x:length`
matched the full 26,528 bytes: a 26,525-byte baseline JPEG plus three bytes
of four-byte alignment. Requiring the JPEG end marker at the very end of
the buffer rejected this valid image. Parsing the JPEG through its end
marker and excluding only the alignment bytes yielded identical decoded
pixels (768 × 432). Do not strip a fixed number of bytes or search for the
first end marker: JPEG metadata can contain a thumbnail.

**SDK receiver:** A TLS proxy restricted to the camera's address forwarded
each upload through a one-use ticket gate and a local bridge to the SDK's
loopback listener. The SDK issued the tickets and validated the uploads.
The gate independently confirmed each HTTP 200. Each `on_picture` callback
followed a `4101` with matching event and picture IDs.

The [first SDK test](https://github.com/RenierM26/pyEzvizApi/commit/b295b9e5186476272c8d5ba25b771da1e31f495d)
confirmed one picture. In the [repeat test](https://github.com/RenierM26/pyEzvizApi/commit/95463bf7994b363c615ab3bd45858fb3eacdac0f),
the camera stayed on **one authenticated connection** for three pictures.
The server observed four `4103` requests. The test controller issued three
tickets, at least 60 seconds apart. One request between the first two
offers got no ticket. The three-ticket limit and minimum interval were
test controls, not SDK defaults.

**Sub-minute test:** We kept the three-ticket limit but removed the
controller's minimum interval. On one authenticated connection, the Husky
reported `AlarmSpan=30`. Its three `motiondetect` requests arrived at the
server **37.077 s** and **36.284 s** apart. The corresponding `on_picture`
callbacks arrived **37.194 s** and **36.273 s** apart. Local pictures
therefore arrived less than a minute apart even though the cloud
notification interval was 60 seconds both before and after the test.

A deliberate pass at the 15-second cue produced no request at the server.
We could not tell whether the camera detected that movement. This run is
consistent with the [camera-side repeat check](channel99-evidence.md#camera-reporting-interval)
but does not establish its exact cutoff.

| Test | `4104` queued | Upload received | SDK 200 decision | `4101` received | `on_picture` | JPEG bytes | Alignment bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| First SDK test | 1 ms | 1,207 ms | 1,220 ms | 1,295 ms | 1,296 ms | 31,120 | 0 |
| Repeat 1 | 1 ms | 1,017 ms | 1,032 ms | 1,065 ms | 1,066 ms | 27,760 | 0 |
| Repeat 2 | 1 ms | 942 ms | 944 ms | 1,000 ms | 1,000 ms | 27,681 | 3 |
| Repeat 3 | 0 ms | 1,060 ms | 1,062 ms | 1,119 ms | 1,119 ms | 26,558 | 2 |
| Sub-minute 1 | 0 ms | 1,107 ms | 1,120 ms | 1,149 ms | 1,149 ms | 25,364 | 0 |
| Sub-minute 2 | 1 ms | 1,198 ms | 1,201 ms | 1,267 ms | 1,267 ms | 25,811 | 1 |
| Sub-minute 3 | 0 ms | 1,188 ms | 1,192 ms | 1,255 ms | 1,255 ms | 25,607 | 1 |

All seven frames in this table were 768 × 432. Times are rounded to milliseconds.
In both three-picture tests, `x:length` counted alignment bytes, so use
`len(picture.jpeg)` for the size of the image delivered to the application.
The SDK tests checked JPEG framing, not decoded pixels or direct
camera-to-Python TLS.

**Recovery after an interrupted upload:** In a separate test with
[SDK revision `544aa24`](https://github.com/RenierM26/pyEzvizApi/commit/544aa248104cff20236f63469ed996050103a4ab),
the same Husky reconnected and delivered a new picture on the next motion.
The interrupted upload produced no callback, even after reconnection.

| Offer | DAS connection | SDK HTTP | Gate HTTP | `4103` to matching `4101` | `on_picture` |
| --- | ---: | ---: | ---: | ---: | --- |
| First motion | 1 | 200 | 200 | 1,081 ms | 26,285 bytes |
| Interrupted handoff | 1 | 400 | 409 | — | No callback |
| New motion | 2 | 200 | 200 | 1,031 ms | 26,405 bytes |

The controller issued three tickets for four requests. One extra request
between the first two offers arrived while the gate was closed.

The gate received the **entire second HTTPS POST**. Only the local handoff
to the SDK was cut short, after the SDK claimed the ticket. The SDK returned
400 for the incomplete body. The gate wrote 409 to the camera; we do not
know whether the camera read it.

After confirming the rejection, the controller closed the DAS connection
once. The Husky reauthenticated automatically **232 ms** later. The only
reboot was at test startup. That 232 ms measures reconnection, not photo
delivery. Each successful upload produced one 768 × 432 JPEG. The table
times end at the matching report, not the callback.

This single observation does not predict recovery time after Wi-Fi or
internet loss. The [loopback tests](../tests/selfhosted/test_alarm_pictures.py)
exercise both a session refresh and a full login, including an old POST
finishing while a new picture awaits its report. The hardware test did
not distinguish the two login paths.

**Recovery after a cold receiver restart:** In a separate trial with
[SDK revision `6b952e3`](https://github.com/RenierM26/pyEzvizApi/commit/6b952e36ba50a830ee41a4e2105f40c843dd92da),
the Husky recovered without a reboot. After the first picture was confirmed,
the controller stopped the entire `SelfHostedServer` and created a new
instance on the same ports, with the same device configuration but no
session state. The supervisor and HTTPS proxy kept running.

The new receiver rejected a cached DAS login and an LBS refresh. The
Husky completed a full login and established an authenticated DAS session
**2.282 seconds** after the new listeners opened. The next motion delivered
one new picture. Both uploads returned HTTP 200 at the SDK and the HTTPS
gate. Each produced exactly one 768 × 432 JPEG with matching alarm and
picture IDs.

| Motion | `4103` to matching `4101` | SDK offer to `on_picture` | JPEG bytes |
| --- | ---: | ---: | ---: |
| Before restart | 1,170 ms | 1,169 ms | 26,198 |
| After restart | 1,033 ms | 1,033 ms | 26,071 |

The two timing columns start at different points: receipt of the request
and issuance of the upload offer, respectively. This was one clean restart
between motions, not a process crash, host reboot or latency guarantee.
The loopback tests also restart with an unused ticket, a partially
received POST or a validated picture still waiting for its report. In
each case the camera needs a new offer; a late report cannot recover the
old picture.

#### Receiving original alarm pictures

To receive the camera's own picture **instead of taking another exposure**,
enable the following experimental path for each participating camera. It
supports one channel-1 motion JPEG per request, not video or a general
object store. No preset, empty policy or `on_event` callback enables it.

```python
import os
from zoneinfo import ZoneInfo

from pyezvizapi.selfhosted import (
    AlarmPicture, AlarmPictureListener, DeviceCapability, DeviceCategory,
    DevicePolicy, SelfHostedServer,
)


def handle_picture(picture: AlarmPicture) -> None:
    # Fast synchronous callback on the server loop. Queue any disk or UI work.
    print("Confirmed motion on channel", picture.event.channel, len(picture.jpeg), "bytes")


serial = "Q12345678"  # Synthetic example
server = SelfHostedServer(
    {serial: os.environ["CAMERA_VERIFICATION_CODE"]},
    host="192.0.2.1",
    das_address="192.0.2.1",
    profiles={
        serial: DevicePolicy(DeviceCategory.CAMERA, {DeviceCapability.RECEIVE_ALARM_PICTURES})
    },
    image_passwords={serial: os.environ["CAMERA_IMAGE_PASSWORD"]},
    alarm_pictures=AlarmPictureListener(
        hostname="pictures.example.org",  # Dedicated HTTPS origin visible to the camera
        host="127.0.0.1", port=8443,  # Backend of a local TLS reverse proxy
        timezone=ZoneInfo("Europe/Paris"),  # Set to the camera's local timezone
        on_picture=handle_picture,
    ),
)
```

- **Before starting**, route the dedicated hostname to your trusted LAN
  endpoint. The camera must be able to reach `https://pictures.example.org/`
  on port 443 and trust its certificate. Use a bare DNS hostname of at most
  127 ASCII characters, without a scheme, port or path. For the example, terminate TLS on
  the same machine and forward only `POST /` to `http://127.0.0.1:8443`.
  Preserve the original Host, Content-Type, Content-Length and multipart
  body over HTTP/1.1. Do not log bodies, cache, redirect or retry uploads.
  Alternatively, bind to a specific LAN IP with `port=443` and pass an
  `ssl_context` built with `ssl.PROTOCOL_TLS_SERVER` and `load_cert_chain()`.
  Plain HTTP is restricted to a loopback backend. Restrict access to enrolled
  cameras; never expose the listener to the internet.
- `await server.start()` binds the extra listener; `await server.stop()`
  closes it. The SDK does not change DNS, install certificates or configure
  a proxy. For dynamic enrollment, pass `profile=...` and `image_password=...`
  to `add_device()` on a server with a listener. Supply the image encryption
  password explicitly even if it equals the login code. No fallback is tried.
- The server replies to a recognized `4103` with a same-sequence `4104`.
  One request can be pending per connection. A one-use key must arrive as
  the first form field; the **12-second** budget includes upload and
  validation. Image IDs use the listener's timezone (default UTC) and have
  one-second resolution. Overlapping requests and repeats of the same ID
  do not get a second ticket. Once the key is claimed, a rejected or
  truncated upload spends the key but frees the slot immediately. A new
  motion with a different ID need not wait out the upload deadline.
  An invalid key cannot cancel another upload.
- An empty HTTP 200 means the encrypted upload passed metadata, password
  label, decryption and standalone baseline JPEG checks. The receiver checks
  frame dimensions, referenced quantization and Huffman tables, and a single
  sequential scan. It does not decode pixels or prove cryptographic origin.
  The server advertises and enforces **10 MiB** for a JPEG and limits the
  entire multipart body to **11 MiB**. Only the tested four-byte alignment
  exception is narrower: up to three extra bytes and **2 MiB** total
  decrypted data. The fresh LAN snapshot limit remains 2 MiB.
- Only a matching `4101` on the same connection within **30 seconds** of
  validation delivers an `AlarmPicture`. Its `event` contains the camera
  timestamp and alarm reference, `file_id` is the matching picture ID, and
  `jpeg` is the original image without alignment bytes. Use `len(picture.jpeg)`,
  `width` and `height` for its actual size. The callback also reports
  `alignment_bytes` and `declared_length` (the optional decimal `x:length`
  hint, or `None` when absent, empty or malformed). A mismatch never trims or
  rejects a valid picture. The server discards unconfirmed pictures on timeout
  or disconnect and never writes them to disk. After a reconnect, wait for
  a new `4103`: an old ticket or report cannot complete a picture on the new
  connection. Treat the whole result as private. A standalone event can
  still reach `on_event` without an image.

**Firmware comparison, not a second hardware test:** the Air Husky and LC1C
builds examined both format a multipart `POST /` with the same ten picture
metadata fields and a `pic` file part. The LC1C also has a conditional
`x:crypt=4` path. The listener accepts only the verified `x:crypt=3` upload
with `crypt=1` in the matching alarm. These values belong to different
messages. Similar form fields do not establish LC1C compatibility.

#### Run the original-picture example

From a source checkout with the SDK installed, configure the local TLS
proxy above and supply `CAMERA_SERIAL`, `CAMERA_VERIFICATION_CODE` and
`CAMERA_IMAGE_PASSWORD` through a private environment, not command-line
arguments. Use the server's own private IPv4 address, the dedicated upload
hostname and the **camera's** timezone, for example:

```sh
python examples/alarm_pictures.py --host 192.168.10.20 --hostname pictures.example.org --timezone Africa/Johannesburg
```

[The example](../examples/alarm_pictures.py) binds LBS/DAS on ports
8666/8820 and the proxy backend on `127.0.0.1:8443`. It does not configure
network routes, initiate a camera connection, or save photos. Only a
confirmed picture reaches `consume()`, which prints dimensions and byte
count. Replace it with a bounded consumer if needed. One picture can be
in the worker and one waiting; further arrivals are dropped rather than
blocking DAS. Ctrl+C closes the listeners, discards queued work and lets
the current worker finish. This is not a durable queue.

#### Requesting a fresh still

If a **new** still is useful, a trusted application can call
[`capture_jpeg()`](media-saving.md#one-local-jpeg-without-a-stream) on a
separately configured LAN client. This is an explicit camera operation,
not a permission granted by the MQTT policy. The server never initiates
it. The [application example](../examples/motion_still.py) accepts only
the two provisional sources (`upload_request` and `picture_request`) for the
configured serial and channel. It skips overlapping
requests and drops a request if its worker starts more than 250 ms late
by default. That budget is an example, not a device interval.

From the source checkout, supply a dedicated LAN client (`camera`) and a
short async consumer. Pass the callback instead of `handle_event` above:

```python
from examples.motion_still import MotionStill


async def receive(jpeg: bytes, wait_ms: float, total_ms: float) -> None:
    print(f"{len(jpeg)} bytes; worker wait {wait_ms:.1f} ms; total {total_ms:.1f} ms")


stills = MotionStill(camera, receive, channel=1)
# Pass on_event=stills.on_event when constructing SelfHostedServer.
# After stopping event intake, await stills.close() on the same event loop.
```

The example discards images after delivery. Monitor `busy`, `expired`,
`failed` and `delivered` on the handler. The total runs from callback to
bytes, not from physical motion to exposure. The event callback and LAN
capture were tested separately on hardware and together on loopback.

## Opt-in camera status LED

To add a camera to a running server:

```python
from pyezvizapi.selfhosted import SWITCH_STATUS_LED, DeviceProfile

server.add_device("Q12345678", "ABCDEF", profile=DeviceProfile.CAMERA)
# Once server.state("Q12345678").connected is true:
await server.set_switch("Q12345678", SWITCH_STATUS_LED, False)
```

Only `SWITCH_STATUS_LED` is supported by the camera profile. An absent
`SWITCH_STATUS_LED` entry in `DeviceState.switches` means unknown, not off. A local lab trial
on one Husky camera verified authentication and a physically observed LED
off/on round trip. An independent LED state report was not observed during
that trial, so an acknowledgment does not establish the reported LED state.

The Husky's AUTH-I uses the observed `01 02 00` marker followed by separate
mode and length bytes. This is an AUTH-I layout, not device detection, and
does not change credential proof verification. Command routing is configured
independently; the marker does not imply an MQTT route.

An [independent DB1 cloud capture](https://github.com/BaQs/pyEzviz/issues/61#issuecomment-1021450214)
also observed `1001/18699` for the status LED. That corroborates the topic
only; it does not establish DB1 local control, its AUTH-I layout, or a
default route for other cameras.

## Experimental camera switch routing

`DeviceProfile.CAMERA_SWITCH_TRIAL` is an opt-in profile for boolean switches.
It sends the same channel-0 switch XML on `/<sn>/1001/18699` for any positive
integer ID up to ten digits, including IDs not named by the SDK. Pass a Python
`bool` for the value. An ID is not evidence that a device implements a switch
or that the setting is boolean. Use only IDs whose meaning and on/off behavior
you have verified for that device. Do not probe IDs or use this trial for
unattended control.

For example, on a connected Husky with a known logo watermark switch:

```python
from pyezvizapi.constants import DeviceSwitchType

await server.set_switch(serial, DeviceSwitchType.LOGO_WATERMARK.value, True)
```

The first valid result on `/1100/18700` or `/3100/18700` with the matching
sequence on the same connection completes the request. A result never sets
switch state. Only a separate `/1100/12355` or `/3100/12355` report with an
explicit channel 0 and `Enable="0"` or `Enable="1"` updates
`server.state(serial).switches`. Reports can arrive before a result or
without a command. An absent ID means unknown, not off.

The trial checks the message role when present. A switch reply must contain
a single numeric result. Reports with a mismatched device serial, a conflicting
report type or contradictory values for the same switch are ignored. A
channel-0 write echoed back to the server is not a report.

The following topics were observed on one cloud-connected Husky. The roles
are inferred from the exchanges, not a fixed routing table or a list of
supported switches:

| Switch (ID) | Result topic | State report topic |
| --- | --- | --- |
| Voice prompt (1), status LED (3) | `/1100/18700` | `/1100/12355` |
| Infrared light (10), sound (22), logo watermark (702) | `/3100/18700` | `/3100/12355` |

Voice prompt is not alarm sound mode. Cloud reads and Channel-99 booleans
confirmed both directions of each non-LED toggle. Those notifications are
not DAS command results.

On the local server, the camera acknowledged both watermark commands on
`/3100/18700`. The logo disappeared and reappeared on the video feed.
No independent `/3100/12355` report arrived, so the watermark state stayed
unknown in the SDK. Apart from the LED and watermark, the switch commands
have only been tested locally with an emulated device.

## Per-device switch routes

Use a camera policy with `CONFIGURED_SWITCHES` or the `CAMERA_SETTINGS_TRIAL`
preset to combine passive reports with selected switch writes on **one** local
MQTT connection. The preset also allows the status LED (3); a policy needs
`STATUS_LED` for that, even if ID 3 appears in the map. For example, on a Husky where
you have verified the watermark and its result domain:

```python
from pyezvizapi.selfhosted import DeviceProfile, SelfHostedServer

server = SelfHostedServer(
    {serial: verification_code},
    host=lan_address,
    das_address=lan_address,
    profiles={serial: DeviceProfile.CAMERA_SETTINGS_TRIAL},
    switch_routes={serial: {702: 3100}},  # switch ID -> expected result domain
)
# After starting the server and waiting for this device to connect:
await server.set_switch(serial, 702, True)
reported = server.state(serial).switches_by_domain.get((3100, 702))  # may be None
```

For `add_device()`, pass the inner mapping, e.g. `switch_routes={702: 3100}`.
The server copies the mapping. It survives reconnects, but re-adding a device
replaces its configuration. Other presets do not accept additional routes.
Reports never add routes. The built-in LED remains on 1100.

- An entry opts in a channel-0 boolean ID and pins its **reply**, not its
  destination. The camera selects the module by switch ID. All these writes
  still go to `/<sn>/1001/18699`. A wrong domain can cause a timeout even
  if the device applied the change. Verify the actual state before retrying.
- With routes configured, switch results must carry integer `MsgType=2`
  and a single numeric result on the expected `/<domain>/18700` with the
  same sequence and connection. Only separate reports update state.
- The six accepted domains are 1100, 2000, 3100, 3200, 3600 and 3999.
  Switch results were observed on 1100 and 3100 only. The remaining four
  result paths are firmware-derived and tested with an emulated peer, not
  verified hardware controls. Do not copy a device's reports into the
  allowlist, guess IDs or assume a reported switch is writable.

Local authentication, passive reports and these switch requests use no
cloud API, Channel-99 subscription or CAS operation code. This does not
establish offline provisioning for the settings commands below.

## Experimental camera settings

The examples assume a connected device using `DeviceProfile.CAMERA_SETTINGS_TRIAL`
or a [camera policy](#per-device-capabilities) granting the specific command.
For these commands, supply a separately authorized
`operation_code` (1–128 printable ASCII characters, excluding spaces), not
the printed verification code. The server does not fetch or store it.

The self-hosted hardware trials used a fresh CAS operation code per session.
They did not establish whether the camera requires that code or whether
it can be reused. Never log credentials or replay captured values.
Use synthetic values for loopback tests.

```python
level = await server.get_motion_sensitivity(serial, operation_code=operation_code)
```

This requests `1100/18783` with no channel selector. It returns the
channel 1, type 0 level from a successful `1100/18784` response on the
1–6 wire scale, **not** a zero-based LAN value.

### Setting motion sensitivity

```python
await server.set_motion_sensitivity(serial, 5, operation_code=operation_code)
```

Use an integer from 1 to 6. This sets only channel 1, type 0. Zero is not
the lowest level and is rejected. Higher sensitivity can cause more motion
events. The command sends `1100/18781` and waits for a result-only
`1100/18782` reply. Success returns `None`, not the new level. Neither a
query nor a write updates the last reported sensitivity. Verify the
level separately with `get_motion_sensitivity`, especially after a timeout;
do not retry a write automatically.

### Requesting an alarm tone

```python
from pyezvizapi.constants import SoundMode

await server.set_alarm_tone(serial, SoundMode.SILENT, operation_code=operation_code)
```

Only `SoundMode.SOFT` and `SoundMode.SILENT` are supported. This requests
a persistent alarm sound setting, not a test sound or voice-prompt switch.
Selecting Soft can make a later motion event audible. A successful
`2000/13332` reply acknowledges `2000/13331`; it does not prove the
resulting mode. A timeout is an unknown outcome, not a reason to retry.

On the same authenticated connection, replies must match the full
topic, sequence and reply role. Malformed and unrelated messages do not
complete a command. Nonzero results raise `DeviceCommandError`.

Only independent reports update `server.state(serial).motion_sensitivity`
(`1100/12336`, AlgorithmInfo with channel 1 and subtype 0) or
`server.state(serial).alarm_tone` (`2000/13333`, a `SoundMode`). Both
start as `None` on each connection. A report can precede the result.
The unrelated `3600/12336` PTZ report is ignored. Fetch a new snapshot
after an update; offline values are stale.

### Reading the motion grid

```python
area = await server.get_motion_detection_area(serial, operation_code=operation_code)
selected = (5, 13) in area.selected_cells  # zero-based (row, column)
```

This sends `/<sn>/2000/19201` for channel 1. A successful `/2000/19202`
reply returns a `MotionDetectionArea` with `width`, `height` and a frozen set
of selected cells. The grid is returned to the caller, not cached in
`DeviceState` or sent to `on_update`.

Only the observed 22-column, 18-row layout is accepted: one big-endian
32-bit word per row, column 0 in the low bit. The MQTT reply carries
the 72 bytes as Base64 in `Data`.
An unsupported resolution, malformed Base64 or bits outside the grid
leave the query pending until a valid reply or the deadline.

### Replacing the motion grid

`set_motion_detection_area` replaces **all** channel-1 cells, not just the
ones that changed. Omitted cells are deselected. Start with a fresh query
and preserve any selection you want to keep. For example, to include one
more cell using separately authorized operation codes:

```python
from dataclasses import replace

area = await server.get_motion_detection_area(serial, operation_code=query_code)
desired = replace(area, selected_cells=area.selected_cells | {(5, 13)})
if desired != area:
    await server.set_motion_detection_area(serial, desired, operation_code=write_code)
    actual = await server.get_motion_detection_area(serial, operation_code=check_code)
    if actual != desired:
        raise RuntimeError("Motion grid did not match the requested selection")
```

Pass a `MotionDetectionArea` with width 22, height 18 and a nonempty
`frozenset` of integer `(row, column)` pairs. Rows are 0–17, columns 0–21.
The server rejects empty selections rather than guessing whether they
mean all cells or none. The write (`2000/19203`) inserts a single space
after the first 60 Base64 characters; read replies have no separator.

A matching result-only `2000/19204` acknowledgment returns `None`. It does
not update state or trigger a query. If the command times out, read the
grid before deciding what to do. Retrying a full replacement could
overwrite a change made by another client.

### Adjusting picture settings

All three picture commands use `1001/18829`
and a result-only reply on `3100/18830`. Success returns `None`, not a
readback. Only independent reports update the snapshot. A report can
arrive **before** the reply.

Each command requires its own matching `3100/12382` report on the current
connection since the last send for that setting. An unreadable status
invalidates the pending observations, not the public snapshot. The server
checks the setting again when the command reaches the front of the queue.
If it changed while waiting, fetch a fresh snapshot and reconsider the
change. If the camera does not report the setting, the command is
unavailable. No command retries automatically.

#### Replacing all four image levels

```python
await server.set_image_parameters(
    serial,
    brightness=50,
    contrast=51,
    saturation=50,
    sharpness=50,
    operation_code=operation_code,
)
```

This **replaces all four levels**. Use integers from 0 to 100. To change
just one, copy the other three from the latest
`reported_settings[(3100, "image_para")]`; the example assumes they are
all 50. Never omit a level or assume an absent value means zero. The
camera may reset omitted fields. The wire order is brightness, contrast,
saturation, sharpness, not the native camera record's byte order.

#### Adjusting automatic day/night sensitivity

```python
await server.set_day_night_sensitivity(serial, 3, operation_code=operation_code)
```

Use 1 (low), 2 (medium) or 3 (high). This is **not motion sensitivity**.
The last `reported_settings[(3100, "device_ICR_DSS")]` must already show
automatic mode (0) and a known sensitivity. The request includes only
`mode` and `sensitivity`, not the two clock fields in the report.
It cannot select fixed day, fixed night or timed mode.

### Setting wide dynamic range

On the tested Husky, wide dynamic range (WDR) and manual backlight
compensation (BLC) share a setting. **First verify independently that BLC
is off.** The camera can report mode 0 even with a nonzero BLC region.
If you cannot check the region, do not send this command.

```python
# Only after checking BLC on the camera.
await server.set_wide_dynamic_range(serial, True, operation_code=operation_code, blc_disabled=True)
```

Pass a boolean (`False` disables WDR). The server requires two matching
reports on this connection since the last WDR attempt:

- `switches_by_domain[(3100, 604)]` from the latest `3100/12355` report.
- `reported_settings[(3100, "inverse_mode")]` from `3100/12382`, with
  `mode=0`, `position=0` and `enable` equal to the switch value (0 or 1).

A device that does not send both reports cannot use this command. The
server checks the reports at dispatch, without querying the camera. An
unreadable report on either topic invalidates that observation for writes.
After each send, even a timeout or rejection, a new pair is required.
The last reported values remain visible. Check the actual state after a
write; do not retry automatically.

The request uses `1001/18829` with type `inverse_mode`, **not** a generic
switch write to ID 604. A matching `3100/18830` result acknowledges the
request but does not change reported state. This is not a general
key/value setter. Night vision, automatic night vision and display
presets remain report-only. On this build the preview handler
marks ROI unsupported even though it can return zero.

### Reading passive reports

```python
state = server.state(serial)
if state.connected:
    switch = state.switches_by_domain.get((2000, 303))
    light = state.reported_settings.get((2000, "Alarm_Light"))
    span = state.reported_settings.get((2000, "AlarmSpan"))
    day_night = state.reported_settings.get((3100, "device_ICR_DSS"))
    voices = state.reported_settings.get((3999, "CustomVoice"))
    storage = state.reported_settings.get((1100, "STORAGE"))
    recording = state.reported_plans.get((3200, 1))
    if recording is not None:
        first_day = recording.days[0]  # up to eight (begin, end) pairs
```

These three read-only mappings use reports the device sends on its own.
No query or operation code is needed. Missing keys mean unknown. A partial
report does not clear unrelated values. Fetch a fresh snapshot after an
update; all three mappings reset on reconnect.

- `switches_by_domain[(domain, switch_id)]` holds channel-0 booleans from
  `/<domain>/12355` on 1100, 2000, 3100, 3200, 3600 and 3999. The existing
  `switches` mapping still reflects only 1100 on this profile. A reported
  ID does not establish hardware support or enable writes. See
  [per-device switch routes](#per-device-switch-routes) for explicit opt-in.
- `reported_settings[(domain, name)]` holds an integer or a read-only
  mapping of fields. For `/<domain>/12382`, only the names below with
  their specific field sets are accepted. The values exposed for these
  names are integers except for the `HH:MM` strings `autoTimeBegin` and
  `autoTimeEnd` alongside `mode` and `sensitivity` in `device_ICR_DSS`.
  The `luminance` field of `Alarm_Light` is separate from switch 303.
- `CustomVoice` exposes only `{"count": n}` for up to three entries. An empty
  list is a known zero; no report means unknown. Names, URLs and creation
  times are not retained. This is separate from `CustomVoice_Volume`.
- `/1002/10` is a device push, not a getter. The channel-0 `AlarmSpan`
  decimal string is exposed as an integer under its reported business
  domain, 2000. Do not equate it with the
  [cloud notification cooldown](channel99-evidence.md#notification-cooldown).
- `/2000/12343` supplies global `DEFENCE` (`Status`). `/1100/12315` supplies
  `AutoOnline`: when `Enable` is 1, `Date` contains seven days of up to four
  `(On, Off)` pairs each, in wire order. A disabled report replaces the
  previous week with just `{"Enable": 0}`. This is not the sleep plan.
- `/1100/12339` supplies `STORAGE`: `FormatingRate` (wire spelling) is
  formatting progress from 0 to 100. When present, `Storage` is a tuple of
  read-only mappings with one-based `Index`, raw `Type`, `Capacity`, `Status`
  and `HealthLevel` (`None` for -1). No capacity unit or status label is
  inferred. Card IDs and recording timestamps are discarded. A progress-only
  report replaces the prior storage snapshot without a `Storage` key:
  inventory is unknown, not necessarily empty.

| Domain | Accepted `12382` names |
| --- | --- |
| 1100 | `ChimeMusic` |
| 2000 | `Alarm_DetectHumanCar`, `Alarm_Light`, `CustomVoice_Volume` |
| 3100 | `Auto_night_vision`, `NightVision_Model`, `device_ICR_DSS`, `display_mode`, `image_para`, `inverse_mode`, `video_para` |
| 3200 | `Record_Mode` |
| 3300 | `talkMode` |
| 3999 | `Battery_WorkStatus`, `CustomVoice`, `ICR`, `Route_LinkageStatus` |

### Reading device plans

`reported_plans[(domain, plan_type)]` holds an immutable `DevicePlan` or
`None` for a placeholder from `/<domain>/12366` (actor `D`, channel 0).
A plan's `enabled` flag
describes the schedule, not the current setting. For example, the defence
plan and the current `DEFENCE` status can differ.

| Domain | Observed plan types | Other fields |
| --- | --- | --- |
| 3200 | 1 (recording) | No event type or force flag |
| 1100 | 4 (sleep) | `event_type=0` and a boolean `force` |
| 2000 | 2 (defence), 5 (unmanned alarm), 7 (custom voice) | `event_type=0`, no force flag |
| 2000 | 8 (light linkage), 11 (security lighting) | Placeholder only: the mapping value is `None` |

The seven `days` follow wire weekday indices 0–6. Each is a tuple of
`(begin, end)` pairs. Recording allows 0–8 pairs per day; the other schedules
allow 0–4. Keep duplicates and original clock strings: recording and sleep
can use unpadded times such as `8:5` and end at `24:0`; the alarm plans use
`HH:MM`. The sender skips slots with **both** endpoints zero. Midnight alone
is valid. An empty day does not imply the plan is disabled.

Only voice plan 7 has `voice_indices`: use the same weekday and slot
indices as `days`. The text attached to a slot is discarded. Only sleep has
a `force` flag. Absent fields are `None`. The Husky can send plans 8 and 11
without reading actual light configuration, so a present key with value
`None` records the report but never implies the light is off.

**Evidence limits:** Archived cloud-connected Husky traffic contained the
grid exchanges, a full recording week, six other plans with empty days,
an empty voice list, a disabled auto-online report and storage progress.
Other accepted layouts are based on model-matched Husky firmware (build
241111) and synthetic tests, not live observations. These reads have not
been verified on a self-hosted camera and do not establish LC1C support.
Receiving a report never triggers a query or a write.

### Hardware checks on one Husky

- The self-hosted sensitivity query returned **5**, matching both cloud
  reads. The native LAN value remained **4** on its zero-based scale.
- The camera acknowledged Soft and then Silent with separate, matching
  results. After reconnecting, two EZVIZ reads confirmed Silent. The
  intermediate Soft mode and audible behavior were not independently verified.

Neither trial produced a separate settings report on the local connection.
Both snapshot fields remained `None`.

A separate **cloud-connected** Husky test verified the sensitivity write
layout at levels **5 → 6 → 5**. Both writes had matching acknowledgments
and independent `1100/12336` reports. Native readbacks were **4 → 5 → 4**.
This confirms the device MQTT format, not acceptance from a self-hosted
server or a way to obtain an operation code offline.

A second cloud-connected test changed one motion grid cell and restored it.
The camera acknowledged both writes. Independent MQTT reads showed
**396 → 395 → 396** selected cells, and the original local configuration
was restored byte for byte. No separate grid report was observed. This
verifies the wire format, not physical motion response, self-hosted
acceptance or support on other models.

A cloud-connected WDR trial on the same model (build 241111) confirmed
**off → on → off**. Both writes had a result and separate switch and
`inverse_mode` reports. Only switch 604 changed. Independent native reads
showed WDR changing and the BLC region staying off. The original camera
parameters were restored byte for byte. This verifies the device MQTT
format, not visual quality or acceptance from a self-hosted server.

Two further cloud-connected trials on the same Husky confirmed:

- **Contrast 50 → 51 → 50:** the camera received all four image levels.
  Only contrast changed in native readback. The other three levels stayed
  at 50; individual changes to those three have not been tested.
- **Automatic day/night sensitivity 2 → 3 → 2:** only the native night-to-day
  threshold changed. Automatic mode, the day-to-night threshold and both
  clock fields stayed fixed. The first report preceded the acknowledgment;
  the second followed it.

All four writes had independent reports and matching results. Both native
configuration records matched their originals after each test. The level
ranges come from camera capabilities and app controls, not physical tests
of every value. Neither trial establishes physical self-hosted acceptance
or offline operation-code provisioning.

The tests use synthetic messages.
The test suite needs no cloud credentials, hardware or raw captures.
