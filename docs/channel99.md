# Channel-99 push transport and migration

The current library implements the Android channel-99 long-link transport. It still uses
MQTT after an LBS authentication/key-negotiation exchange; it does not use FCM or
require Android/Google services on the receiving Linux machine.

The obsolete HTTP-registration push transport has been removed. This is a
migration, not a drop-in change for existing Home Assistant storage code.
Unmigrated tokens fail with a migration instruction; they are never sent to the
old registration endpoint. Existing polling/API operations remain available.

The pinned `ha-ezviz` consumer has not implemented these prerequisites; see
[HA consumer status](home-assistant.md). CLI migration does not migrate HA storage.

## Beans View

Channel 99 is opt-in for a Beans View account. Start with
`EzvizClient(account, password, brand="beansview", on_token_updated=save_token)`
and call `enable_channel99()`, or use the [CLI](cli.md#beans-view-login).
An ordinary Beans View HTTP session still needs a fresh credential login to
register for push. A migrated token restores both the account brand and the
`beansview-channel99` profile. Use a separate private store; never relabel an
EZVIZ token or copy its saved push keys.

The names are not interchangeable:

| Android app | Registration (PUT, query parameters) | Native MQTT username and topic prefix |
| --- | --- | --- |
| EZVIZ 7.4.1.0421 | `/v3/push/token` | `MOBILE:ys7:<userId>:<featureCode>` |
| Beans View 1.3.6.1023 | `/v3/push` | `MOBILE:NB:<userId>:<featureCode>` |

In `com.bvos.videoapp` (version code 35), `PushClientManager` always includes
channel 99; the extra push parameters are an empty language and protocol
version 2. A Google/Huawei channel is additional and requires its own provider
token; the SDK does not request one. `UserApi.registPush` declares the route
and query fields. Login and refresh already send the two JSON strings as form
fields, and refresh includes the same base64 terminal name as login.
`EZPushManager` caches `pushRegisterJson` and suppresses the separate PUT
when it is unchanged. The SDK saves this value with a successful Beans View
login, refresh, or registration update. Older tokens without it need at most
one successful update; an ordinary broker reconnect does not repeat it.
The app's Retrofit login declaration is v5; the SDK retains its
existing v6 password login by default, with no automatic downgrade.

`EZPushManager` supplies the literal long-link app type `NB`, the signed-in
user ID (not their email or a camera serial), the installation ID, and discovery
from `pushDasDomain` / `pushDasPort`. `LongLinkPushClient` passes them to
`EzLongLink`. The ARM64 formatter in `libezLongLink.so` produced the SDK's
identifier for two synthetic inputs, including a 32-character user ID. No
vendor code, binaries or credentials are distributed here.

**Validation boundary:** Offline tests cover registration, refresh, saved-key
isolation, broker subscription, and a synthetic alarm reaching the callback.
For a live check, use an account and camera you own: receive one ordinary
motion event, stop the listener, restart with only the saved token, and check
for a second event. A successful account login or a running worker does not
prove push delivery. Report only success/failure and the stage, not the token
file, MQTT topic, event payload, or camera identifiers.

## Migrating a login

A web-profile session cannot simply be reused with different HTTP headers.
Construct `EzvizClient` with the account credentials and call
`enable_channel99()`. If EZVIZ requires MFA, handle the existing authentication
exception/verification flow and retry with `sms_code`. Do not put passwords or
verification codes in logs.

Provide `on_token_updated=save_token` when constructing `EzvizClient`. This
synchronous callback saves rotated credentials **before** subsequent service
discovery, so a discovery outage cannot lose a successful token refresh.

Persist the complete returned token securely. It contains the Android profile,
stable feature code, user ID, and refresh credentials. On subsequent starts,
pass the saved token and the same durable callback to `EzvizClient`, then call
`login()` to refresh. If you configured an explicit installation identity, pass
that same identity when restoring the token.

### CLI storage and reuse

The `mqtt` command installs durable storage before login and migrates directly
with `enable_channel99()`, prompting for MFA when required. Its default token
file is `ezviz_token.json`, used for both loading and saving. All CLI token
writes use atomic owner-only files; a write failure stops the operation.
Other CLI commands also persist credential rotation when loading a channel-99
token, even without `--save-token`.

`export_token()` returns a deep snapshot, so changing nested push state in the
export does not change the live client. Resetting the HTTP session with
`close_session()` retains the Android profile for subsequent login/refresh.

### Feature-code identity

By default the SDK uses the legacy MAC-derived `FEATURE_CODE`. Python
applications can select a [persisted installation identity](auth/persisted-client-identity.md)
with `EzvizClient(..., feature_code=...)`. Login, refresh, push, and CAS use the
selected identity. The SDK does not silently adopt the identity from a token.

A missing or mismatched identity marker on a channel-99 token raises
`EzvizAuthTokenExpired`. Restore the identity originally selected for that
installation, or start a fresh login and channel-99 migration under the intended
identity. Do not copy push keys or relabel old credentials.

Login and its factory-created push client share a credential lock: token
mutation, snapshot creation and persistence are serialized. The handshake keeps
its working state separate until it is committed through the saver. Do not
create independent clients sharing the same mutable token/storage without
providing equivalent external coordination.

## Background failures and recovery

Call `push.raise_if_failed()` periodically while listening (the bundled CLI
listeners do this). Storage callback failures stop the worker permanently with
`EzvizTokenPersistenceError`, a subclass of `EzvizPushFatalError`; incomplete
first-device creation and unrecoverable authentication also stop with a fatal
error. These failures are logged without credential-bearing exception details.
Fix storage or reauthenticate/recover the saved state before constructing a new
push client. A failed worker cannot silently be restarted, and `stop()` still
cleans up normally. In Home Assistant, check this method from the integration's
health/update path and surface the failure; do not block the event loop.

Successful login or refresh already sends the registration payload. EZVIZ and
Beans View persist the acknowledged \`pushRegisterJson\`, so reconnecting with
the same registration does not send another PUT. Older saved tokens without
that marker send one update if they connect without refreshing first.
A registration refusal (HTTP or metadata 401/403) attempts one HTTPS refresh
on an isolated transport; successful refresh also records the registration.
Unrecoverable registration failures surface through \`raise_if_failed()\`.
Network outages, rate limits and temporary errors use normal reconnect backoff.

For international EZVIZ, explicit LBS authentication statuses \`1\` and \`5\`
can trigger one fresh handshake: use a session already rotated by polling, or
refresh it once and save it before dialing again. A second refusal stops the
worker. A rotation performed during registration is not repeated if the
initial LBS handshake then rejects it. Recovery keeps the existing device
ID and never repeats an ambiguous first-device creation. An HTTPS
[regional handoff](auth/login-recovery.md#saved-session-refresh-and-regional-handoff)
uses newly discovered LBS endpoints, never the old region's cached address.
If discovery fails after the new session has been saved, a later `connect()`
can rediscover endpoints with that saved session, even after a process restart.
Missing discovery is recoverable; malformed saved endpoints still fail validation.

EZVIZ Android 7.6.9.1104 evidence: \`UserApi.registPush\` defines the update,
\`EZPushManager\` compares the cached registration, and \`libezLongLink.so\`
maps statuses \`1\` and \`5\` to the callback handled by
\`LonglinkSessionRefreshUtil\`. The SDK follows that decision with bounded
offline-tested recovery; live delivery after recovery has not been verified.

## Receiving events

```python
# This is an application-provided synchronous, durable save operation.
# The supplied snapshot contains secrets; store it privately and atomically.
def save_token(snapshot):
    application_token_store.save(snapshot)

client = EzvizClient(token=saved_token, on_token_updated=save_token)
push = client.get_mqtt_client(on_message_callback=handle_decoded_event)
push.connect()
# ... application continues polling independently ...
push.stop()
```

`connect()` starts a background worker; it does not mean the broker has accepted
the connection. Polling must remain independent of push availability. The
callback payload and `messages_by_device` cache use the notification decoder
described below.

`on_token_updated` is the single persistence callback. Set it on `EzvizClient`;
`get_mqtt_client()` passes it to the push transport automatically. When constructing
`MQTTClient` directly, supply the same callback name there. It is mandatory for
push reception and receives a deep snapshot of
the **whole token**, not just push fields. It runs on the worker thread and must
not return until storage succeeds. In Home Assistant, marshal storage work onto
the event loop and wait for completion from the worker; never block HA's event
loop waiting on that same worker. Login-time token saving alone is insufficient:
new push keys arrive after login.

A failed save aborts connection establishment. An interrupted first-device
creation is not automatically repeated because the server may already have
allocated an identity. Preserve the pending state for recovery.

## Lifecycle and current limits

- Reconnects negotiate a fresh session key through LBS, rather than reconnecting
  Paho with a stale session key.
- HTTPS token rotation triggers existing-device authentication, retaining the
  saved push-device ID.
- Direct JSON notifications (domain 9000, command 1) are delivered without an
  application reply. Live testing found that publishing the native-style XML
  reply to `/9000/2` causes an immediate broker disconnect. Paho still handles
  MQTT-level acknowledgements according to the incoming message QoS.
- Native binary-message acknowledgement helpers remain experimental; their live
  broker behavior is not validated by the direct JSON notification tests.
- `stop()` interrupts active socket reads and retry waits. Pending DNS/HTTP/TCP
  establishment can exceed the five-second join deadline; in that case it raises
  `TimeoutError` while cancellation remains signalled. Outside its own callback thread, it does not report successful shutdown
  while its worker is known to be running. DNS timing is OS-dependent.
- Callbacks run on the worker thread. Calling `stop()` from the message callback
  does not join its own thread.
- Binary mobile event variants are understood at the framing level but not yet
  exposed through the legacy decoded notification interface.
- Server status10 (invalid master key) clears only that key, persists the recovery
  state, and reauthenticates the existing device on the next connection. Other
  errors do not trigger this fallback.
- Phone coexistence and extended outage testing remain release-validation work.

No Android binaries, account data, captured live payloads, or research emulator
code are included in the library or its portable tests.

## Implementation boundaries

- `cloud/auth.py` owns the shared HTTPS refresh operation. Both public login and
  background push use it; MQTT does not instantiate another `EzvizClient`.
  Callers keep ownership of the credential lock, durable-save callback and
  HTTP transport. Background requests copy mutable request state but borrow
  the caller's adapters, preserving proxy/certificate/TLS configuration.
- `cloud/token.py` contains the persisted token schema and boundary validators.
  Historical `ClientToken`, `EzvizToken` and `ServiceUrls` imports remain
  available. Partial login tokens still require runtime validation before push.
- `push/longlink/codec.py` implements only EZVIZ wire encoding and cryptography. PKCS#7
  padding uses `cryptography`; the fixed IV and native key derivation remain
  protocol requirements, verified against synthetic native vectors.
- `push/paho.py` isolates Paho 2.x's private runtime keepalive field. There is no
  public setter; a compatibility test verifies actual ping scheduling. Paho
  automatic reconnect is intentionally not used because each reconnect must
  first negotiate fresh EZVIZ keys through LBS.

These internal refactors do not change public callbacks, token file format,
lifecycle, or direct-event delivery behavior.


### Migration and persistence ordering

`enable_channel99()` holds the shared credential lock through migration and
login, including MFA requests. Exports, factory creation, polling and logout
cannot observe a partially installed profile. If MFA or login fails, no legacy
session header, discovery or push identity is retained under the Android profile.

Push state is staged in a detached snapshot and published to the live token only
after the persistence callback succeeds. Failure before AUTH-III allocation leaves
fresh in-memory state retryable after storage repair. Once the pending-creation
marker is committed, failure to save returned device keys leaves that marker in
place: automatic retries must not allocate another device. This differs from
HTTPS token rotation, where the server has already rotated the credentials and
the new credentials must remain in memory even if their save fails.

### Broker setup failures

The worker surfaces permanent MQTT CONNACK refusals (invalid identity,
credentials, authorization or protocol negotiation) through `raise_if_failed()`.
An explicit SUBACK refusal of the single event topic is also fatal: MQTT 3.1.1
provides no more specific reason for that refusal. Callers should inspect account
permissions/configuration rather than silently retrying the same subscription.
Server-unavailable responses and transport failures remain retryable. Missing
CONNACK/SUBACK responses time out after 30 seconds of broker setup and retry with
fresh LBS credentials. Only a matching successful SUBACK marks the session ready;
late callbacks during shutdown cannot restore readiness or deliver messages.
Numeric broker reasons are retained for diagnostics, and transport cleanup errors
cannot replace an already-recorded permanent refusal.

## Notification decoding

`push.notifications` is a pure, credential-free decoder. The historical
`MQTTClient.decode_mqtt_message` method delegates to it; decoding no longer stops
the connection on a malformed notification. Invalid JSON, UTF-8 and non-object
roots raise a safe `PyEzvizError`; the payload handler discards that notification
without shutting down the worker. Framing/broker failures retain their own
transport recovery policy.

The retained Android 7.4.1 push parser distinguishes these ext layouts:

| ext format | Decoding |
| --- | --- |
| CSV family 1 | Existing alarm fields, plus customerType from slot 8 and subType from slot 19 (zero-based) |
| CSV family 14 | Calling time/serial/channel, calling_type, calling_id, calling_status, image/crypt/checksum and optional analysis/custom fields |
| JSON object or JSON-encoded object | Retained as an object; control x-type values are not translated into alarms |
| Other CSV family | channel_type and opaque raw_fields; no invented camera-alarm identity/code |

Existing family-1 field aliases `resource_type` and `sequence_number` and the
`EXT_FIELD_NAMES` tuple remain available. Their historical names do **not**
establish their protocol meaning. The new aliases allow
`normalize_intercom_event` to retain qualified unlock methods and ring subtypes.
Call IDs are not alarm message IDs, and call type/status are not alarm codes.
Family-14 notifications reach callbacks/cache but do not automatically produce a
ring event or imply supported answer/hangup controls. Unknown call status values
remain numeric and uninterpreted. Unknown CSV layouts intentionally no longer
receive the incorrect family-1 schema.

Offline synthetic encrypted `/9000/1` frames exercise framing, decryption,
notification decoding, cache, callback and intercom normalization together. They
also verify that direct notifications publish no application reply. These tests
are **not** a live HP7 ring/unlock delivery test. The LBS handshake, feature-code
identity, credential persistence, subscriptions and acknowledgement policy are
unchanged. Native binary mobile messages are still framing-only and are not
exposed by the decoded notification interface; their event semantics require
separate evidence before implementation.

### MQTT topic and payload map

The account and the camera use different connections. Identify the connection
and direction **before** interpreting the pair of decimal numbers at the end
of a topic. For example, the Husky sent command number `12355` under six
domains during a cloud reconnect. Only `1100/12355` is the switch report
handled by the [self-hosted server](selfhosted.md).

| Connection and direction | Observed topic shape | What the receiver sees |
| --- | --- | --- |
| Channel 99 to the app installation | `/<mobile identity>/1000/1` | Control: `HttpDNS` or `KeepAlive` observed. No notification callback. |
| Channel 99 to the app installation | `/<mobile identity>/9000/1` | Direct JSON notification. Look inside `ext` for the device and event family. |
| Cloud to Husky | `/<device>/1001/18699` | Switch command during LED changes. |
| Husky to cloud | `/1100/18700`, `/1100/12355` | Switch result and switch report are distinct messages. |
| Cloud to Husky | `/<device>/2000/13331` | Observed during alarm tone changes, not the Sound toggle. |
| Husky to cloud | `/2000/13332`, `/2000/13333` | Tone-related publishes; exact body schemas and roles unverified. |

The Channel-99 client subscribes to `/<mobile identity>/#`, not a camera
serial. After decryption, the SDK reads a two-byte big-endian metadata length,
then that many bytes of JSON metadata (integer `Seq`, string `CmdVer`), then
the body. These fields describe the envelope, not the setting. For `9000/1`
the decoded callback gets the notification object, not the topic or metadata.
A synthetic example after decoding:

```json
{"ext":{"x-type":"devStatus","deviceSerial":"TESTCAM001","localIndex":"0","key":"switch_22","value":false}}
```

### Reading any device status report

Use the decoded callback to collect individual properties. This helper
accepts unknown keys without assigning them a meaning:

```python
from pyezvizapi.push.notifications import normalize_device_status_event

properties = {}


def on_message(payload):
    event = normalize_device_status_event(payload)
    if event is not None:
        properties[event.property_id] = event.value
```

Pass `on_message` as the `on_message_callback` to `client.get_mqtt_client()`.
This example keeps the last **received** value for each property, not a
confirmed snapshot. Use a queue or lock if sharing it across threads.

A `DeviceStatusEvent` requires a decoded `devStatus` object, an alphanumeric
`deviceSerial` (1–32 ASCII characters), a nonblank `key`, a `value` field
and a `localIndex` string of 1–10 ASCII digits without leading zeros.
The helper converts the index to an integer channel (`"0"` is device-wide
on this Husky). A nonzero index does not establish support for a particular
model. An explicit JSON null becomes `None` **in the event**; a missing
value or invalid report returns no event. Lists and objects are copied.
Numbers, strings and booleans are not coerced. Optional metadata is
`None` when absent or of the wrong type. Treat the fields as private.
A property report is not a write receipt.

### Feature domains and timestamps

`event.property_id` is the tuple `(serial, channel, domain, key)`.
Its optional `domain` comes from a nonblank string in `ext.domain`, **not**
the MQTT topic number. Two domains can use the same key. Changes to the
value or timestamps do not change the property ID. This does not change
`messages_by_device`: that cache still holds only the latest notification
per device.

The Android app's v4 `devStatus` handler reads a feature domain and key
together. For example, `BatteryMgr` / `BatteryStatus` also names a
[cloud battery read](battery-controls.md). This is an app reference,
not evidence of a battery report on the Husky. The v3 handler recognizes
keys including `power_status`, `lock_status` and `defence_setting`.
The SDK preserves `ext.version` as `event.version` when it is a string,
but uses the presence of a domain, not a version number, to distinguish
qualified properties. A qualified `switch_3` or `defence_setting` is a
generic property, not a legacy LED or defence report.

Three independent optional integer fields stay in wire units:
`event.timestamp` from `ext.timestamp`, `event.message_server_time` from
`ext.messageServerTime` and `event.push_time` from the outer `pushTime`.
None substitutes for another. Do not infer ordering across those clocks.

### One H9c indicator change, two reports

On one H9c, switching the main status LED off and back on twice produced
**two** `devStatus` callbacks per change on `9000/1`. Both used
`localIndex: "0"`. The off reports differed as follows:

| Version | Domain | Key | JSON value |
| --- | --- | --- | --- |
| `v3` | absent | `switch_3` | `false` |
| `v4` | `IndicatorLight` | `IndicatorLightCfg` | `{"enabled": false, "mode": "lightKeepOn"}` |

When the LED was switched back on, both booleans were `true`. The mode
stayed `lightKeepOn` throughout. Both reports carried `messageServerTime`
and `pushTime`; only v4 carried `timestamp`. The v4 callback followed v3
by 245–484 ms in these four pairs. Do not rely on that order, wait for a
second report, or count the pair as two changes.

Use `normalize_status_led_event` for the unqualified switch. It returns
`None` for the v4 report, **not** an off state. Use the
[per-property callback](#reading-any-device-status-report) to retain both
reports: by the time you check `messages_by_device`, the feature object
may already have replaced the switch.

In the second cycle the cloud feature snapshot initially lagged the
switch on both changes, then agreed with the reports. Other switch IDs
(`1`, `21`, `31`, `32`, `38` and `42`) also appeared in the first cycle
and matched later reads. Only switch 3 was changed deliberately.

### Tracing routes without logging payloads

A callback alone cannot distinguish an unhandled route from no delivery.
Enable just the structure logger, with an application log handler that
accepts debug records:

```python
import logging

logging.getLogger("pyezvizapi.push.structure").setLevel(logging.DEBUG)
```

After envelope validation but **before** route dispatch, it records numeric
domain and command (0–65535, otherwise `other`) and body byte count.
For decoded notifications it also reports the family (including short
numeric CSV codes), and for `devStatus` the value type and, for objects,
the distinct top-level member types. Only `defence_setting` and
`switch_<1–4 digits>` are named; other keys become `other`. Inspect the
event locally to identify a new key. The logger omits topics, serials, raw
values, message timestamps and request IDs. Do not enable general MQTT
debug logging when collecting a redacted trace.

Binary messages under domain `9000`, commands `0x6000` through `0x6fff`,
have a separate path. A 56-byte header declares two segment lengths; the
trace reports the validated segment lengths and remaining byte count,
not the opaque ID or contents. Valid frames keep the existing application
reply and do not produce a notification callback. These boundaries are
tested with synthetic frames, not a live Husky binary report. A missing
log entry does not rule out traffic outside this subscription or frames
rejected before envelope validation.

### Two control bodies on one route

One live Channel-99 session delivered two `1000/1` messages and then a
`9000/1` notification. All three had integer `Seq` and `isCrypto`, string
`CmdVer` and `Compress`, and no `MsgType` in the decoded metadata. This
describes one trace, not additional required fields.

| Body on `1000/1` | Observed JSON fields | SDK behavior |
| --- | --- | --- |
| `HttpDNS` | `enable` (integer), `httpDNS` (string), `exception` (array; sampled entry has a string `addr`) | Does not change name resolution or keepalive. |
| `KeepAlive` | `Interval` (integer) | Updates the MQTT keepalive, not device state. |

Inspect the object, not the order or length. Neither control is a device
event. Synthetic tests replay both orders with a cached notification.

### Camera-side evidence and limits

In eleven capture windows on one Husky, all 223 camera-originated PUBLISH
messages had RETAIN set and all 64 sent to the camera had it clear. Both
directions used QoS 0. This is not a routing rule. Even the LED switch
result and report arrived in both orders, so neither RETAIN nor arrival
order distinguishes a result from a state update.

The [public EZIoT device sender](https://github.com/ccxw/ez_iot_os/blob/e2efc021c18ced985cc9330268597e2f457ffe00/eziot/core/link/das_transport.c#L1068-L1086)
sets RETAIN for both roles and writes a separate
[`MsgType` (1 request, 2 response)](https://github.com/ccxw/ez_iot_os/blob/e2efc021c18ced985cc9330268597e2f457ffe00/eziot/core/link/sdk_kernel_def.h#L105-L106).
Its [sequence handling](https://github.com/ccxw/ez_iot_os/blob/e2efc021c18ced985cc9330268597e2f457ffe00/eziot/core/link/ezdev_sdk_kernel.c#L410-L436)
allocates a new `Seq` for a non-response and preserves the supplied one
for a response. This is reference behavior, not a decode of Husky tone
messages. Do not require device-sender metadata on incoming app frames.

The [reference command definitions](https://github.com/ccxw/ez_iot_os/blob/e2efc021c18ced985cc9330268597e2f457ffe00/eziot/core/link/dev_protocol_def.h#L66-L96)
also match the observed switch command numbers (`0x490B` = 18699 and
`0x490C` = 18700). Two other startup exchanges have candidate meanings:
`1000/13433` matches an LBS redirect request and `6000/10339` followed by
`6000/10340` matches an upgrade query and response. The latter is not
evidence that firmware was installed. Neither body was decoded on the Husky.

### Air Husky notifications on one subscription

A passive Channel-99 session received a Husky alarm on the same MQTT message
route (`9000/1`) used for the LED reports. The alarm carried CSV family `1`
in `ext`; the SDK decoded it as camera channel `1`, alarm code `10002`, a
timestamp, and a message ID. The LED report used a JSON object in `ext`.
Branch on the decoded payload, not the MQTT route.

The LED callbacks also carried integer `pushTime` in the notification and
integer `messageServerTime` inside `ext`, alongside a string `ext.version`.
The SDK preserves them in the decoded callback. Neither timestamp has been
verified as the instant the camera applied the change. Do not confuse
`ext.version` with the outer envelope's `CmdVer` or require a particular
version string to recognize a report.

Use the callback to process both kinds of notification. `messages_by_device`
is a latest-message cache, not a history or per-property state store: an alarm
can replace the last LED message and vice versa. An alarm does not change LED
state. The synthetic mixed-stream test covers both arrival orders without
reusing live account data.

### Air Husky status LED

Pass the decoded Channel-99 callback payload to
`pyezvizapi.push.notifications.normalize_status_led_event(payload)`. It
returns a read-only `StatusLedEvent` with the device serial, channel 0 and an
`enabled` boolean, or `None` when the payload is not a recognized LED report.
It recognizes the observed `devStatus` / `switch_3` message with a string
`localIndex` of `"0"` and a JSON boolean value. Missing or unrecognized
fields do not mean off.

On one Air Husky, off/on writes through `EzvizClient.set_switch()` produced
matching push values and matching fresh cloud reads. This verifies cloud
notification delivery after an SDK write, not support across camera models
or delivery after changes from a different client. Match the report's serial
to your device. Keep cloud readback for initial state, missed notifications
and reconnects; a push update does not establish current availability.

Cloud writes still use HTTPS. Channel 99 is the cloud notification path; this
does not establish permission to publish camera commands through it. For
verified direct MQTT LED commands on an enrolled Husky, see the
[self-hosted server](selfhosted.md#opt-in-husky-status-led).

### Switch reports

Use `normalize_device_status_event(payload)` to inspect a property without
assuming that it is an on/off setting. For an unqualified `switch_<id>` key,
`event.switch_id` is the numeric ID. The parser accepts 1–10 ASCII digits,
starting with 1–9, so a malformed key such as `switch_03` cannot alias the
LED. Other keys remain available as generic properties with no switch ID.
`event.switch_type` resolves the ID against
[`DeviceSwitchType`](device-switches.md) or returns `None` for an unknown ID.

For example, a synthetic report with key `switch_98765`, index `"2"` and value
`0` keeps ID `98765`, channel `2` and the integer `0`. No switch name or
boolean state is inferred. The redacted logger intentionally accepts fewer
digits than the parser; inspect the event locally for the original key.

For on/off controls, `normalize_switch_status_event(payload)` returns a
`SwitchStatusEvent` only for a known ID and a JSON boolean. It preserves
the reported channel. Match both serial and channel before updating state.
The LED-specific helper still accepts only channel 0; `defence_setting`
is a separate object, not a switch. None of these helpers sends a command.

### Additional Air Husky settings

Five switches on one Air Husky produced matching off/on `9000/1` reports
and fresh cloud reads. All had `x-type: devStatus`, `localIndex: "0"` and
boolean values. This is evidence for the format, **not** a guarantee
that every enum member, firmware or channel sends a notification.

| Key | SDK switch | Setting | Change made through |
| --- | --- | --- | --- |
| `switch_1` | `ALARM_TONE` | Voice Prompt | SDK |
| `switch_3` | `LIGHT` | Status LED | SDK |
| `switch_10` | `INFRARED_LIGHT` | Infrared Light | SDK |
| `switch_22` | `SOUND` | Sound | EZVIZ app |
| `switch_702` | `LOGO_WATERMARK` | Logo Watermark | SDK |

Voice Prompt and Logo Watermark sometimes reported the new state before
the first **matching** cloud read. If the first read is stale, allow time
for it to converge rather than resending the write. The alarm sound mode
remained Silent during both tests. Infrared Light reports the setting,
not whether the camera is presently illuminating a scene.

The app's **Alarm Notification** toggle and the SDK's
`set_camera_defence()` both produced `devStatus` with
`key: defence_setting` and `localIndex: "0"`. The API test verified
`value.status` as integer `0` (off) and `1` (on), matching fresh reads of
`STATUS.globalStatus`. The object's other observed members, `actor` and
`type`, were strings; their meanings are not inferred.
`NODISTURB.alarmEnable` stayed unchanged. This is not a motion event,
a detection algorithm setting, or a Do Not Disturb report.

Use `normalize_defence_setting_event(payload)` for the evidenced binary report.
Other status codes remain unknown to this helper.

In separate SDK tests, fresh reads confirmed both the change and the
restoration for Do Not Disturb (`NODISTURB.alarmEnable`), motion sensitivity
(type 0), device offline notifications (`deviceInfos.offlineNotify`) and
notification cooldown. No matching Husky report arrived on the subscribed
Channel-99 feed during those windows. Device offline notifications are a
preference, not an online/offline transition or channel switch 26. Keep
readback for these settings.

### Alarm tone is not the Sound switch

Across six observed tone changes on one Husky, each `2000/13331` was followed
by both `2000/13332` and `2000/13333`, in either order. Both were QoS 0
PUBLISH packets with the retain flag set, not MQTT PUBACK packets. In two
cloud startup traces the Husky also sent `2000/13333` with no preceding
`2000/13331` on the observed connection. Do not count it as proof of a new
write or infer the tone from its timing.

In a separate three-minute app test, the Channel-99 subscription stayed
ready without reconnecting. Before SDK filtering, only `1000/1` and
`9000/1` arrived. No decoded notification reported a tone change, although
cloud reads showed Silent, Soft and Silent again. This is a result for
that subscription and window, not a claim about all firmware or clients.
Neither `switch_1` nor `switch_22` reports the selected
[alarm sound mode](audio-controls.md#reported-alarm-sound-modes) in these tests.
