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

## Mainland China accounts

Use `--brand ezviz-cn` for accounts on `api.ys7.com`. If you only want to
[check sign-in without push](auth/mainland-china.md#check-login-without-push),
do **not** start a listener. Both listeners opt into Channel-99 during login,
before they connect to MQTT. A regular login is not a prerequisite.

### Start and restart the listener

For the first run, choose a **new** token filename in a private directory.
The standalone listener prompts for credentials and writes received events
to the terminal and `mqtt_messages.jsonl`. Keep the token and logs private.
This command selects the [login form automatically](auth/mainland-china.md#how-the-sdk-chooses-a-login-form):

```bash
python -m pyezvizapi.cli.mqtt_listener --brand ezviz-cn --token-file mainland-push.json
```

For a planned v3 test, add `--login-api v3` to that command **before** the
first run. Do not switch routes after a [login refusal](auth/mainland-china.md#interpreting-a-refusal).
A saved session takes precedence over password login; a version flag does not
force a fresh attempt.

Stop with Ctrl+C. On the same installation, reuse the saved push token
without supplying a username or password:

```bash
pyezvizapi --token-file mainland-push.json mqtt
```

For Python consumers, use the same [durable token callback and shutdown
procedure](#migrating-a-login) as other accounts:

```python
client = EzvizClient(account, password, brand="ezviz-cn", on_token_updated=save_token)
client.enable_channel99()
listener = client.get_mqtt_client(on_message_callback=on_event)
listener.connect()
```

Here `save_token` must synchronously persist the **entire** snapshot in private
storage and `on_event` is your callback. On shutdown, call `listener.stop()`
before `client.close_session()`. Use a separate token store, not a token or
push keys copied from the phone or an international account. A saved mainland
token restores its own profile. Regular HTTP login does **not** opt into push.

### Mainland registration

1. **Sign in.** A fresh `enable_channel99()` sends `pushRegisterJson` in the
   password POST. Migrating an ordinary session requires fresh credentials;
   changing headers or editing a token is not enough. The app and SDK use
   the same [login and push header omissions](auth/mainland-china.md#android-and-sdk-request-differences).
2. **Discover the push service.** The SDK saves the session before discovery.
   Channel-99 needs a valid `pushDasDomain`; `pushDasPort` defaults to `8666`
   only when absent. The legacy `pushAddr` alone is not enough. An ordinary
   login can succeed without a usable push endpoint.
3. **Update registration only if needed.** Login and refresh already include
   the initialized app's numeric `[{"channel":99}]`. A matching saved value
   skips the form-encoded `PUT /v3/push/token`, so not seeing a PUT is normal.
   An older string value (`[{"channel":"99"}]`) migrates on the next successful
   push-enabled refresh or update. The SDK does not register phone-vendor tokens.
4. **Connect and subscribe.** The worker negotiates keys with the push service
   (LBS), then connects to the MQTT broker and subscribes. Mainland and
   international EZVIZ share the `ys7` topic format, not saved credentials.

If the registration PUT returns HTTP 2xx with `meta.code=404`, the worker
waits five seconds and retries once, unless stopped or the session changes.
An HTTP 404 or a second business 404 is a registration failure. This retry
does not repeat the password login or apply to other brands.

**If discovery fails after login**, keep the saved push token. On a token-only
restart the CLI refreshes the session. A successful mainland push refresh
drops an invalid cached endpoint, saves the rotated credentials and requests
discovery again if needed. In Python, call `client.login()` on the restored
push client before starting the listener. Calling `connect()` directly with
a malformed saved endpoint still fails validation. Do not delete the token
or copy a phone's keys to work around discovery errors.

### Verify delivery and phone coexistence

The standalone CLI's `Listening for MQTT messages...` line means the worker
started, **not** that the broker accepted the subscription. In Python, check
`listener.raise_if_failed()` periodically and inspect
`listener.get_push_diagnostics()["state"]`. A state of `"connected"` requires
a matching successful [subscription acknowledgement](#broker-setup-failures).
It does not prove that a particular device sends events.

In a [live Y3000FVX test on `404586a`](https://github.com/RenierM26/pyEzvizApi/issues/507#issuecomment-7674396362),
explicit v3 login included Channel-99 registration. No separate registration
PUT was needed. Service discovery, the LBS handshake, MQTT connection and
subscription acknowledgement succeeded. The SDK received **five callbacks
from the lock in 90 seconds**. The official app stayed signed in and continued
receiving notifications during that window.

In a [follow-up test on `dbda7fe`](https://github.com/RenierM26/pyEzvizApi/issues/507#issuecomment-7694987806),
the same reporter reused the saved session across two days alongside the
official app without another password login or push registration. A single
unanswered doorbell press produced a matching **family-14 call** (type 0,
status 1) and a notification in the app. A separate package test notified
neither client, so package delivery is still unverified. See the
[VideoLock observations](channel99-evidence.md#y3000fvx-videolock) for
the limits of the door and lock evidence.

To check individual events on a lock you own:

1. Press the doorbell once without answering or unlocking. Test package
   detection separately after checking the [package watch area](channel99-evidence.md#package-watch). Compare each action with the app's notifications
   and the [SDK callbacks before filtering](#summarizing-a-test-callback). Record relative timing and
   numeric event codes, including zero. Repeat with the app in the foreground
   and in the background.
2. Stop the listener, [restart from the saved token](#start-and-restart-the-listener)
   and repeat. A quiet listener alone cannot tell you which stage failed.
3. Report the SDK revision, login mode, last confirmed stage and event kinds.
   For callbacks, share only [sanitized fields](https://github.com/RenierM26/pyEzvizApi/issues/507#issuecomment-7675074882)
   such as relative timing, message family, numeric codes and whether an ID
   was present. Keep tokens, topics, raw payloads and identifiers private.

**Transport limits.** Login, discovery and registration use HTTPS. The SDK's
native LBS and MQTT connections use TCP without TLS. It verifies keyed
handshake responses and decrypts event payloads, but does not verify a
separate authentication tag for each notification. Do not treat a received
event alone as authorization for a security-sensitive action.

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

`pyezvizapi.push.notifications` is a pure, credential-free decoder.
`MQTTClient.decode_mqtt_message` delegates to it. Invalid JSON, invalid
UTF-8, excessive JSON nesting and non-object roots raise a safe
`PyEzvizError`. The receiver discards malformed notifications without
shutting down the worker. Framing and broker failures retain their own
transport recovery policy.

The international (`com.ezviz` 7.6.9.1104) and mainland (`com.videogo`
7.9.9.261119) Android builds dispatch by message family, not by translated
text. Their `AnalyzePushMessageManager` implementations differ in a few
CSV fields. The MQTT listener selects the layout from its account profile,
never from the incoming message. Standalone `decode_notification(raw)` defaults
to international EZVIZ. For mainland CSV, import `MAINLAND_CHANNEL99_PROFILE`
from `pyezvizapi.constants` and pass `profile=MAINLAND_CHANNEL99_PROFILE`.

| `ext` family (zero-based slots) | International EZVIZ | Mainland EZVIZ |
| --- | --- | --- |
| 1: alarm | Existing alarm keys, `customerType` (8) and `subType` (19) | Same, plus `alarmId` (10), `analysisType` (13), `analysisResult` (14) and `alarmFileId` (15) |
| 2: leave message | Time (1), serial (2), channel (3), code (4), ID (5), optional length (6) and subtype (11) | Same |
| 3: device update | Code (1), time (2), serial (3), channel (4, see below), numeric `subType` (6) | Same first four fields, numeric `subType` (5) and `calling_type` (7) |
| 4: system message | Type (1), subtype (13), named `dev` and `type` in metadata (14) | Same type and subtype slots; positional `dev` and `smartType` in metadata (14) |
| 14: call | `calling_type` (4), `calling_id` (5), `calling_status` (6), `analysis_type` (10), `custom_info` (15) | Same call fields, but `custom_info` is at 14 |

**Alarms.** Mainland aliases are added alongside the existing `file_id`,
`is_dev_video`, `metadata` and `msgId` keys. For recognized intercom alarms,
an existing ID takes precedence. If it is missing or empty, the mainland
`alarmId` can supply the ID. A `file_id` alone is never an alarm ID.

**Leave messages.** Family 2 retains `channel_type="2"` and `raw_fields`.
With a serial of 1–32 ASCII letters or digits, a nonblank ID, a valid
channel and a numeric code, it adds `time`, `device_serial`, `channel_no`,
`leave_event_code` and `leave_id`. Empty or `-1` channels mean unknown
(`-1`). Numeric `leave_length` and `subType` are optional. This is a
message left on the device, not evidence of someone leaving, a doorbell
press or a package delivery. The SDK does not fetch any media.

**Device updates.** The serial is one slot later than in an alarm. Both
layouts retain `channel_type="3"` and `raw_fields` and add `device_event_code`,
`time`, `device_serial` and `channel_no` for valid messages. International
Android accepts four fields and uses channel `-1` unless more than five
fields remain after dropping trailing empty fields. The mainland layout
requires a channel slot. Slot 5 can contain private customer or entrance
data; never share it. It is not an international subtype, even if numeric.

**Calls.** Use [`normalize_intercom_call`](intercom.md#call-updates) for
family 14. Call IDs and statuses are not alarm IDs and codes. Neither a
call nor a device update automatically creates a ring event.

**Attribution and caching.** The device ID must come from `ext`, not from
the outer `deviceSerial`. A valid leave, device or system message can now
replace the last cached message for its device. For all families, an outer
`deviceSerial` that conflicts with the embedded identity prevents a cache
update and a normalized event, but the raw callback still runs. For legacy
JSON without an outer ID, the raw cache still prefers `device_serial` over
`deviceSerial`; use the normalizers to reject conflicting aliases.

**Numeric codes.** Leave, device, system and call codes accept nonnegative
integers up to 2,147,483,647 or strings of 1–10 ASCII digits in that range.
Zero is valid. A missing or invalid required code leaves families 2–4
opaque. Optional codes are omitted when invalid. Malformed call codes do
not create call events.

JSON objects and JSON-encoded objects stay objects. Unsupported CSV families,
unrecognized device layouts and Beans View families 2, 3 and 4 retain only
`channel_type` and `raw_fields`.

Offline synthetic encrypted `/9000/1` frames exercise framing, decryption,
notification decoding, cache, callback and intercom normalization together. They
also verify that direct notifications publish no application reply. These tests
are **not** a live HP7 ring/unlock delivery test. The LBS handshake, feature-code
identity, credential persistence, subscriptions and acknowledgement policy are
unchanged. Native binary mobile messages are still framing-only and are not
exposed by the decoded notification interface; their event semantics require
separate evidence before implementation.

### Family 4 system messages

A system message is not a family-1 alarm or a JSON `devStatus` report. The SDK
keeps `channel_type="4"` and the private `raw_fields` list. Slot 14 is
`raw_fields[13]` because the list excludes the family. An empty final slot
still counts toward the Python list length.

With a numeric type and one valid embedded `dev` (1–32 ASCII letters or
digits), the decoder adds `device_serial`, `system_event_code` (the original
slot-1 alarm type) and, when numeric, `subType`. It splits slot 14 on `|`:

- **Mainland:** Require `dev=` in the second segment. Read numeric
  `smartType=` only from the fourth segment as `smart_type`.
- **International:** Look up keys case-insensitively in any order. A numeric
  `type=` is kept separately as `metadata_type`, not substituted for the
  original code. Do not infer a mainland smart type.

Missing, duplicate, misplaced or invalid device keys leave the CSV message
opaque. Use the [summary](#summarizing-a-test-callback)
to check attribution. No code here establishes a door opening, unlock
method, bolt position or package detection.

### Summarizing a test callback

Run this at the start of your existing Python callback, before any event or
device filters. Supply the target serial locally. Do not poll
`messages_by_device` for a history: it retains only the latest callback
with a serial per device.

```python
from time import monotonic

from pyezvizapi.push.notifications import summarize_notification


def make_observer(target_serial):
    start = monotonic()

    def on_event(payload):
        summary = summarize_notification(payload, target_serial=target_serial)
        print(round(monotonic() - start, 1), summary)

    return on_event
```

Pass `make_observer(target_serial)` as `on_message_callback`. Note the elapsed
time of each action after subscription succeeds. For a synthetic incoming
call, the summary would be:

```text
{'target': 'match', 'channel_type': 14, 'calling_type': 0, 'calling_status': 1, 'analysis_type': 0, 'has_calling_id': True}
```

Only matching devices return event codes. A different device returns
`other_device`; missing, invalid or conflicting serials return `unattributed`.
The summary retains zero, limits codes to 0–65535 and reports ID presence
rather than values. It excludes custom fields, family-3 subtype, URLs,
timestamps and raw payloads. It does not change other logging or sanitize
the standalone CLI's message file.

For an unknown callback or object-valued report, opt in inside the observer:

```python
summary = summarize_notification(payload, target_serial=target_serial, include_structure=True)
```

- **Unattributed:** `reason` distinguishes a missing or non-object `ext`,
  no serial in `ext`, an empty or invalid identifier, and conflicting
  identifiers. `outer_serial_present` only indicates presence. A known
  message family or `x-type` may be shown (otherwise `other`), along with
  `opaque_tail_length` for raw fields (32 means 32 or more). No event codes
  or property details are included. Never infer a device from timing.
- **Families 1 and 2:** For a match, `include_structure=True` adds
  `analysis_type` when the mainland alarm alias `analysisType` is present,
  or `leave_event_code` and `subType` for a leave message. It omits the
  analysis result, leave ID and length.
- **Family 4:** For a match, `include_structure=True` adds
  `system_event_code`, `subType`, `smart_type` and `metadata_type`.
  Missing or out-of-range codes appear as `None`. For an unattributed
  message with a valid numeric type and a slot 14, `has_system_metadata`,
  `has_dev_key` and `has_smart_type_key` indicate presence only. They do
  not mean the fields are valid or in the right position.
- **Matching `devStatus`:** Check `version`, `has_domain`, `has_local_index`,
  `lock_status_key` and `lock_feature` (the exact pair
  `DoorLockCtrl/DoorLockStatus`). These are hints, not a property identity.
  `value_type` and, on objects, `door_type`, `lock_type` and `signal_type`
  describe JSON types, not values. `missing` and `null` are distinct.
  For a [v3 lock status](#lock-status-reports) encoded as a JSON string,
  `value_type` stays `string` while the member types describe its contents.
- **Other device:** Still only `{"target": "other_device"}`.

Share only summaries and relative order. Keep identifiers, exact times,
property names outside the allowlist, values and full events private.

### Reading motion notifications

Use the existing decoded callback, without changing the raw message cache:

```python
from pyezvizapi.devices.camera_events import normalize_camera_event


def on_message(payload):
    event = normalize_camera_event(payload)
    if event is not None:
        print(event.event_type, event.source, event.channel)
```

This returns a [CameraEvent](selfhosted.md#passive-camera-events) with
`source="channel99"` for a family-1 alarm with numeric code `10002`, an
explicit device and a positive channel. Calls, status changes and unsupported
codes return `None`, not a motion-clear signal. No translated title is used.
An observed local time is returned as a naive datetime, not converted to UTC.

The optional `alarm_ref` comes from a matching base `file_id`; it does not
come from the picture URL or the separate `message_id` (`msgId`). Treat these
fields and the serial as private. An unrecognized reference or timestamp
is left unset. Similar ID formats across transports do not establish
same-incident delivery. The helper is stateless and never merges messages.

### Reading any device status report

An alarm, a call and a setting change can all arrive on the same MQTT
route. Pass the **decoded callback payload** to the helpers in
`pyezvizapi.push.notifications`. They return an event or `None` (not a
match). **No match does not mean off.** No helper sends a command.

```python
from pyezvizapi.push.notifications import normalize_device_status_event

properties = {}


def on_message(payload):
    event = normalize_device_status_event(payload)
    if event is not None:
        properties[event.property_id] = event.value
```

Pass `on_message` as `on_message_callback` to `client.get_mqtt_client()`.
The example keeps the last **received** value for each property. Limit
the devices and keys you retain in a long-running application; use a queue
or lock across threads. The SDK's `messages_by_device` still stores only the
latest notification per device. An alarm can replace a switch report there.

A synthetic decoded report:

```json
{"ext":{"x-type":"devStatus","deviceSerial":"TESTCAM001","localIndex":"0","key":"switch_22","value":false}}
```

`normalize_device_status_event` returns a `DeviceStatusEvent` even for an
unknown key. It requires:

- `ext["x-type"] == "devStatus"`, a nonblank string `key` and a present
  `value`. JSON null is a value (`event.value is None`), unlike a missing field.
  Lists and objects are copied. Numbers, strings and booleans are not coerced.
- An `ext.deviceSerial` of 1–32 ASCII letters or digits. If `ext.device_serial`
  or the outer `deviceSerial` appears, it must agree. Use the callback, not
  the raw latest-message cache, to validate identity.
- A string `localIndex` of 1–10 ASCII digits without leading zeros. The helper
  converts it to an integer channel. `"0"` is device-wide in the examples.
- A nonblank string `domain` **if present**. A malformed domain cannot turn a
  feature into an unqualified switch or defence report.

Invalid identities and values too deeply nested to copy yield no event.
Keep payloads and property identifiers private. Use a fresh cloud read for
initial state, missed updates and reconnects. A report is not a write receipt
or proof of availability.

### Feature domains and timestamps

`event.property_id` is `(serial, channel, domain, key)`. A feature's
`ext.domain` is unrelated to the numeric MQTT route. It distinguishes
same-named properties across domains; absent domains become `None`.
`ext.version` is preserved as a string when present, not used to infer the
domain. Both inline and JSON-encoded `ext` objects are supported.

One H9c indicator change produced **two properties** on channel 0:

| Version | Domain | Key | JSON value |
| --- | --- | --- | --- |
| `v3` | absent | `switch_3` | `false` |
| `v4` | `IndicatorLight` | `IndicatorLightCfg` | `{"enabled": false, "mode": "lightKeepOn"}` |

Only the first matches the LED helper. Do not count two changes, depend on
arrival order or wait for a second report. Other settings may send only one
report or none. See the [device observations](channel99-evidence.md).

Three independent optional integer fields stay in wire units:
`event.timestamp` from `ext.timestamp`, `event.message_server_time` from
`ext.messageServerTime` and `event.push_time` from the outer `pushTime`.
Missing or mistyped metadata becomes `None`. Do not substitute one clock
for another or assume they identify the instant a setting took effect.

### Lock status reports

Use `normalize_lock_status_event` from `pyezvizapi.push.notifications` on
a decoded callback. It requires a [valid property](#reading-any-device-status-report)
with explicit `version="v3"`, no domain, `key="lock_status"` and a value
that is an object or a string encoding one JSON object. For string values
the helper decodes one layer only, rejecting malformed JSON, duplicate
keys and strings longer than 65,536 characters. The callback, cache and
generic status event retain the original string. The helper returns a
`LockStatusEvent` with `serial`, `channel` and three independent numeric
codes: `door`, `lock` and `signal`.

For example, a synthetic `value` of `{"door": "0", "signal": 7}` gives
`door=0`, `lock=None`, `signal=7`. Integers and strings of 1–10 ASCII digits
in the range 0–2147483647 are accepted, not booleans. Missing or invalid
members are `None`; no usable members means no event. The helper never
fills gaps from earlier reports. Use `normalize_device_status_event` for
the original JSON types, unknown versions or domain-qualified features.

**These codes do not establish open/closed, locked/unlocked or an unlock
method.** To compare reports locally, group them by the same device,
channel, domain and key. Compare each member independently during normal
use. For a public report, assign A/B/C labels separately per member to
represent equal values; mark missing members separately. Never post the
codes themselves. A change in signal alone can change the whole object.

### Switch and defence reports

For an unqualified `switch_<id>` key, `event.switch_id` is the numeric ID.
The parser accepts 1–10 ASCII digits starting with 1–9, so `switch_03`
cannot alias the LED. `event.switch_type` resolves the ID against
[`DeviceSwitchType`](device-switches.md) or returns `None` for an unknown ID.
A report for `switch_98765` with index `"2"` and integer value `0` keeps
ID `98765`, channel `2` and the integer `0`. It is **not** a boolean report.

| Helper | Accepts | Returns on a match |
| --- | --- | --- |
| `normalize_switch_status_event` | Known unqualified switch, JSON boolean | `SwitchStatusEvent` with `switch_type` on the reported channel |
| `normalize_status_led_event` | Unqualified `switch_3`, channel 0, JSON boolean | `StatusLedEvent` |
| `normalize_defence_setting_event` | Unqualified `defence_setting`, channel 0, integer `value.status` of 0 or 1 | `DefenceSettingEvent` |

All three expose `serial`, `channel` and `enabled`. Match both serial and
channel before updating state. Defence is not a motion event or Do Not
Disturb. A known switch ID establishes neither device capability nor delivery.

### Counting delivery stages

For missing callbacks, try `listener.get_push_diagnostics(include_delivery=True)`
first. The usual health dictionary is unchanged unless you request its
`delivery` entry. Each listener keeps fixed, in-memory integer totals from
construction across reconnects and stop/start cycles. Reading returns a
copy and does not reset the totals. No debug logging, message recording or
additional subscription is needed. The counters contain no topics, identifiers,
timestamps, message content or exception text.

In a synchronous observer outside the callback, use the **same listener** for both reads.
Wait until the subscription is ready and startup traffic has settled. Take
snapshots during quiet gaps: a publish can be between stages at a snapshot,
and health and counts are not a single atomic read.

```python
import time


def delivery_snapshot(listener):
    health = listener.get_push_diagnostics(include_delivery=True)
    session = health["session"] or {}
    if health["state"] != "connected" or not session.get("ready"):
        raise RuntimeError("Listener not ready; use a new window")
    return health["attempts"], health["delivery"]


attempt, before = delivery_snapshot(listener)
time.sleep(30)  # One window; never sleep in the callback or on an event loop.
next_attempt, after = delivery_snapshot(listener)
if attempt != next_attempt:
    print("Reconnected; use a new window")
else:
    print({key: after[key] - before[key] for key in before})
```

Compare three separate windows of similar duration: idle, a known working
event (for example one unanswered doorbell press), and the action for which
only the phone notified. Allow delayed traffic to settle between windows.
Count entry to your own callback **before** any queue or device filter.
Share just the differences, whether the connection stayed ready and whether
the app notified. The counts cover **all devices** on this listener and can
include duplicates. Timing alone does not identify the sender. Note whether
the phone showed a system notification, an in-app alert or only a history
entry: [Android has separate delivery paths](channel99-evidence.md#phone-delivery-versus-channel-99).

- `received` counts PUBLISH deliveries to Paho's message callback before
  the SDK checks the session, size or envelope. Zero means no such delivery
  here, not that the device or cloud sent nothing. It is not a count of
  TCP packets, MQTT control packets or messages delivered to the phone.
- `inactive` counts closed or superseded sessions, `oversized` counts
  payloads over 65,536 bytes and `invalid_envelope` counts failures validating
  the topic, ciphertext or envelope metadata.
- `envelopes` is the sum of four routes: `control` (1000/1), `direct` (9000/1),
  `binary` (9000, commands 0x6000–0x6fff) and `unhandled` (all other valid
  routes). Only direct messages enter the notification decoder. `invalid_control`
  and `invalid_binary` count malformed bodies **within** the respective routes.
  Route counts do not prove an acknowledgment was received.
- Within `direct`, `invalid_body` counts invalid JSON or non-object roots;
  `decode_errors` counts later SDK decode failures such as malformed nested
  JSON in `ext`. `decoded` counts successful notifications before caching
  and dispatch, even if the family is unknown or no device matches.
- `no_callback` counts decoded notifications without a configured callback.
  `callback_attempts` counts SDK invocations, including those that raised
  (`callback_errors`). An invocation does not prove the observer processed
  the event. Compare it with your own entry count.

If `unhandled` or `binary` rises repeatedly during an action, the
[structure trace](#tracing-routes-without-logging-payloads) can distinguish
the routes locally. Do not share logs. These diagnostics do not change
rejection, retry or acknowledgment behavior.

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
the distinct top-level member types. Only unqualified `defence_setting`
and canonical `switch_<id>` keys up to four digits are named. All other
keys, including domain-qualified keys, become `other`. Inspect the
event locally to identify a new key. The logger omits topics, serials, raw
values, message timestamps and request IDs. Do not enable general MQTT
debug logging when collecting a redacted trace.

If a status report appears missing, start after
`listener.get_push_diagnostics()["state"]` becomes `"connected"`. Check the
state and `attempts` count again at the end to spot reconnects. Compare the
number of `notification family=devStatus` records with the number of
`devStatus` callbacks **before** device filtering. This trace runs after
decoding, before callback dispatch. A system message does not imply a
corresponding property update. Share counts, not the logs.

Binary messages under domain `9000`, commands `0x6000` through `0x6fff`,
have a separate path. A 56-byte header declares two segment lengths; the
trace reports the validated segment lengths and remaining byte count,
not the opaque ID or contents. Valid frames keep the existing application
reply and do not produce a notification callback. These boundaries are
tested with synthetic frames, not a live Husky binary report. A missing
log entry does not rule out traffic outside this subscription or frames
rejected before envelope validation.
