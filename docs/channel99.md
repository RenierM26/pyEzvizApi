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

For accounts on `api.ys7.com`, select **`ezviz-cn`** on the first login.
Specifying a region alone does not select this profile. For example, run the
standalone listener from a **private directory**; it prompts for missing
credentials and logs received messages both to the terminal and to
`mqtt_messages.jsonl`. Keep both private: events can identify people and devices.

```bash
python -m pyezvizapi.cli.mqtt_listener --brand ezviz-cn --token-file mainland-push.json
```

Stop with Ctrl+C. To test a restart without supplying account credentials:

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

**Login versions.** Before a password submission, the SDK reads the three
login flags from the app's configuration batch. It chooses one request:

| Flags returned by the server | Default SDK request |
| --- | --- |
| `302634` nonzero or absent, or lookup unavailable/malformed | v4, RSA-wrapped account and timestamped password digest |
| `302634=0` and `304` nonzero | v2, account and password digest over HTTPS |
| `302634=0`, `304` zero or absent, and `340=1` | v3, account and password digest over HTTPS |
| `302634=0`, `304` zero or absent, and `340` not 1 or absent | v4, RSA-wrapped timestamped password digest, account over HTTPS |

`login_api="v4"` / `--login-api v4` pins the version but still checks whether
v4 wraps the account. For the previously working v3 route reported in
[#507](https://github.com/RenierM26/pyEzvizApi/issues/507),
`login_api="v3"` / `--login-api v3` skips rollout and key lookup.
The SDK does not reproduce the app's local failed-login counter, replay
credentials after a key error, or switch versions after any login refusal.
The login requests stay on `api.ys7.com`; mainland login redirects are refused.
This is based on `GrayConfigHelper` and `UserOperationRemoteDataSource` in the
app version noted below.

After a successful mainland password login, the SDK can save the server's
opaque `userConfig` in its existing private token snapshot. It reuses it for
a matching account, user ID and installation only. Refresh does not look up
the password-login flags. The SDK cannot read the phone's saved configuration;
do not copy it from the phone or share its value.

**Trusted-device verification (Python API).** A business code `6002` is not
a session. When a password login returns a usable trusted-device challenge,
`EzvizAuthVerificationCode.available_channels` contains `4`. After explicit
owner confirmation, call `client.request_mainland_terminal_code()` on the
same client. The owner obtains the code on their trusted EZVIZ device and
enters it privately; pass the digit string (including leading zeros) to
`client.complete_mainland_terminal_login(code)`. If the attempt began with
`enable_channel99()`, successful completion keeps that push profile. Otherwise
it completes an ordinary login.

The SDK holds the temporary challenge only in memory for up to five minutes
and clears it on a new login, close or logout. It makes one code request and
one code submission per challenge. It doesn't automatically deliver or resend
a code, and a refresh-only challenge cannot start this flow. This follows the
app's trusted-device choice in `VerifyTerminalViewModel`, not its SMS flow.
Use the official app to request other mainland verification methods; the CLI
cannot request a trusted-device code interactively. Do not change the login
version to evade a challenge.

**If mainland login returns HTTP 200 with business code 1226:** the server
answered the password-login request but did not grant a session. Discovery
and Channel-99 subscription have not been tested by that request. The
mainland Android password screen handles this code on the account-name
field; it does not tell you to add or remove `+86`. It trims the account
entry but otherwise passes it through unchanged, including any prefix.
Use the same spelling as your known-working password login, not a sequence
of phone-number variants. Do not pre-hash the password.

The app has two v4 forms, selected by configuration: only one encrypts the
account field. The SDK selects the form before login; 1226 alone
cannot distinguish an identifier mismatch from a server/profile difference.
There is no automatic retry with a different identifier or login version.

To help diagnose this **without another login**, compare your existing
successful and failed runs. Report only the endpoint path, SDK commit,
whether the account spelling was identical, the identifier category (bare
phone, prefixed phone, email, or username), HTTP status, numeric business
code, and whether discovery was reached. Do not share the identifier itself,
request/response dumps, headers, tokens, password digests, or encrypted fields.

From the installed PR revision, these diagnostics make **no login attempts**:

```bash
python -m pyezvizapi.cli.mainland_diagnostic --compare-inputs
python -m pyezvizapi.cli.mainland_diagnostic --check-key
python -m pyezvizapi.cli.mainland_diagnostic --check-rollout
```

Start with `--compare-inputs` in a private terminal. Enter only the two account
spellings at its hidden prompts, **not passwords**. It works offline; the JSON
reports input categories and whether the strings match before/after Android
trimming. It compares what you enter now, not a record of previous requests.

Run the optional `--check-key` on the same machine as the SDK. It sends one
HTTPS GET to the mainland public-key endpoint, without an account, session,
device ID, or redirect. It reports numeric status codes, RSA size and the
approximate difference between the local clock and the HTTP Date header
(positive means local clock ahead; `null` means no usable comparison).
If the difference is large, check OS time synchronization independently.
A successful probe checks the **current public-key endpoint**, not whether the
login service accepted the key or the timestamp in an earlier attempt.
If the spellings match and the preflight looks normal, the next useful
evidence is the form **field names** from the previously working v3 client,
not another password attempt. Share only the diagnostic JSON, never raw traces.

**What can the rollout diagnostic tell you?** `--check-rollout` makes one
HTTPS GET to `api.ys7.com/v3/configurations/gray/info` for the login-only
subset `grayTypes=304,340,302634`, with an empty `userConfig`. It does not use
`/logon` or `grayBizCode`. It sends no account, password, session, or
installation ID. Share only the JSON line.

- `rollout` describes flag 302634: `zero`, `nonzero`, or `absent`.
- `login_api_flag` and `legacy_password_flag` describe 304 and 340:
  `zero`, `one`, `nonzero` (another nonzero value), or `absent`.
- `sdk_route` is the request the default SDK would choose with **that
  anonymous response**, including the encrypted-v4 default if lookup failed.
  A missing flag is not a zero. Inspect `status` before interpreting the flags.

This cannot tell which form a particular signed-in or previously signed-in
phone chose, or why a prior `1226` occurred. The app requests a larger batch and
may already have a different `userConfig` or cached settings. No additional
login or private app configuration is needed to run the diagnostic.

**What changed on the wire.** The [official mainland app](https://appdownload.ys7.com/shipin7.apk)
(`com.videogo` 7.9.9.261119) reads the login identity from `sessionInfo`.
Password login returns `rfSessionId`; refresh returns `refreshSessionId`.
The mainland login POST and push-token PUT omit the shared `customno`,
`language`, `lang` and `ssid` headers. The app's login interceptor and the
separate push update builder both omit these headers. This change does not
affect discovery or refresh and is not a confirmed fix for `1226`.

With push enabled, login, refresh and registration use the initialized app's
numeric channel, `[{"channel":99}]`. A saved string-valued fallback
(`[{"channel":"99"}]`) does not require a new password login. The next
successful push-enabled refresh or form-encoded `PUT /v3/push/token` saves
the numeric value. The SDK skips the PUT when the saved value already matches.

If that mainland PUT returns HTTP 2xx with `meta.code=404`, the worker waits
five seconds and retries once, unless stopped or the session has changed.
An HTTP 404 or a second business 404 is a registration failure. This retry
does not repeat the password login or apply to other brands.

Mainland and international apps both use the native `ys7` namespace:
the SDK isolates saved credentials, not the MQTT topic format.

**What still needs a live test.** These request and response contracts are
tested offline. Server acceptance of route selection and trusted-device
approval, and delivery to a mainland account, are not yet verified. A
successful login, discovery, or worker start does not prove that a lock
delivers events. On your own mainland account, check registration
and an accepted subscription, then trigger one doorbell press and one package
event. Note whether the SDK and the official phone app each receive them,
with the app foregrounded and backgrounded. Restart from the token file and
repeat once. Report the stage, status and event kind only; do not share
account details, tokens, topics, identifiers or payloads. Concurrent phone
delivery is unverified. The native protocol checks keyed handshake messages
and decrypts notifications; the SDK does not verify a separate per-event
authentication tag.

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
- A `deviceSerial` of 1–32 ASCII letters or digits. If `device_serial` also
  appears, the two must agree.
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

Binary messages under domain `9000`, commands `0x6000` through `0x6fff`,
have a separate path. A 56-byte header declares two segment lengths; the
trace reports the validated segment lengths and remaining byte count,
not the opaque ID or contents. Valid frames keep the existing application
reply and do not produce a notification callback. These boundaries are
tested with synthetic frames, not a live Husky binary report. A missing
log entry does not rule out traffic outside this subscription or frames
rejected before envelope validation.
