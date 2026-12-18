# Channel-99 device observations and protocol evidence

These are observations on individual devices and reference implementations,
not a list of supported models. For the public API, see
[reading device status reports](channel99.md#reading-any-device-status-report).
All offline replays use synthetic data.

## Y3000FVX VideoLock

**Observed on one mainland account.** In [issue #507](https://github.com/RenierM26/pyEzvizApi/issues/507#issuecomment-7694987806)
the SDK at `dbda7fe` received a target-matched family-14 call with type 0,
status 1, analysis type 0 and a call ID after one unanswered press. The
official app also notified. Neither client reported a separate package
placement. That does not establish a dropped message or a package code.

One property alternated A/B/A/B across an indoor opening, closing, facial
unlock with opening, and closing again. Those letters compare **whole
objects**. The actual key and changed members are unknown. Nearby callbacks
without an attributable serial cannot be assigned to this lock by timing.

In a [150-second test on `57598a5`](https://github.com/RenierM26/pyEzvizApi/issues/507#issuecomment-7737163328)
the SDK delivered one unattributed family-4 callback with 14 tail fields
and no `devStatus` callback. The app recorded an indoor opening. The older
decoder left family 4 opaque, so the summary cannot tell us whether the
last field was populated or which device sent the message. Neither the
timing nor the field count establishes attribution.

In a [later 150-second test on `25d5e0a`](https://github.com/RenierM26/pyEzvizApi/issues/507#issuecomment-7768152775)
the saved session stayed connected and ready on attempt 1. The background
app notified for both an indoor opening and a facial unlock followed by
opening. The SDK saw one matching baseline v3 `devStatus` with a string
value, not a `lock_status` report, then no callback for either
action. No family-4 message reached the observer. This neither validates
the family-4 mapping nor distinguishes non-delivery from earlier processing.
Compare [delivery counts](channel99.md#counting-delivery-stages) before
drawing conclusions about the route.

**Android reference, not a capture.** In mainland `com.videogo` 7.9.9.261119,
`AnalyzePushMessageManager.createDevStatusAlarm` assigns subtype 2 for
`lock_status` and reads `optString("value")`. `AlarmLogInfoEx.getEntranceValue`
parses this text as a JSON object. International `com.ezviz` 7.6.9.1104
does the same in `AnalyzePushMessageManager.b` and `AlarmLogInfoEx.g`.
This accepts an object or a string containing one object. It does **not**
make the unrelated baseline string a lock report. In both builds,
`PushDeviceControl.handleDeviceStatusMessage` reads the members independently: `door` → `dlDoor`, `lock` → `dlLock` and `signal` →
`dlSignal`. The latter names are stored fields, not additional push keys.
VideoLock display logic depends on device capabilities and more than one
code. The [lock status helper](channel99.md#lock-status-reports) extracts
codes without choosing display states. The app also lists the v4 feature
`DoorLockCtrl/DoorLockStatus`; its delivery and schema on this model remain
unverified. Do not substitute the magnetic sensor's `DoorMagnetic/DoorStatus`.

The general door-lock history screen labels `openType=4` as face and
`openType=5` as indoor opening. The VideoLock-specific adapter does not
explicitly label those two. They are not established Channel-99 event
codes.

### Phone delivery versus Channel 99

Mainland `PushClientManager.getRegisterTokenJson` includes the long link
(`PushChannel.LONGLINK` = 99) and can add another entry for a supported
phone vendor with a token. `LongLinkPushClient.initialize` passes its data
callback to `onEzPushReceiver`. Separately, `EzPushUtils.parseIntentFromSystemNotificationClick`
reads `ext` from an Android intent. `LoadingActivity.handleSystemNotificationClick`
can pass it to the same alarm parser without a new long-link delivery.
International Android also has separate inputs: `FcmMessagingService` via
`FcmPushClient`, and `LongLinkPushClient`, both reaching `onEzPushReceiver`.

This establishes alternative app paths, **not** which one notified this
phone or whether the server sent a copy to this SDK listener. Distinguish a
system notification, an in-app alert and a history entry. Compare the
[delivery counters](channel99.md#counting-delivery-stages) on the same
listener; do not copy phone-vendor tokens or change registration.

### Package watch

The mainland `RevisionSetting` and `ModuleSmartApp` bundles check VideoLock
`app_package_watch` (门前包裹看护). The area check reads
`Video/UnattendedBaggage/UnattendedBaggageRuleParams` on index 1, directly
or via `IntelligentAPP/QueryAppFunctionCfgs` in settings. The
`notSetAreaShowDialog` check looks for an enabled `downSensor` rule with
two region points differing in both X and Y. Otherwise the app warns
that detection will not run without a detection area.

If offered, check in the app whether package watch is active and the
lower-camera area covers the drop location. No settings change, screenshot
or coordinates are needed. This is a setup check, not a package alarm code
or evidence about the reporter's settings.

### Lock alarms and leave messages

Mainland `AnalyzePushMessageManager.createAlarmLogInfo` reads the family-1
alarm type at slot 4. `AlarmType.isDoorlockAlarm` groups `OPEN_DOOR_MSG`
(10069), `NOT_HOME_MSG` (10070), `LOW_BATTERY` (10071),
`ABNORMAL_OPEN_DOOR` (10072), `UNCLOSED` (10073), `HIJACK` (10074) and
`PRY` (10075). Compare **family and code together**. A family-1
`alert_type_code` is not a family-4 `system_event_code`, a physical state
or an unlock method. No such mapping has been confirmed on this lock.

Mainland `analyzLeaveMsg` and the international family-2 branch of
`AnalyzePushMessageManager.b` agree on slots 1–6 and 11. Both access
slot 5 after only a five-field length check. The SDK requires a nonblank
ID there and keeps it separate from alarm and call IDs. See the
[layouts](channel99.md#notification-decoding). No family-2 delivery has
been confirmed on this lock.

### System messages

In `AnalyzePushMessageManager`, mainland `analysSystemMsgV2` extends
`analyzSystemMsg`: slot 1 is the alarm type and slot 13 the subtype.
Slot 14 can carry a serial and an analysis type. Android tests substrings
then reads the second and fourth pipe-separated segments; the
[SDK](channel99.md#family-4-system-messages) requires the exact keys in
those positions. International `com.ezviz` 7.6.9.1104 instead builds a
lowercase key map from slot 14, reading `dev` and a possible type override
(`type`). The SDK rejects duplicate device keys rather than picking a winner.

The Android receiver dispatches device status separately from system
messages. The observed family-4 tail length alone is not evidence for
`10069` or any other code.

## H9c

### Indicator light

On one H9c, switching the main indicator off and back on twice produced
paired v3 `switch_3` and v4 `IndicatorLight/IndicatorLightCfg` reports on
`9000/1`, both at index `"0"`. Each v4 `enabled` matched the switch boolean;
`mode` stayed `lightKeepOn`. Both reports carried `messageServerTime` and
`pushTime`; only v4 carried `timestamp`. The v4 callback followed v3 by
245–484 ms in these four pairs. The first cloud feature read sometimes lagged
the switch, then converged.

Switch IDs `1`, `21`, `31`, `32`, `38` and `42` also appeared in the first
cycle and matched later reads. They were not individually changed in that test.

### Owner app changes observed from a shared account

The Android app changed the setting as the owner. A separate shared account
observed Channel 99. These results do not establish which notifications an
owner's own subscription would receive.

| Setting | Change and cloud readback | Observed on the shared feed |
| --- | --- | --- |
| Voice Prompt | Off → On → Off | v3 `switch_1` |
| Recording mode | Event → 24-hour → Event | v3 `switch_29` (`ALL_DAY_VIDEO`), true then false |
| Microphone volume | 80 → 78 → 80 | No matching report |

Both recording reports used `9000/1`, channel 0. The cloud switch, numeric
`Record_Mode.mode` (0 → 1 → 0) and `RecordStorage/RecordMode.recordMode`
(`event` → `allDay` → `event`) agreed. No corresponding v4 notification
arrived. For microphone volume, `CustomVoice_Volume.microphone_volume`
tracked the slider while the `MicrophoneVolume` feature stayed at 65.
A cloud feature entry alone is not evidence of a working push route.

## Air Husky

A CSV family-1 alarm and a JSON LED report both arrived on `9000/1`.
The alarm decoded as channel 1, alarm code 10002, with a timestamp and
message ID. It did not indicate a change in LED state.

### Switches and defence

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

In separate SDK tests, fresh reads confirmed both the change and the
restoration for Do Not Disturb (`NODISTURB.alarmEnable`), motion sensitivity
(type 0), device offline notifications (`deviceInfos.offlineNotify`) and
notification cooldown. No matching Husky report arrived on the subscribed
Channel-99 feed during those windows. Device offline notifications are a
preference, not an online/offline transition or channel switch 26. Keep
readback for these settings.

### Notification cooldown

On one Air Husky, the channel-1 notification interval changed from 60 to
120 seconds and back to 60 through `/v3/unifiedmsg/alarm-interval` with
`deviceSync=0`. Fresh reads confirmed both values. From the first write
until four seconds after the verified restoration, we observed no MQTT
PUBLISH in either direction on the camera connection and no incoming
Channel-99 frame. In contrast, changing motion sensitivity in the same
test produced a camera request, reply and report.

This is consistent with a cloud-side notification preference on this
device. The test did not measure alert delivery rates or establish
whether the MQTT broker or another service enforces the interval, or
whether it affects image uploads or storage. On supported devices, the
[SDK can request device sync](detection-and-outlet-controls.md).
Do not apply this interval to
[self-hosted motion events](selfhosted.md#local-motion-and-notification-cooldown).

### Camera reporting interval

The Air Husky reported `AlarmSpan` as `30` on channel 0 via `1002/10`
(business domain 2000). This is separate from the channel-1 cloud
[notification cooldown](#notification-cooldown).

**Firmware evidence, not a live settings test.** In the CS-CV310-A0-1B2WFR
application matching build 241111, the motion picture sender uses the same
configuration field that supplies `AlarmSpan`. Its repeat check uses values
from **60 through 1,800 seconds** inclusive as given, and **30 seconds**
otherwise. For example, a value of 45 would still give 30 seconds on this
path. This is not a list of supported settings or a recommendation to
change them.

The check compares whole seconds before the picture is queued. A repeat
below the threshold does not restart the timer. Reaching the threshold
allows another attempt; it does not schedule one or guarantee an upload.
Queueing and delivery time can vary, so this is not a strict minimum gap
between messages received by a server.

**Observed timing.** In four older self-hosted sessions, 12 of the 14 gaps
between consecutive `2000/4103` requests on the same connection were within
one second of 30 seconds. Two cloud sessions also showed gaps of roughly
29–33 seconds on that route. Those recordings did not retain event labels.

In a separate [self-hosted picture test](selfhosted.md#original-alarm-picture-air-husky-hardware-test),
the Husky reported `AlarmSpan=30`. Both gaps between the three confirmed
channel-1 motion pictures were under a minute, with no minimum interval
set by the test controller. This is consistent with the firmware check.
We did not vary `AlarmSpan` on the camera, measure cloud alert delivery
or verify this behavior on other models.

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

## Protocol reference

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

The Android v4 handler reads a domain and key together. For example,
`BatteryMgr/BatteryStatus` also names a [cloud battery read](battery-controls.md).
This is an app reference, not a confirmed battery notification. The v3
handler recognizes keys including `power_status`, `lock_status` and
`defence_setting`. The notification version is not the envelope's `CmdVer`.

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

For direct commands on an enrolled Husky, see the
[self-hosted server](selfhosted.md#opt-in-camera-status-led). These are not
commands for the Channel-99 account subscription.
