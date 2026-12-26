# Non-streaming video intercom support

The intercom helpers are application-independent. They do not start a preview,
change encryption, enrol credentials, answer a call or infer physical door state.

## Discovery and identity

`poll_devices()` now includes advertised `DBScreen` indoor monitors as
`MonitorState` (`kind="monitor"`). Monitors retain their own vendor serial and
reported metadata/optionals; they never receive camera RTSP defaults or camera
alarm requests. Legacy `load_cameras()` does not return monitors.

`BDoorBell` remains a camera for compatibility. Intercom chime/relay helpers
require enabled local lock/gate capability **662 == 1**. Chime volume uses the
existing category policy: **DBScreen 0–7; BDoorBell 0–100**. Relay capability
must not select a volume scale. A monitor's category is sufficient for its
observed chime settings. No model-name inference or composite-serial
splitting creates indoor monitors or topology relationships.

`intercom_relays(data)` returns door/gate targets only when a single advertised
`Video` resource has a valid local index. Missing/ambiguous routes remain unknown.
The cloud/composite serial is preserved. These controls do not implement linked
locks, CAS identities or LAN camera-module routing.

## Commands and observed settings

```python
from pyezvizapi.devices.intercom import (
    chime_value, intercom_relays, set_intercom_chime, unlock_intercom,
)

# `data` is the selected device's detached, current snapshot dictionary.
relays = intercom_relays(data)
volume = chime_value(data, "volume")
# Explicit user commands only:
# unlock_intercom(client, serial, "door", data)
# set_intercom_chime(client, serial, "doorbell_enable", False, data)
```

- Door is relay 2; gate is relay 1. Exactly one command is sent to the selected
  relay. API rejection propagates; the other relay is never a fallback.
- `set_intercom_chime` patches a complete detached `ChimeMusic` object, preserving
  sibling/unknown fields. It refuses missing settings rather than filling default
  values. Booleans must be booleans; volume is an integer within the category range.
  On an [HP5/HPD5 monitor](https://github.com/Bobsilvio/ezviz_hp7/pull/68),
  pass the monitor's own serial and snapshot. If its chime uses channel zero
  despite reporting video channel one, use
  `set_intercom_chime(client, monitor_serial, "volume", 4, monitor_data, channel=0)`.
  An override requires a matching serial and an unambiguous indoor monitor;
  an anonymous snapshot cannot select a channel. Omitting the override
  preserves legacy devconfig routing (default 1). The
  helper never derives a monitor serial, tries the other channel, or sends
  the outdoor ring-sound command.
- Intercom status dictionaries expose `do_not_disturb` (`True`, `False`, or
  `None`). For a raw per-device record use `do_not_disturb_value(data)` from
  `pyezvizapi.devices.intercom`. Prefer `NODISTURB.enable`; when it is absent
  or null on a doorbell, use `alarmEnable` as observed on
  [HP7 firmware 5.3.6](https://github.com/Bobsilvio/ezviz_hp7/pull/75).
  `callingEnable` is separate and missing or malformed state is not “off.”
- `doorbell` and `pir` ringtone IDs can be set to caller-known nonnegative integer
  IDs. There is **no universal confirmed ringtone catalogue or maximum** here.
- Applications must serialize compound writes and preserve accepted siblings when
  the vendor's next poll is stale. Helpers neither cache accepted commands nor
  advertise them as confirmed state.
- `label_light_value` / `set_label_light` select the routed
  `LightCtrl/NightLightEnable` boolean property when reported; otherwise an
  observed legacy switch 611. They do not walk unrelated resource trees or try
  another route after a rejected write. Account write permissions still apply.

## Android settings trace: HP5/HPD5, HP7 and CP2

We replayed the settings handlers from the official Android app `com.ezviz`
**7.6.9.1104** (version code 2141, `RevisionSetting` bundle 7.0.0.22862990)
with synthetic device state and a fake transport. We then compared the captured
requests with requests prepared independently by the SDK. This tests what the
app sends and accepts, **not** what a particular device applied.

| Control | Android observation | SDK behaviour and hardware evidence |
| --- | --- | --- |
| HP5/HPD5 monitor volume | `screenSoundSetting.setChimeMusicVolume` changes only `volume` in the complete reported `ChimeMusic` object; sends it as a query parameter. | The SDK preserves unknown fields, refuses missing observations and supports an explicit channel. Channel **0** comes from the [HPD5 firmware 5.3.6 report](https://github.com/Bobsilvio/ezviz_hp7/pull/68), not a hard-coded channel in the app. |
| HP7 Do Not Disturb | `baseAction.setNoDistributeStatus` writes `enable=0/1` to the alarm route; on success it updates `alarmEnable`, **not** `callingEnable`. The incoming-call switch uses a separate calling route. | [HP7 firmware 5.3.6](https://github.com/Bobsilvio/ezviz_hp7/pull/75) reports that same field changing in both directions. The SDK keeps its existing form write; Android uses a query parameter. |
| CP2 screen and Wi-Fi sleep | The CatEye brightness editor uses 1–15, the timeout picker offers 10/15/20/25/30 seconds and the Wi-Fi editor uses 0/1. `baseAction.setDeviceKeyValue` sends the key and value in the query on the **current** channel. | The SDK keeps the form writes reported to work on [CP2 firmware 5.4.0](https://github.com/Bobsilvio/ezviz_hp7/pull/77): channel **1** for the screen and **0** for Wi-Fi. A success on the wrong channel need not change the device. It does not try both routes. |

The replay covered 14 writes: three brightness levels, all five timeout choices,
both Wi-Fi modes, monitor volume 0 and 7 with an unrelated field, and both DND
states with the call flag held constant. With the reported channels supplied
as input, all 14 matched on HTTP method, path and decoded fields; query and
form placement are distinguished above. Android's screen and Wi-Fi rows also
have display, capability and work-mode gates. A reported SDK value does not
promise that the app will show the corresponding editor.

For two more cases (devconfig and alarm DND), the fake server returned
`{"meta":{"code":2009},"resultCode":0}`. Android rejected both and did not
update local state. The SDK now raises `EzvizApiError` with `code == 2009`;
the explicit v3 code takes precedence. Legacy-only success still works. The
replay made no cloud calls or device changes; fresh readback on the target
hardware remains a separate check.

The [sanitized receipts](../tests/fixtures/intercom_android_settings_7_6_9.json)
are checked against the SDK on every test run. To repeat the comparison locally:
`python -m pytest -q tests/devices/test_intercom_android_contract.py`.
No APK, account or device is needed for the comparison.

## Events

`normalize_intercom_event` accepts unified messages, legacy alarm records and
already-decoded MQTT pushes. Its frozen `IntercomEvent` contains only serial,
message identity, numeric type, UTC timestamp (or unknown), channel and a qualified
unlock method. It does not contain image URLs, credentials, card names or raw data.

Currently qualified types:

| Code | Type | Evidence |
| --- | --- | --- |
| 2701 | `ring` | Retained official Android `AlarmType.DOORBELL_RING` |
| 10242 | `lock_unlocked` | Published real HP7 legacy/unified records |

Only `customerType=Card` → `rfid` and `Monitor` → `monitor` are currently
qualified. Other methods remain `None`, not text-matched guesses. This does not
identify a specific person/card, establish a gate event code or distinguish two
household call buttons. Unknown codes are not classified from translated titles.

The app's unified-message fallback (`alarmType` zero/missing, `subType=2701`)
is also recognized as ringing. It never overrides an unknown nonzero alarm type.

Unified-message `time` takes precedence over conflicting `ext.alarmStartTime`.
Naive push time strings require an explicitly supplied timezone; otherwise
`occurred_at` is unknown. Serial and event ID must be nonblank. A decoded
CSV alarm needs its own serial and any outer `deviceSerial` must match it.
JSON control messages are not intercom alarms.
For [mainland Channel-99 alarms](channel99.md#notification-decoding), the
decoded `alarmId` is a fallback only when the existing ID is missing or
empty. International CSV does not supply that alias from `file_id`.
Known ringing/unlock codes no longer activate the SDK's legacy motion projection.

Opt into bounded recent history with
`DevicePollOptions(include_intercom_events=True)`. This adds at most one request
for 50 recent messages, after device rendering, under a sub-budget capped at two
seconds and one quarter of the remaining overall poll budget. Non-auth history
errors leave device inventory usable and set `intercom_events_current=False` plus
a safe exception class. Explicit SDK auth exceptions still propagate.

Consumers own deduplication, first-window suppression, clock/freshness policy and
reconnect handling. The window is **not lossless backfill** after outages/high
traffic, and this is not a local-only event transport. Existing poll defaults and
positional arguments are unchanged.

### Call updates

Use a separate helper for a [decoded Channel-99 callback](channel99.md#notification-decoding):

```python
from pyezvizapi.devices.intercom_events import normalize_intercom_call

call = normalize_intercom_call(payload)
if call is not None and call.is_incoming:
    print("Incoming call")
```

`IntercomCallEvent` requires family 14, a serial, a nonblank `calling_id`,
and valid `calling_type` and `calling_status` codes. These are nonnegative
32-bit signed integers or strings of 1–10 ASCII digits in the same range.
Signs, spaces and separators are not valid. Channel and UTC time are
optional. Pass `zone=` to interpret naive local times. Both
international (7.6.9.1104) and mainland (7.9.9.261119) Android builds
treat status **1** as incoming in `DoorVideoActivity`. Both simulate calls
with type **0**, not a missing type. Other statuses stay numeric and are
not incoming calls. Correlate updates locally by serial and call ID;
repeated incoming messages need not be new calls.

Both Android builds special-case **type 4** statuses 2 and 3: they remove
queued calls for that device. For the current device, 3 closes the call
screen; 2 leaves it open if already in a call. Do not generalize these UI
rules to the type-0 doorbell capture.

Separately, mainland `AndroidpnReceiver.handleNotification` and international
`PushProcessorImpl` check **family 3** device codes 20 and 21. In the
door-video path, 20 closes the current screen and 21 checks the in-call
flag first. These updates identify a device, not a family-14 call ID.
Neither they nor family-2 leave messages create incoming calls or alarms.

A [mainland Y3000FVX test](channel99-evidence.md#y3000fvx-videolock)
confirmed this pattern after one unanswered doorbell press. An incoming
call alone does not prove a physical button press on every device or
identify a package event. No new alarm code is mapped. Use the
[callback summary](channel99.md#summarizing-a-test-callback) instead of
posting identifiers or raw messages.

## Provenance and remaining acceptance

The audit uses retained EZVIZ Android artifacts, not a newly downloaded or
latest-store-version claim. Protocol findings are corroborated by Android 7.4.1.0421
(versionCode 1676), particularly `PlayDataInfo.supportLocalLockGate` and
`BasePlayerOperationPresenter` local relay actions. Chime field names also occur
in the app's `ChimeMusic` model. No proprietary app source or credentials are
included in this repository.

[Bobsilvio/ezviz_hp7](https://github.com/Bobsilvio/ezviz_hp7) provides useful
hardware reports and the nameplate-light property schema
([issue 34](https://github.com/Bobsilvio/ezviz_hp7/issues/34)).
[Issue 32](https://github.com/Bobsilvio/ezviz_hp7/issues/32) supplies numeric unlock
records and documents the missing event-to-card identity link. The SDK's existing
unlock routing has a successful HPD7 report in
[issue 432](https://github.com/RenierM26/pyEzvizApi/issues/432).

New helpers are verified with offline synthetic tests, not new hardware commands.
Additional firmware/account validation is still needed. Streaming, talkback,
answer/hangup, arbitrary feature writes and credential management are separate work.

## App contract cross-check

| Contract | App evidence | SDK policy |
| --- | --- | --- |
| Local relays | `PlayDataInfo.supportLocalLockGate`; `BasePlayerOperationPresenter` local lock/gate actions | Capability 662 exactly 1; Video resource; door 2, gate 1; selected index, no fallback |
| Chime writes | RN `RevisionSetting/pages/Audio/audioSettingViewModel`, `screenSoundSetting`, `chimeSoungSetting` | Preserve complete ChimeMusic; DBScreen 0–7, other categories 0–100; do not guess tone IDs |
| Chime enables | RN chime-rule settings | Observed doorbell_enable/pir_enable fields, cloned sibling-preserving writes |
| Nameplate light | RN Light settings / functionPoint support check | LightCtrl/NightLightEnable when observed; otherwise observed legacy switch 611; never retry another route after rejection |
| History | `MessageApi.getUnifiedMsg`, `MessageItem.convToAlarmItem` | GET /v3/unifiedmsg/list/v2; serials/stype/limit/date/endTime; bounded recent window; zero alarmType + ring subtype fallback |
| Push | `LongLinkPushClient`, `AnalyzePushMessageManager`, `DoorBellPushAlarm` | Separate alarm, call and JSON-control layouts; see [channel-99 decoding](channel99.md#notification-decoding) |

The CSV slot mappings were checked against smali because JADX omits the app's
large push parser. Unified ring fallback is also present in retained 7.6.1
`MessageItem`; this is corroboration, not live delivery evidence. Unlock 10242
and Card/Monitor method values still rely on published HP7 records, not an
invented app enum. No card/person identity, button number or gate event code is
inferred. Binary mobile push delivery remains unqualified separately from direct
JSON notifications.
