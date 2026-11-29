# Audio controls in the EZVIZ Android app

The app has several distinct controls named **volume**, **chime**, or
**sound**. Do not route one through another, even when both accept the same
numbers. The SDK features below require the matching control on the target
device or its product profile. This is an audit of the traced Android
settings families, not a universal model or firmware support matrix.

## Alarm sounds, microphone, and speaker

| Android control | App contract | SDK coverage |
| --- | --- | --- |
| Audio / microphone enable | Switch 22, capability 63; controls device audio in live view and recordings | `EzvizCamera.switch_device_audio()`; not the handset's player mute |
| Microphone level | Capability 77 and microphone on; `STATUS.optionals.CustomVoice_Volume.microphone_volume`; 1–100 slider | `microphone_volume_getter` / `set_microphone_volume`; query write preserves sibling speaker fields. The legacy SDK helper still accepts a broader range than the slider. |
| Microphone adaptive gain | `Video/1/AudioMgr/MicAdaptive` with boolean `gainEnabled` | `CameraAppProperty.MICROPHONE_AUTO_GAIN` |
| Audio source enhancement | `AudioMgr/AudioSourceEnhancement` with boolean `enabled`; uses the current resource/index, not always Video/1 | Generic IoT property API; no dedicated helper |
| Detection warning sound | The [global picker](#reported-alarm-sound-modes) defines codes 0–4. Some branches hide options. `PUT /v3/devices/{serial}/alarm/sound`; RevisionSetting query vs native form | `alarm_sound()` retains its legacy form and 0–2 contract. `set_custom_alarm_sound()` selects a registered recording with the RN query. See [warning-sound schedules](#edit-a-warning-sound-schedule) for mode 4. |
| Detection warning volume | Capability 203; `CustomVoice_Volume.volume`, 10–100 slider and no change to the selected mode | `alarm_voice_volume_getter` / `set_alarm_voice_volume`. Zero can be reported as mute; it is not a selection on this slider. |
| Custom recording list and upload | Voice registration is separate from file upload, selection, renaming and deletion | [Custom alarm sound helpers](camera-app-controls.md#privacy-detection-and-sound) cover these. They do not record or encode audio. |
| Preview/test a sound on the device | `POST /v3/devconfig/op`, query `request=audition`, `deviceSerial`, `channelNo` and JSON `data` with `index` and `volume` | `client.audition_request(..., "audition", payload)` uses this route. Other operation strings retain legacy form encoding. The caller must know the model's sound index. |
| Intercom speaker volume | Product profile and `VolumeCfgList` entry `audioType: "talk", bSupport: true`. Slider 1–100. | `get_speaker_volume` / `set_speaker_volume` with `SpeakerVolumeTarget.INTERCOM` |
| RF chime speaker volume | Same property, independent entry `audioType: "CH2", bSupport: true`. Low = 2, Middle = 1, High = 0. | Same helpers with `SpeakerVolumeTarget.RF_CHIME`. Here zero is **High**, not mute. |
| Talk Mode picker | Capability 170, `STATUS.optionals.talkMode`. Saves `{"mode": 0}` (Intercom) or `{"mode": 1}` (Voice Call) | `reported_doorbell_talk_mode` / `set_doorbell_talk_mode`. This is a saved preference, not a selection between SDK Talk transports. |
| LAN audio output volume | Separate native LAN configuration surface; not inferred from a cloud property | `HcNetSdkPurePythonClient.audioout_volume()` / `set_audio_output_volume()`; no automatic fallback between LAN and cloud |
| Live player mute/volume, and two-way Talk | Player/session audio, not persistent camera settings | Use the selected [stream or Talk route](talk-routes.md) and the consumer's player controls; no SDK app-player preference mirror. |

### Reported alarm sound modes

Pagelist reports the raw global mode as `STATUS[serial].alarmSoundMode`.
The SDK's per-device snapshot exposes it as `STATUS.alarmSoundMode`.
The status field does not list available tones; the named choices below come
from `DeviceStatusInfo` and `DeviceDefenceWarningToneActivity` in EZVIZ Android
**7.6.9.1104**.

| Reported code | Android warning-sound choice | SDK status label |
| --- | --- | --- |
| 0 | Prompt (short) tone | `SOFT` |
| 1 | Warning (long) tone | `INTENSE` |
| 2 | Silent | `SILENT` |
| 3 | Custom recording; the selection also uses a voice ID | `CUSTOM` |
| 4 | Scheduled warning sound | `PLAN` |
| 5 | Reported by the HP5 in [issue #497](https://github.com/RenierM26/pyEzvizApi/issues/497); no selectable row or confirmed meaning | `UNKNOWN` |

The picker offers codes according to capabilities: the RevisionSetting
warning-tone page uses capability 7 for the built-ins (with model
exceptions), 92 for custom voice, and 222 plus ownership for a scheduled
sound. A known read label is not a write capability. The legacy
`alarm_sound()` setter accepts only 0–2. Use the separate custom-sound
helper for 3; setting 4 also requires configuring a schedule.

For integrations, use `reported_alarm_sound_mode(device_data)` for display
and `alarm_sound_options(device_data)` to populate a selector. Both are
local and return `SoundMode` members. An empty tuple means there are no
advertised basic choices. The current mode can be absent from the choices;
do not default it to the first option. Pass a selected member to
`set_alarm_sound_mode(client, serial, mode, device_data)` to validate it
before sending a write. These helpers are in `pyezvizapi.devices.audio`.

#### Unknown alarm modes

The native status refresh copies `statusInfos[serial].alarmSoundMode`
without translating it. In the five-row warning-tone picker, `5` selects
no row. The older `DetectionReminderActivity` summary displays **Custom
Sound** for any value other than `0`, `1`, or `2`, including `5`. That is a
fallback label in the app, not evidence that `5` means Custom Sound or
that the server uses `5` as a default. The explicit Custom Sound choice in
the picker is `3`.

The similarly named `SoundSetting/AlarmSoundEnabled.soundType` is
**product-scoped** and uses a different code list:

- The `DeviceDetectorEIB`, `MiniBusiness`, and `MiniRepertory` bundles
  define `POOR_POSTURE = 5`, shown as **Default** on the posture-reminder
  picker when the product schema advertises the value. This is a write to
  the profile-backed property, not the global alarm-sound endpoint.
- The repository's [EB3 inventory fixture](../tests/fixtures/page_list_response.json)
  advertises **4 = built-in ringtone** and **5 = recording** for this
  property on its EB3 profile. Neither label defines those codes in the
  global field or on the HP5. Sound audition indices and chime ringtone IDs
  are separate too.

`EzvizCamera.status()` keeps the legacy string key `alarm_sound_mod` and
returns `"UNKNOWN"` for unrecognized or malformed values. It preserves the
raw `STATUS.alarmSoundMode` for diagnostics. In a selector, show an unknown
current value as unknown, not Silent or Custom Sound, and do not offer it
as a write option. A second read-only sample is available through
`client.get_devices_status(serial)` if the device returns the field there.
Confirming a meaning for 5 requires evidence from the HP5 itself, such as
the app's exact setting label and endpoint correlated with the raw value on
the same hardware and firmware.

To inspect a snapshot without fetching alarm history, pass the device record
you already have to `EzvizCamera` and use `refresh=False`:

```python
from pyezvizapi.devices.camera import EzvizCamera

camera = EzvizCamera(client, serial, device_obj=device_data)
status = camera.status(refresh=False)
print(status["alarm_sound_mod"], (status.get("STATUS") or {}).get("alarmSoundMode"))
```

### Speaker volume requests

Use `pyezvizapi.devices.audio` and an `EzvizClient`. Confirm that the
target model exposes `Video/1/SoundSetting/VolumeCfgList` in its product
profile before calling these helpers. The reader uses
`GET /v3/iot-feature/feature/{serial}/Video/1/SoundSetting/VolumeCfgList`.
Use `get_speaker_volumes(client, serial)` for both readings in one GET. It
returns a mapping keyed by `SpeakerVolumeTarget`, with `None` for unavailable
readings. A write re-reads the list and skips the PUT if the requested value
already matches. Otherwise it patches just that row and sends the full array
as `{"value": [...]}` to the same path.
Unsupported rows and invalid values are not guessed. A service error or
ambiguous list prevents a write; the SDK won't synthesize a replacement
list or change another speaker.

With an authenticated `client` and a supported device `serial`:

```python
from pyezvizapi.devices.audio import SpeakerVolumeTarget, get_speaker_volume, set_speaker_volume

target = SpeakerVolumeTarget.INTERCOM
current = get_speaker_volume(client, serial, target)
if current is not None and current != 50:
    set_speaker_volume(client, serial, target, 50)  # Changes the device setting.
```

For the RF chime, use `SpeakerVolumeTarget.RF_CHIME` and pass `2` (Low),
`1` (Middle), or `0` (High), not a percentage. For a supported doorbell's
Talk Mode preference, read `reported_doorbell_talk_mode(device_data)` and
write `set_doorbell_talk_mode(client, serial, DoorbellTalkMode.VOICE_CALL,
device_data)` (all in `pyezvizapi.devices.audio`). Its enum is not a two-way
audio transport selector.

## Chimes, sound effects, and schedules

| Android control | App contract | SDK coverage |
| --- | --- | --- |
| Outdoor ringing sound / some touch-sound branches | Device switch 39; the app gates on capability 164 or 108 and the corresponding device/category | Existing device switch, separate from the ringtone picker |
| Standard ringtone picker, SD7 and ringer shortcut | `device_bell` JSON in inventory, query write. Capability 241: built-ins 1–3, or 1–5 for capability value 2. SD7 separate picker: 1–9. Custom type 10 and `CustomRingIndex` with 486. Shortcut 649 sets volume 0/4. | `devices.audio` ringtone setters. Read the reported object from inventory or `volume_config(data, "device_bell")`; no universal tone catalogue. |
| Indoor monitor / built-in chime | `ChimeMusic` JSON in inventory, query write. Monitor scale 0–7 vs usual 0–100. Doorbell and PIR enable/IDs are independent. | `set_alarm_volume`, `chime_value` and `set_intercom_chime`; writes preserve sibling fields. `alarm_volume` here is a chime volume, not detection warning volume. |
| Wired chime type and duration | Capability 115; `GET/POST /v3/alarms/device/chime/{serial}/{channel}`. Android sends form fields `deviceSerial`, `deviceChannel`, `type`, `duration`. Picker: mechanical = 1, electronic = 2, none = 3; only electronic offers a 1–10 second slider. | `get_device_chime_info` / `set_device_chime_info`; existing generic value contract, now with the full form. Not the alarm mode enum. |
| Linked wireless chimes | Device scenes with a separate `PlaySpecificSound` action for press and motion | [Discover, link, edit, and unlink chime rules](#manage-wireless-chime-rules). Older `RingSound` rules are not editable through these helpers. |
| Prompt switch and level | Device switch 1 in the prompt branch. `global/0/SoundSetting/PromptToneVolume` is an integer scalar with Android slider 0–100. | Existing switch and `CameraAppProperty.PROMPT_TONE_VOLUME`. Not the same as detection alarm modes. |
| Voice style | `Video/1/SoundSetting/VoiceStyle`, object `{"mode": n}`; picker 0–3, or also 4 when the Robot effect is advertised | `CameraAppProperty.VOICE_STYLE`; caller selects a supported value |
| Talk voice changer | Capability 481; Android applies local processing in the Talk client | [Optional outgoing PCM voice effects](talk-routes.md#apply-an-optional-outgoing-voice-effect); no camera preference is written. |
| Nighttime prompts | `global/0/SoundSetting/PromptParam`, `{"enabled": bool, "mode": "nighttime"}` | Existing `NIGHTTIME_PROMPT` app switch |
| Mute schedule | `SoundSetting/MutePlan` on the current resource/index when present | `devices.settings.set_mute_plan_enabled` and `set_mute_plan_schedule` for the supported video route |
| Scheduled detection sound | Legacy base timing plan type 7 (up to four entries and a separate alarm-mode write); newer decoupled settings use `Video/1/SoundSetting/SoundPlan` | [Read and edit either warning-sound schedule](#edit-a-warning-sound-schedule). Legacy activation is explicit. |
| Base-station siren setup | Capability 436. `alarm_whistle_info` stores enable, duration (5-second steps, 5–60), and camera relations. This screen uses `CustomVoice_Volume` for its separate 0–100 siren slider, and auditions index 300. | Existing device/channel whistle and manual alarm commands are separate routes. `set_base_station_siren` re-reads station inventory before changing enable or duration, preserving relations. [Select linked cameras](#choose-the-cameras-linked-to-a-base-station-siren) without changing enable or duration. |
| Keypad sound and touch sound | `Video/1/KeypadMgr/KeypadLinkageParam` and `Video/1/DisplayScreen/TouchEnableCfg`, respectively; distinct from switch 39 | Generic IoT property access; no dedicated setters or forced defaults |
| Soothing music | Capability 602; music choice and volume are cached by the Android app, with a separate device audition | Not a persistent cloud setting; generic audition only |

### Edit a warning-sound schedule

The two editors are exposed in `pyezvizapi.devices.audio_schedules`.
Use the editor the device exposes; do not fall back to a different route
when a read fails. Times are local to the device, with minute precision
and ISO weekdays (Monday = 1, Sunday = 7). Both editors take up to four
non-overlapping weekly slots. Setters replace the entire slot list; pass
an empty list and `enabled=False` to clear it intentionally.

**Modern / decoupled settings.** Use this on a product profile exposing
`Video/1/SoundSetting/SoundPlan`. Call `get_alarm_sound_plan(client, serial)`
to inspect the raw object. The Android page uses the older-named
`EZDeviceTimer` component, whose rows use `plan`, `repeatPeriod`,
`startTime`, and `sustain` (minutes), not `timeRange` from the separate
`EZDeviceTimerNew` component. An empty `plan` is a valid read.
`get_alarm_sound_plan_enabled()` returns `None` if the switch is not
reported. Use `set_alarm_sound_plan_enabled()` to preserve all existing
slots and change only that flag; enabling requires a nonempty plan.
These helpers do not select global mode 4 or turn a globally silent device
on. This editor does not offer overnight slots.

```python
from datetime import time

from pyezvizapi.devices.audio_schedules import (
    AlarmSoundSlot,
    get_alarm_sound_plan,
    set_alarm_sound_plan_schedule,
)

current_plan = get_alarm_sound_plan(client, serial)
set_alarm_sound_plan_schedule(
    client, serial, [AlarmSoundSlot(time(8), time(18), (1, 2, 3, 4, 5))],
)
```

**Legacy / owner-account settings.** The capability-222 editor reads
timing plan type 7 from `GET /v3/devconfig/v2/base/plan` for the selected
channel. It reports `timingPlanVos[0].timingBasicPlanVos`. The same URL
takes form data on PUT, with a `timingPlanQos` JSON array and
`secondDayEnable=true`. The SDK handles the wire format for overnight
end times and Sunday. Use a tone and its label verified on that device:
the app's built-in slot indices are 200 (Prompt), 201 (Warning), and 202
(Silent); custom recordings use registered voice IDs. These indices are
not the global alarm modes or the chime picker indices.

Saving the plan leaves the global mode untouched. Call
`activate_legacy_alarm_sound_plan()` only if you also want to select the
scheduled warning mode; it re-reads the plan and requires it to be enabled
and nonempty. To remove a schedule already in use, select a supported
non-scheduled global mode first; clearing a plan doesn't silently change it
to Silent.

```python
from datetime import time

from pyezvizapi.devices.audio_schedules import (
    LegacyAlarmSoundSlot,
    activate_legacy_alarm_sound_plan,
    get_legacy_alarm_sound_plan,
    set_legacy_alarm_sound_plan,
)

previous_plan = get_legacy_alarm_sound_plan(client, serial, channel=device_channel)
slot = LegacyAlarmSoundSlot(time(22), time(6), (5, 6), 200, "Prompt")
set_legacy_alarm_sound_plan(client, serial, [slot], device_data, channel=device_channel)
# Apply the saved plan as the current mode only when requested.
if activate_schedule:
    activate_legacy_alarm_sound_plan(client, serial, device_data, channel=device_channel)
```

### Choose the cameras linked to a base-station siren

Use the full account's inventory from `client.get_device_infos()`, not a
station-only lookup. The Android bridge's `getBaseStationCameras` selects
children via `superDeviceSerial` and prefers each child's global resource.
Despite its name, the write field `relation[].dev_serial` uses that row's
`localIndex`, not a camera serial or channel. The SDK maps displayed cameras
to their wire IDs and refuses ambiguous children. Both setters re-read
station inventory before patching the complete configuration; changing links
preserves enable, duration, and unrelated fields from that read. A failed or
incomplete read prevents the write. The SDK serializes these writes on one
client, but does not lock other clients or the app. The link helper replaces the entire relation list
(`[]` unlinks all); it never sounds the siren.

```python
from pyezvizapi.devices.audio import (
    base_station_siren_camera_options,
    reported_base_station_siren_relation_ids,
    set_base_station_siren_cameras,
)

inventory = client.get_device_infos()
resources = [row for device in inventory.values() for row in device["resourceInfos"]]
options = base_station_siren_camera_options(station_serial, resources)
current_relation_ids = reported_base_station_siren_relation_ids(inventory[station_serial])
# Show options by name/serial and compare relation_id to current_relation_ids.
set_base_station_siren_cameras(
    client, station_serial, selected_camera_serials, inventory[station_serial],
    resource_infos=resources,
)
```

### Manage wireless chime rules

An owner account can use `pyezvizapi.devices.chime_rules` for the app's
simple scene-6 rules. The app stores **doorbell press** and **motion** as
separate rules, each with its own toggle and tone. Both pickers create
`SoundSetting/PlaySpecificSound` actions, not the legacy `RingSound`
fallback that appears when listing older rules. The SDK leaves older or
conditional/multi-action rules alone. This does not configure built-in
`ChimeMusic` or pair a physical relay.

Call `wireless_chime_pickers(device_data)` for advertised choices:
`WIRELESS` uses the service's DBChime discovery endpoint (capability 550);
`LINKAGE` uses eligible, online owned chimes from inventory (capability 735).
The latter excludes the paired local relay when the device advertises
capability 734 and refuses writes if that association cannot be read.
Where both pickers are available, keep them separate as the app does.
The app's two preview libraries use the same picker indices, 0–19.
Use chime-specific labels from your UI rather than global sound mode labels.

```python
from pyezvizapi.devices.chime_rules import (
    link_wireless_chime,
    list_wireless_chime_rules,
    list_wireless_chime_targets,
    set_wireless_chime_rule,
    wireless_chime_pickers,
)

assert selected_picker in wireless_chime_pickers(device_data)
targets = list_wireless_chime_targets(client, serial, device_data, picker=selected_picker)
if selected_chime_serial in {target.serial for target in targets}:
    link_wireless_chime(
        client, serial, selected_chime_serial, device_data, picker=selected_picker,
    )
current_rules = list_wireless_chime_rules(client, serial)
if selected_rule_id in {rule.rule_id for rule in current_rules}:
    set_wireless_chime_rule(client, serial, selected_rule_id, enabled=True, sound_index=2)
```

The initial pair has press on, motion off, and the first tone on each.
Editing a tone or toggle preserves the selected rule's reported action delay.
If the delay is present in an unsupported format, the SDK refuses the edit
rather than resetting it. Read back after saving rather than guessing rule IDs. Use
`unlink_wireless_chime(client, serial, chime_serial)` to delete only an
unambiguous pair for that doorbell and chime. Rule creation, deletion, and
edits use JSON array bodies, not an inventory key/value or device command.
After an uncertain result, read back before retrying.

## Evidence and limits

- Android APK **7.6.9.1104**. React Native `RevisionSetting` bundle
  **7.0.0.22862990**: `pages/Audio/audioSetting{,ViewModel}`, Talk Mode,
  ringtone/chime, siren and music panels, `pages/chime/chimeRfVolume`,
  `pages/reminders/deviceVoiceReminder`, `actions/{baseAction,chimeAction,IOTFeatureAction}`.
  These establish picker values, resource keys and request shapes. The
  alarm-mode follow-up scanned all 53 Android JavaScript bundles in the asset
  split and checked direct references in the matching native bytecode.
  `DeviceApi`, `DeviceRemoteDataSource.getDevicesStatus`, and
  `DeviceDefenceWarningToneActivity` distinguish the status read from the
  form-based native write. The older native 7.4.1 `DeviceApi` also confirms
  the query-based key/value route and the older two-field wired-chime form.
- For schedule editing, follow the import from
  `pages/smartApp/decoupledVoiceAlarm` or `pages/reminders/deviceVoiceReminder`
  to `components/EZDeviceTimer/{api,util,addTimer}`. The siren relation writer
  is in `pages/Audio/siren/SirenAbout`; its resource identities come from the
  native `EZRNDeviceDataMoudle.getBaseStationCameras` bridge. Chime evidence
  comes from `pages/chime/{wirelessChime,linkage}` and `actions/chimeAction`.
  `PitchShifterActivity`, `DeviceMediaServiceImpl.getPitchShifterLevel`, and
  `DoorVideoOperationViewHolder` establish the local Talk controls; synthetic
  PCM tests verify the SDK approximation, not the vendor's sound.
- The Android UI check did not include an HP5. Its mode-5 value comes from
  the issue reporter. The implementation and request encoding are verified
  against offline prepared-request fixtures, not live equipment writes.
