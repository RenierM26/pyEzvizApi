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
| Detection warning sound | The [global picker](#reported-alarm-sound-modes) defines codes 0–4. Some branches hide options. `PUT /v3/devices/{serial}/alarm/sound`; RevisionSetting query vs native form | `alarm_sound()` retains its legacy form and 0–2 contract. `set_custom_alarm_sound()` selects a registered recording with the RN query. No dedicated schedule selector. |
| Detection warning volume | Capability 203; `CustomVoice_Volume.volume`, 10–100 slider and no change to the selected mode | `alarm_voice_volume_getter` / `set_alarm_voice_volume`. Zero can be reported as mute; it is not a selection on this slider. |
| Custom recording list and upload | Voice registration is separate from file upload, selection, renaming and deletion | [Custom alarm sound helpers](camera-app-controls.md#privacy-detection-and-sound) cover these. They do not record or encode audio. |
| Preview/test a sound on the device | `POST /v3/devconfig/op`, query `request=audition`, `deviceSerial`, `channelNo` and JSON `data` with `index` and `volume` | `client.audition_request(..., "audition", payload)` uses this route. Other operation strings retain legacy form encoding. The caller must know the model's sound index. |
| Intercom speaker volume | Product profile and `VolumeCfgList` entry `audioType: "talk", bSupport: true`. Slider 1–100. | `get_speaker_volume` / `set_speaker_volume` with `SpeakerVolumeTarget.INTERCOM` |
| RF chime speaker volume | Same property, independent entry `audioType: "CH2", bSupport: true`. Low = 2, Middle = 1, High = 0. | Same helpers with `SpeakerVolumeTarget.RF_CHIME`. Here zero is **High**, not mute. |
| Talk Mode picker | Capability 170, `STATUS.optionals.talkMode`. Saves `{"mode": 0}` (Intercom) or `{"mode": 1}` (Voice Call) | `reported_doorbell_talk_mode` / `set_doorbell_talk_mode`. This is a saved preference, not a selection between SDK Talk transports. |
| LAN audio output volume | Separate native LAN configuration surface; not inferred from a cloud property | `HcNetSdkPurePythonClient.audioout_volume()` / `set_audio_output_volume()`; no automatic fallback between LAN and cloud |
| Live player mute/volume, and two-way Talk | Player/session audio, not persistent camera settings | Use the selected [stream or Talk route](talk-routes.md) and the consumer's player controls; no SDK app-player preference mirror. |

### Reported alarm sound modes

`SoundMode` describes the global `STATUS.alarmSoundMode` field. The native
`DeviceStatusInfo` constants and `DeviceDefenceWarningToneActivity` picker
in Android **7.6.9.1104** confirm these values:

| Reported code | Android warning-sound choice | SDK status label |
| --- | --- | --- |
| 0 | Prompt (short) tone | `SOFT` |
| 1 | Warning (long) tone | `INTENSE` |
| 2 | Silent | `SILENT` |
| 3 | Custom recording; the selection also uses a voice ID | `CUSTOM` |
| 4 | Scheduled warning sound | `PLAN` |
| 5 | Reported by the HP5 in [issue #497](https://github.com/RenierM26/pyEzvizApi/issues/497); no meaning confirmed for this field | `UNKNOWN` |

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

The modern plan toggle requires a product profile advertising
`Video/1/SoundSetting/SoundPlan`. It preserves the returned `timeRange`
and other fields. Configure the schedule in the app first.

#### Unknown alarm modes

The native status refresh copies the server's
integer from `statusInfos[serial].alarmSoundMode` without a translation.
The warning-tone picker has five rows, so 5 selects none of them. Some
summary views use a fallback label or check only whether the value is 2;
those branches do not define additional codes. The traced Android settings
surfaces provided no additional named values for the global field.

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
raw `STATUS.alarmSoundMode`; do not treat an unknown value as silent or
write it back. A second read-only sample is available through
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
A write re-reads the list, changes just the requested enabled row and
sends the full array as `{"value": [...]}` in a PUT to the same path.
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
| Indoor monitor / wireless chime | `ChimeMusic` JSON in inventory, query write. Monitor scale 0–7 vs usual 0–100. Doorbell and PIR enable/IDs are independent. | `set_alarm_volume`, `chime_value` and `set_intercom_chime`; writes preserve sibling fields. `alarm_volume` here is a chime volume, not detection warning volume. |
| Wired chime type and duration | Capability 115; `GET/POST /v3/alarms/device/chime/{serial}/{channel}`. Android sends form fields `deviceSerial`, `deviceChannel`, `type`, `duration`. Picker: mechanical = 1, electronic = 2, none = 3; only electronic offers a 1–10 second slider. | `get_device_chime_info` / `set_device_chime_info`; existing generic value contract, now with the full form. Not the alarm mode enum. |
| Linked wireless chimes | Device rule scenes and per-target `RingSound` actions (for example, call vs alarm) | No dedicated scene editor; not equivalent to an inventory key |
| Prompt switch and level | Device switch 1 in the prompt branch. `global/0/SoundSetting/PromptToneVolume` is an integer scalar with Android slider 0–100. | Existing switch and `CameraAppProperty.PROMPT_TONE_VOLUME`. Not the same as detection alarm modes. |
| Voice style | `Video/1/SoundSetting/VoiceStyle`, object `{"mode": n}`; picker 0–3, or also 4 when the Robot effect is advertised | `CameraAppProperty.VOICE_STYLE`; caller selects a supported value |
| Talk voice changer | Capability 481, launches a separate native page | No app-parity helper; not the prompt Voice Style property |
| Nighttime prompts | `global/0/SoundSetting/PromptParam`, `{"enabled": bool, "mode": "nighttime"}` | Existing `NIGHTTIME_PROMPT` app switch |
| Mute schedule | `SoundSetting/MutePlan` on the current resource/index when present | `devices.settings.set_mute_plan_enabled` and `set_mute_plan_schedule` for the supported video route |
| Scheduled detection sound | Legacy base timing plan type 7 (up to four entries and a separate alarm-mode write); newer decoupled settings use `Video/1/SoundSetting/SoundPlan` | `get_alarm_sound_plan_enabled` / `set_alarm_sound_plan_enabled` read or toggle an existing modern plan without changing its schedule or global sound mode. The legacy plan editor is not implemented. |
| Base-station siren setup | Capability 436. `alarm_whistle_info` stores enable, duration (5-second steps, 5–60), and camera relations. This screen uses `CustomVoice_Volume` for its separate 0–100 siren slider, and auditions index 300. | Existing device/channel whistle and manual alarm commands are separate routes. `set_base_station_siren` changes enable or duration using a fresh snapshot and preserves relations. No relation editor. |
| Keypad sound and touch sound | `Video/1/KeypadMgr/KeypadLinkageParam` and `Video/1/DisplayScreen/TouchEnableCfg`, respectively; distinct from switch 39 | Generic IoT property access; no dedicated setters or forced defaults |
| Soothing music | Capability 602; music choice and volume are cached by the Android app, with a separate device audition | Not a persistent cloud setting; generic audition only |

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
- The Android UI check did not include an HP5. Its mode-5 value comes from
  the issue reporter. The implementation and request encoding are verified
  against offline prepared-request fixtures, not live equipment writes.
