# Detection and smart outlet controls

These methods follow the Android 7.6.9.1104 settings routes. They have
offline HTTP coverage; live firmware acceptance has not been verified.

- `EzvizCamera.get_device_message_interval(channel=...)` returns seconds.
  `set_device_message_interval(minutes, channel=...)` accepts 1–30 whole
  minutes. Both read the current device subcategory and target channel 2 on
  the C8PF, matching Android. If the subcategory is unknown, neither guesses.
  This is the cloud **notification cooldown**, not a motion reset timer.
  The getter sends `deviceSync=0`. The setter requests device sync only
  when support extension 406 is `1`. See the
  [Air Husky observations](channel99-evidence.md#notification-cooldown).
- `get_human_detection_duration(channel=...)` and
  `set_human_detection_duration(seconds, channel=...)` target the explicit
  channel (including channel 0). The setter checks support extension 363
  before sending a write.
- `get_human_lingering_duration()` and `set_human_lingering_duration(seconds)`
  use the app's Video/1 property, not the human detection duration setting.
  Writes accept 0–120 whole seconds. The setter checks the writable firmware
  property and an active app that exposes the editor: an app advertising
  `support_human_long_stay_time` on capability-682 firmware or
  `app_human_detect` on the legacy EL3. It won't replace unknown fields.
- `get_vehicle_lingering_duration()` returns parking rule 10's threshold in
  seconds (zero means disabled). `set_vehicle_lingering_duration(seconds,
  app_id=...)` accepts **0** (off) or **60–900 seconds in whole minutes**.
  Pass the active algorithm's full ID. The setter only edits a single
  standard rule; other parking configurations remain read-only.
- `get_message_notification_types(channel=...)` returns the channel's raw
  notification object. `set_message_notification_type(kind, enabled, channel=...)`
  accepts `"pir"` or `"humanoid"` and a boolean. It checks the advertised
  types and, when both are supported, checks the active detection mode.
  It preserves all other fields, including face notifications.
- `get_scheduled_light_plan()` reads the legacy channel-0 type-11 plan.
  `set_scheduled_light_enabled(enabled)` toggles it with the Android v3
  writer while preserving its schedule windows, including overnight times.
  Use `add_scheduled_light_window()`, `update_scheduled_light_window()`, and
  `remove_scheduled_light_window()` to edit the enabled clock plan. Updating
  or removing a window requires the exact row from the getter, not a list
  index. All four writes require capability 384. They do not change the
  sunrise/sunset switch or brightness.
- `get_scheduled_light_location()` returns `(latitude, longitude)` in signed
  decimal degrees, or `None` when sunrise/sunset is off.
  `set_scheduled_light_location(latitude=..., longitude=...)` sends the
  coordinates you supply to EZVIZ for that camera. Use
  `clear_scheduled_light_location()` to turn sunrise/sunset off. Neither
  operation changes the weekly clock plan or the brightness slider.
- `get_sound_detection(channel=...)` reads the configured type and stored
  threshold. `set_sound_detection_type(sound_type, channel=...)` changes the
  advertised selection: 0 is loud noise, 1 is baby crying, and 3 is pets.
  `set_loud_noise_sensitivity(level, channel=...)` accepts `"low"`,
  `"medium"`, or `"high"` once loud-noise detection is selected. The SDK
  uses the firmware's subtype-7 form request or the legacy dB field.
  `get_loud_noise_sensitivity(channel=...)` reads the matching slider level.
- `get_spotlight_brightness(channel=...)` and
  `set_spotlight_brightness(brightness, channel=...)` work on the night-vision
  luminance field. Writes accept integers from 20 to 100 and preserve the
  rest of the night-vision object. The setter checks for the single-slider
  editor, not the two-slider fill-light profile. If the exposure switch
  exists it must be off; on battery cameras night-vision mode 5 also locks
  the slider. This is not the alarm floodlight control.
- `get_spotlight_auto_exposure_enabled()` and
  `set_spotlight_auto_exposure_enabled(enabled)` use the separate exposure
  compensation property on Video/1. Use them only on devices that expose
  this control in the app. The setter requires a writable property and a
  readable boolean state; it won't reset an unfamiliar mode or extra fields.
  When enabled, Android disables its manual brightness slider; the SDK
  brightness setter does not change exposure compensation.
- `get_event_light_enabled(app_id)` and
  `set_event_light_enabled(app_id, enabled)` use a single Video/1 app
  property. For writes, pass the full ID from the Android editor:
  `app_human_detect$:$MSY72`, `app_car_detect$:$MSY72`, or
  `app_video_change$:$MSY72`. The matching row must be advertised by
  capability 702. On managed-app firmware (508), the corresponding bare
  ID must also appear in the current Video/1 loaded-app list.
- `get_event_recording_enabled(app_id)` and
  `set_event_recording_enabled(app_id, enabled)` read and toggle **recording
  for one detection algorithm**, not camera-wide recording or light linkage.
  Pass the full advertised ID (including any suffix). The setter fetches
  fresh device and app details; it does not install the algorithm, change
  recording mode, or send a write if the setting is already correct.
- `EzvizSmartPlug.get_weekly_schedules()` returns the server's rows.
  `replace_weekly_schedules(rows)` replaces **all** rows; read first and
  preserve any rows and fields you are not changing. The getter's tuple
  can be passed straight back. Up to eight rows are supported. Use weekdays
  1–7 and device-local `HH:MM` (an unused open or close time is `""`).
  Two transitions cannot share a weekday and time, even on disabled rows.
  The wire `index` need not be unique. A timer without weekdays can be
  carried through unchanged, not created or edited here. An empty list
  explicitly clears the schedule.
- `set_countdown(minutes, power_on=...)` schedules the target power state.
  Use 1–1,440 whole minutes; zero cancels. `get_countdown()` returns the
  server's countdown object.
- `get_energy_history(period, start=..., end=...)` returns raw hourly,
  daily, or monthly buckets. Use naive outlet-local datetime bounds.

The guarded writes above require a successful v3 acknowledgement. They
do not follow a redirect or replay after reauthentication. If a write is
interrupted, use the matching getter before retrying: an acknowledgement
is not proof the firmware applied the setting.


## Android parity limits

### Vehicle lingering: when a write is safe to attempt

For a two-minute threshold, call
`camera.set_vehicle_lingering_duration(120, app_id=full_app_id)`. The ID
checks that the selected Android editor is available; the setting itself
is per **Video/1**, not per app. The SDK requires the matching firmware's
read/write `Parking.ParkingRuleParams` property and a unique native app
with `loadStatus == 1` on that resource. With capability 682, that exact
app must advertise `support_car_long_stay_time`. The supported legacy
case is the EL3's `app_car_detect` editor. For both human and vehicle
lingering on capability-682 firmware, if the current profile exposes
`BatCustomSpecial.TimeLapseMode`, the setter reads it and requires it to
be off before changing the duration.

Before writing, the SDK gets the **whole property** from the feature
endpoint, not the pagelist summary. It must contain only `ruleInfo`,
with exactly one identified rule (numeric ID 10), sensitivity 1,
and the Android slider's boolean/threshold pair. The SDK will not
reset another sensitivity, discard unknown fields, guess a missing
rule ID, or create a rule. An unchanged duration sends no PUT.
Off is `enabled: false, timeThreshold: 5` on the wire and **0** to the caller.

All 16 slider positions were replayed offline in Android 7.6.9.1104's
`RevisionSetting` and `LockRevisionSetting` editors. Even after a GET
returned two rules, the save action sent only rule 10. This does **not**
prove firmware merges by ID or accepts a full-list replacement. The SDK
therefore refuses multi-rule writes. In Android 7.4.1.0421, both editors
also read the threshold of the **first** row but write ID 10, so a slider
value displayed for a multi-rule camera is not proof it belongs to rule 10.
GET and PUT are separate requests
without a verified conditional update; avoid editing the rules from
another client at the same time. No camera settings were changed to
validate this contract.

### Per-event recording prerequisites

The Android 7.6.9.1104 SD-card editor (`sdCardList.js` →
`decoupledAlarmVideos.js`) requires capability 682, a positive disk count
and a working disk (`STATUS.diskState` contains `0`). With capability 219
or 615, the freshly fetched `STATUS.optionals.Record_Mode.mode` must be
0 or 3. Otherwise the SDK requires device switch 29 to be explicitly
off; a missing switch is not evidence.

For discovery, `client.get_intelligent_app_detail(serial, resource_id)`
returns the contents of `data` for the **opaque resource ID** from the
matching Video/1 pagelist row. The editor shows the section only if the
first ability config advertises the recording path. The selected full
`abilityConfigs[].appId` must also advertise that path and match an
active `nativeList[].id` (`loadStatus > 0`). Discovery does not use the
IoT index as the resource ID.

The setter queries the current property, then sends one
`ModifyAppFunctionCfgs` entry on **Video/1** with a string payload such
as `{"enabled":false}`; light linkage uses a scalar string instead. It
rejects ambiguous matches and will not replace unrecognized recording
fields. Both directions were replayed against the shipped Android
callback offline, not tested on live firmware.

### Sunrise/sunset lighting

In Android 7.6.9.1104, Scheduled Light (capability 384) opens the map
editor when the app has the brightness-map bridge and the firmware profile
advertises `Video/1/InfoMgr/DeviceLongitudeLatitude`. The SDK checks the
current camera's model and firmware profile, not the handset bridge or a
cached GPS value. It requires a unique readable property, and for a write
it requires read/write access and a successful read of the current value.

The map picker stores unsigned degrees, minutes and fractional seconds,
plus the two hemisphere labels. The SDK takes the sign from each original
coordinate: for example, `latitude=12.5, longitude=34.75` stays **N/E**
even though both seconds are zero. A single zero axis is valid. Both
axes zero is the app's off state, so the setter refuses `(0, 0)`; clear
sends all-zero components with **S/E**. Missing or malformed data is not
treated as off. Unrecognized fields are not overwritten. When reading
an existing location, the SDK uses its stored hemisphere labels; it cannot
infer what a user originally picked on the map.

The map and clear callbacks in `RevisionPropertySetting` (7.0.0.22652781)
were replayed offline. They use the same Video/1 feature URL (GET reads
`data`; PUT wraps the coordinates in `value`). The weekly row still opens
the channel-0 type-11 timer, and the adjacent scheduled-brightness slider
uses `LightControl/Lightness`. Neither is part of the location request.

### Weekly clock windows

On a camera that advertises Scheduled Light, enable its clock plan before
editing. Times are device-local `HH:MM`; prefix the end with `n` for the
following day. Monday is 0, Sunday is 6. For example, to add a Friday
night window, then change its end time:

```python
camera.add_scheduled_light_window(weekdays=[4], start_time="22:00", end_time="n06:00")
target = next(
    row for row in camera.get_scheduled_light_plan()["windows"]
    if row == {"week": "4", "startTime": "22:00", "endTime": "n06:00"}
)
camera.update_scheduled_light_window(
    target, weekdays=[4], start_time="22:00", end_time="n07:00"
)
```

The Android 7.6.9.1104 `ModuleSetting` bundle (7.0.0.22682805) opens
`RegularBrightnessList` on channel 0. Its detail editor loads type 11
via GET on the v2 plan route, then appends or replaces a row and sends
**all rows** via PUT on the v3 plan route. The list's delete action
preserves the other rows; removing the last one sends an empty list and
disables the plan. These actions were replayed offline, not on a camera.

The SDK rereads the plan before each change, keeps untouched rows in
order, and refuses unknown fields or more than one time pair per row.
It allows up to four windows of up to 24 hours, rejects overlaps (including
Sunday into Monday), and permits one window to start when another ends.
The GET and PUT are not atomic: avoid editing from multiple clients at once.

### Still unverified

Multi-rule parking updates, weekly SD recording schedule edits, and
camera SD allocation writes remain unsupported. See
[the storage trace](pagelist-state.md) for what the app actually saves.
