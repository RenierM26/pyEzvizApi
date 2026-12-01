# Detection and smart outlet controls

These methods follow the Android 7.6.9.1104 settings routes. They have
offline HTTP coverage; live firmware acceptance has not been verified.

- `EzvizCamera.get_device_message_interval(channel=...)` returns seconds.
  `set_device_message_interval(minutes, channel=...)` accepts 1–30 whole
  minutes. Both target channel 2 on the C8PF, matching Android.
- `get_human_detection_duration(channel=...)` and
  `set_human_detection_duration(seconds, channel=...)` target the explicit
  channel (including channel 0). The setter checks support extension 363
  before sending a write.
- `get_human_lingering_duration()` and `set_human_lingering_duration(seconds)`
  use the app's Video/1 property, not the human detection duration setting.
  Writes accept 0–120 whole seconds and require a successful read first.
- `get_vehicle_lingering_duration()` returns parking rule 10's threshold in
  seconds (zero means disabled). There is no setter: it is not yet known
  whether the cloud would preserve the other parking rules.
- `get_message_notification_types(channel=...)` returns the channel's raw
  notification object. `set_message_notification_type(kind, enabled, channel=...)`
  accepts `"pir"` or `"humanoid"` and a boolean. It checks the advertised
  types and, when both are supported, checks the active detection mode.
  It preserves all other fields, including face notifications.
- `get_scheduled_light_plan()` reads the legacy channel-0 type-11 plan.
  `set_scheduled_light_enabled(enabled)` toggles it with the Android v3
  writer while preserving its schedule windows, including overnight times.
  Use these only on cameras known to use the legacy editor, not the
  location-aware editor. The setter requires capability 384 and refuses
  plans with multiple entries or multiple time windows per row.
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
  rest of the night-vision object. Only use the setter when the app shows
  the manual slider enabled, including when automatic exposure compensation
  is off. This is not the alarm floodlight control.
- `get_spotlight_auto_exposure_enabled()` and
  `set_spotlight_auto_exposure_enabled(enabled)` use the separate exposure
  compensation property on Video/1. Use them only on devices that expose
  this control in the app. The setter requires a readable boolean state.
  When enabled, Android disables its manual brightness slider; the SDK
  brightness setter does not change exposure compensation.
- `get_event_light_enabled(app_id)` and
  `set_event_light_enabled(app_id, enabled)` use a single Video/1 app
  property. Pass the full advertised app ID, and write only while the
  app is active and advertises the linkage property.
  `get_event_recording_enabled(app_id)` reads the separate recording
  property for a qualifying app. Recording writes are not exposed here:
  the app checks model-specific recording prerequisites before writing.
- `EzvizSmartPlug.get_weekly_schedules()` returns the server's rows.
  `replace_weekly_schedules(rows)` replaces **all** rows; read first and
  preserve any rows and fields you are not changing. An empty list clears
  the schedule.
- `set_countdown(minutes, power_on=...)` schedules the target power state.
  Zero cancels. `get_countdown()` returns the server's countdown object.
- `get_energy_history(period, start=..., end=...)` returns raw hourly,
  daily, or monthly buckets. Use naive outlet-local datetime bounds.

Write success means the cloud acknowledged the request. Use the matching
getter when subsequent behavior depends on the applied setting.


## Android parity limits

The per-event recording screen checks a working disk and an active
algorithm. On cameras advertising stop-recording or area recording, it
also checks the live `Record_Mode` value (0 or 3); otherwise it checks
that switch 29 is off. Recording writes remain out of scope until these
prerequisites can be established reliably from SDK responses.

The legacy scheduled-light setter toggles an existing schedule; it does
not edit windows or configure the location-aware editor. The vehicle
lingering writer remains unverified for multi-rule parking configurations.
No matching writer has been established for SD schedules or storage
allocation.
