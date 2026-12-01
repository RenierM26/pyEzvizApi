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
