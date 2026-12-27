# Home Assistant integration contract

`pyezvizapi` is used by both the Home Assistant core EZVIZ integration and the
`ha-ezviz` custom integration. This page documents the library behavior that
those integrations should be able to rely on when upgrading versions.

The EZVIZ cloud API is reverse-engineered and response shapes can drift. The
intent of this contract is not to freeze every raw field forever, but to keep
common integration-facing behavior stable and make breaking changes deliberate.

See [current HA consumer status](home-assistant.md) for tested versions, the
difference between the pinned test fixture and the released custom integration,
and the separate native validation example.
This contract is not a claim that every released HA pin supports current main.

## Stability levels

### Stable public API

Treat these as public integration APIs. Changing their names, argument meanings,
return type category, or exception semantics should be considered breaking.

- `EzvizClient(...)`
- `EzvizClient.login(...)`
- `EzvizClient.export_token()`
- `EzvizClient.close_session()`
- `EzvizClient.load_cameras(refresh=True)`
- `EzvizClient.load_light_bulbs(refresh=True)`
- `EzvizClient.load_smart_plugs(refresh=True)`
- `EzvizClient.load_devices(refresh=True)`
- `EzvizClient.get_device_infos(serial=None)`
- `EzvizClient.get_device_records(serial=None)`
- `EzvizClient.get_mqtt_client(...)`
- `EzvizCamera.status(...)`
- `EzvizLightBulb.status()`
- `EzvizSmartPlug.status()`
- constants/enums imported by integrations, especially `DeviceSwitchType`,
  `SupportExt`, `DefenseModeType`, `SoundMode`, and option enums used by select
  and number entities.

### Raw passthrough API

`get_device_infos()` intentionally exposes much of the raw pagelist payload.
Integrations may inspect this for feature discovery, but raw nested EZVIZ fields
can appear, disappear, or change shape when EZVIZ changes its backend.

When adding new integration features, prefer wrapping raw-field interpretation in
small helpers under `pyezvizapi.devices.features` or typed records under
`pyezvizapi.models` instead of duplicating fragile parsing in Home Assistant
entity platforms.

## Device selection behavior

`load_devices(refresh=True)` and the typed record helpers should continue to:

- key devices by EZVIZ device serial;
- route camera-like categories to camera status handling;
- route `lighting` devices to light-bulb handling;
- route `Socket` devices to smart-plug handling;
- skip unsupported `COMMON` devices unless they are Hikvision-linked devices;
- avoid removing previously loaded device keys during a refresh, because the
  cloud may transiently omit devices.

## Expected status keys

The status dictionaries returned by `load_cameras()`, `load_light_bulbs()`, and
`load_smart_plugs()` are consumed by entity platforms. Existing keys should not
be renamed or removed without a deprecation cycle.

Common camera keys currently relied on by integrations include, but are not
limited to:

- `name`
- `status`
- `device_category`
- `device_sub_category`
- `local_ip`
- `local_rtsp_port`
- `battery_level`
- `sleep`
- `privacy`
- `audio`
- `ir_led`
- `state_led`
- `alarm_schedules_enabled`
- `alarm_notify`
- `Motion_Trigger`
- `switch_flags`

Common light/smart-plug keys include:

- `name`
- `status`
- `device_category`
- `device_sub_category`
- `local_ip`
- `is_on`
- `brightness` / `color_temperature` where supported

New keys are safe to add. Prefer adding keys over changing the meaning of
existing keys.

`reported_local_rtsp_port` preserves the distinction between a cloud-reported
port, an explicit zero, and unavailable metadata. It is not a capability or
availability check. Do not use it to suppress a user-configured local stream
or to make cloud fallback depend on the reported port alone.

## Camera switch writes and readback

Use `client.set_camera_switch(serial, switch_type, enabled, channel_no=channel)`
for camera switches when the caller has selected the target channel. Nonzero
channels use the app's dedicated People detection (200) and alternate all-day
recording (29) endpoints. Channel zero preserves the generic device-wide route,
and other switch types retain the generic v3-to-legacy fallback on the same
channel. Existing low-level switch methods retain their behavior.
`client.set_people_detection(serial, enabled, channel_no=channel)` explicitly
selects the dedicated endpoint without generic fallback; this is distinct
from the IntelligentAPP AI Human Detection setting.

Read a fresh poll with
`pyezvizapi.devices.observation.camera_switch_states(data, channel_no=channel)`.
It accepts a compatibility dict or a camera snapshot's immutable `values`.
A matching channel row takes precedence over an unscoped row; other channels
are ignored. If raw rows are absent, the legacy flattened mapping has no
channel information. A missing switch is omitted; an unrecognized flag is
`None`. A successful write only means the server accepted the request.
The integration still decides entity availability and which channel to use.

## Alarm timestamps and DST

Motion calculations prefer a valid numeric UTC epoch (`alarmStartTime` or
`alarmTime`, in seconds or milliseconds). A companion localized string that
disagrees with the configured timezone must not alone cause that instant to be
reinterpreted. The legacy local-clock-encoded epoch format is retained only when
the companion string corroborates the encoded wall clock within 120 seconds.
Stale strings or a DST/base-offset mismatch therefore do not shift a correct
epoch. Display strings still use the supplied timezone.

When no valid epoch is available, string-only timestamps use the camera timezone.
An IANA timezone such as `Europe/Rome` supplies DST rules; a fixed `UTC+01:00`
offset does not identify a region or its DST policy. The SDK does not guess a
region from the HA host or adjust event times based on their apparent age. This
remains a limitation for string-only payloads such as those reported in
[#314](https://github.com/RenierM26/pyEzvizApi/issues/314).

### Comparing individual push and poll timestamps

Use the camera's reported clock, not the host fallback, to interpret an
individual wall time. Resolve named zones in the poll worker (the first
lookup can read timezone data from disk).

```python
from pyezvizapi import parse_alarm_timestamp, parse_camera_timezone

zone = parse_camera_timezone(row.get("cam_timezone"))
poll = parse_alarm_timestamp(row.get("last_alarm_time"), zone)
original = parse_alarm_timestamp(ext.get("time"))
push = parse_alarm_timestamp(original, zone)
```

- `parse_camera_timezone` returns `zoneinfo.ZoneInfo` for supported names
  such as `Africa/Johannesburg`, `datetime.timezone` for explicit offsets
  such as `UTC+02:00`, `+0200`, 2 hours, 120 minutes or 7200 seconds, and
  `None` for unknown or invalid settings. Only slash-qualified names are
  used by the camera renderer. Bare `UTC` or `EST` is not evidence that the
  poll used that zone; use `UTC+00:00` for an explicit zero offset.
- `parse_alarm_timestamp` returns UTC for offset-aware ISO times and positive
  Unix epochs (integer or decimal string, milliseconds from `10**12`).
  Without a zone a local ISO time remains **naive**, and invalid input
  returns `None`. Do not compare unzoned times across different clocks.
  Retain the observed zone, not a new zone learned from a later poll.
- These helpers do not infer DST for fixed offsets, arbitrate poll versus
  push, or change how complete alarms are rendered for motion detection.

## Auth and token behavior

Integrations should be able to persist and reuse `EzvizClient.export_token()`.
The token dictionary may contain additional fields over time, but these fields
should remain stable when present:

- `session_id`
- `rf_session_id`
- `username`
- `api_url`
- `service_urls`

Expected auth exceptions:

- `EzvizAuthVerificationCode` means MFA is required and the integration should
  ask for a verification code.
- `EzvizAuthTokenExpired` means a stored token can no longer be refreshed and
  reauthentication is required.
- `PyEzvizError` is used for API-level errors that are not specific auth flow
  states.
- `HTTPError` wraps HTTP status failures from `requests`.
- `InvalidURL` indicates connection/proxy/endpoint URL failures.

## Push transport, persistence and decoded events

Channel-99 replaces the obsolete push-registration transport. Existing consumers
must migrate explicitly with `enable_channel99()` and persist the complete token.
Pass a synchronous durable `on_token_updated` callback to `EzvizClient`; the
factory forwards it to the push client. A worker-side save must complete before
returning. Monitor `raise_if_failed()`/diagnostics and stop the worker separately
on unload. `connect()` returning does not mean the broker is ready.

The pinned custom consumer does not yet meet these prerequisites; polling
remains independent. See [migration and lifecycle](channel99.md), not only the
message-decoder contract, before bumping an integration dependency.

`MQTTClient.decode_mqtt_message()` accepts UTF-8 JSON bytes, parses known `ext`
fields, coerces known numeric values where possible, preserves unknown fields,
and raises `PyEzvizError` for malformed JSON. `messages_by_device` retains a
bounded latest-payload cache. Decoder compatibility does not establish delivery.

## Deprecation guidance

For behavior used by Home Assistant integrations:

1. Add the replacement behavior first.
2. Keep the old key/method working for at least one published minor release when
   practical.
3. Document the change in `CHANGELOG.md` under `Unreleased`.
4. Add or update an offline test that captures the expected contract.
5. Coordinate version bumps in Home Assistant core/custom integrations after the
   PyPI release is available.

## Release coordination checklist

For the native streaming roadmap and the evidence-separated camera capability
inventory, see [Camera capabilities and HA delivery](ha-streaming-plan.md).
The finite encoded-sample utilities are not a replacement for the current HA
RTSP source URL contract or a claim of continuous native SDK support.

The optional [continuous native PS boundary](native-ha-stream.md) now owns
incremental selected-track copy and source cancellation. Its HA HTTP route and
actual frontend acceptance remain separate integration work.

For publication, follow [the release procedure](releases.md), then validate the
actual published artifact and coordinate downstream dependency pins separately.
Include breaking aliases and push migration in the release notes. Do not equate
a merged library PR with an installed HA upgrade.
