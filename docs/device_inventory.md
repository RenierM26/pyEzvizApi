# Polling typed device inventory

[Python client usage](python-api.md) · [Documentation index](README.md)

`EzvizClient.poll_devices()` acquires one device-record inventory for cameras,
detectors, lights, plugs and intercom monitors. With a signed-in client, read
multiple families from the same snapshot without making new cloud calls:

```python
from pyezvizapi.devices.snapshot import DevicePollOptions

snapshot = client.poll_devices(DevicePollOptions(include_camera_alarms=False))
cameras = snapshot.as_dict("camera")  # detached compatibility dictionaries
for serial, detector in snapshot.select("detector").items():
    health = snapshot.health[serial]
    if health.present and health.current and detector.online is True:
        print(detector.battery_level)
```

| `DevicePollOptions` field | Default | Meaning |
| --- | --- | --- |
| `timeout` | `20.0` | Total poll budget in seconds, not a per-request timeout. |
| `include_camera_alarms` | `True` | Enrich camera state with latest alarms. Set to `False` for inventory without camera alarm I/O. |
| `max_devices` | `10000` | Reject an inventory exceeding this count; it is not a pagination limit or truncation option. |
| `include_intercom_events` | `False` | Opt in to [read-only intercom events](intercom.md). Polling monitor state does not require this. |

The selector kinds are `"camera"`, `"detector"`, `"light"`, `"plug"`, and
`"monitor"`. Omitting the kind selects all states. A selector does not filter
by freshness; apply the corresponding `health` entry yourself.

## Ownership and freshness

- The timeout is a **total** budget, including the inventory lock, HTTP requests,
  authentication retries and optional camera alarm reads. It reuses the existing
  scoped HTTP budget/worker, not one replacement thread per timeout. As with any
  Python deadline, arbitrary caller-supplied blocking hooks cannot be interrupted.
- Inventory acquisition may paginate internally. "One inventory" is not a promise
  of one HTTP request. `max_devices` rejects over-budget returned inventories;
  the existing page-list implementation supplies its own page bounds.
- A global acquisition/budget failure raises and leaves `client.device_snapshot`
  unchanged. A malformed supported device is isolated: siblings can remain current.
- Previously known states can be retained with `current=False`; `present`
  distinguishes an omitted row from one that is present but failed to render
  or is no longer supported. A new row that fails to render can have a
  `health` entry without a corresponding state. `last_success` belongs to
  that device, not the latest whole-account request.
- Snapshot values are recursively immutable. `as_dict()` returns an independent
  deep compatibility copy. `select()` returns a new mapping of immutable states.
- `device_snapshot`, `select()` and `as_dict()` do not use the network. Legacy
  `load_devices()` and the family loaders retain their historical status maps
  and do not publish a typed snapshot. Even `refresh=False` fetches inventory;
  it opts out of camera alarm enrichment. The status corrections below apply
  to both legacy and typed APIs.

## Partial routing metadata

Projected reads can retry one incomplete page within the same poll deadline.
See [Pagelist diagnostics](pagelist-api.md#partial-responses-and-diagnostics).

`CameraState.stale_channels` contains display-only hints from the immediately
preceding current observation (at most 120 seconds old). A fresh resource row
must still match the same device serial and resource ID and omit a channel
field; an explicit empty field, a removed resource, or a changed identity
does not reuse the old value. Consecutive partial responses do not renew hints.
Use `channels` for freshly resolved routes. Stale hints are not merged into
`as_dict()` or used for commands, streaming, alarms, switches, or connectivity.

## Typed states and unknowns

`CameraState`, `DetectorState`, `LightState` and `PlugState` inherit `DeviceState`.
`online` recognizes only device connectivity codes 1/2, otherwise `None`; the
separate alarm-defence `STATUS.globalStatus` is never a connectivity fallback.
`battery_level` accepts integer percentages 0–100 (including numeric strings),
not arbitrary truthiness or guessed scales. Light/plug `is_on` recognizes only
boolean or integer/string 0/1. A missing property remains unknown.

`PlugState.values["SWITCH"]` preserves the inventory switch data when supplied,
including channel numbers and original values. Use those rows for channel-specific
settings such as power-loss recovery; the legacy `switches` map and device-wide
relay `is_on` are unchanged. Raw rows do not by themselves establish write support.
`PlugState.values["resourceInfos"]` preserves the current inventory's per-device
resource rows, including any reported `shareType`. An empty list or a missing
share type is not evidence of ownership.


`DeviceCapabilities.has(name)` reports `True` for an observed property and `None`
for absence. It does **not** claim absent hardware is unsupported, nor grant
actuator permission. Observation uses conservative source-property paths, not synthesized wrapper
defaults; present-but-null known properties are still observed.

Detector contact/water/siren codes remain available as raw diagnostics. No
model-specific binary enum has been qualified here: `door_open` and `water_leak`
remain `None`. `verified_booleans` supports an explicitly qualified consumer
policy; polling does not infer such a policy from raw codes.

Only cameras enter alarm discovery. With `include_camera_alarms=False`, camera
alarm-derived values (including motion) are explicitly unknown; they do not
pretend the device is clear. Non-camera families never acquire camera alarms.

## HA integration pattern

One coordinator calls `poll_devices()` in HA's executor. It should require both
whole-poll success and per-device current/present health before declaring entities
available. Share the one snapshot across platforms, retaining stable serial-based
registry IDs when a device is temporarily omitted. A timed-out async waiter must
retain the still-running worker and not launch overlapping replacement work.

Push is a separate optional lifecycle. Use credential-backed `enable_channel99()`
for migration, an acknowledged durable `on_token_updated` callback, and the push
client's `raise_if_failed()` monitor. Never reinterpret legacy tokens by changing
a header, or acknowledge a merely queued config-entry save as durable persistence.


## App-verified status corrections

The Android app 7.6.1.0824 supplies these rules; offline controls exercise the
actual renderers without account access or firmware actions:

- Device-level plug state uses switch type14 and the first explicit `channelNo=0`
  row. Other channels cannot override it. For older responses omitting channelNo,
  unscoped rows retain last-row precedence, but explicit target-channel rows win.
  Socket `EzvizDeviceRecord.switches`, `EzvizSmartPlug.status()` and typed inventory
  use the same selection. A missing plug switch is unknown, not a failed render.
  Other families' existing switch-selection behavior is unchanged.
- Firmware availability follows a positive integer `UPGRADE.isNeedUpgrade`, not
  equality to3. Booleans, fractional values and malformed codes are not accepted
  as availability codes; numeric strings are normalized.
- `upgrade_in_progress` covers0(upgrading),1(rebooting),14(waiting/queued) and
  15(downloading). `upgrade_status` retains a normalized integer code and
  `upgrade_phase` exposes the known native UI phase. Code2 is current/success,
  code3 failure; model-specific17 and unknown codes keep a raw code with no guessed
  phase. These shared fields are present on camera, detector, light and plug views.

This intentionally corrects status values while retaining the existing loader
entrypoints and caches. It does not infer detector alarm enums, start an upgrade,
normalize model-dependent aggregate progress percentages, or establish live
hardware behavior.
