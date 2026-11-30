# Battery controls in EZVIZ Android

These helpers follow the Android 7.6.9.1104 RevisionSetting battery menus and
the RevisionCommonSetting battery chart. Availability depends on the product
profile, firmware, and account. Prepared requests were tested offline; the new
controls have not been validated with live hardware writes.

| App surface | SDK module and helpers |
| --- | --- |
| Percentage, charging, and reported camera mode | `devices.battery`: `battery_telemetry` and `reported_battery_work_mode` use the device snapshot without I/O. Missing or invalid readings stay unknown. Status 1 is charging and status 2 is full on supply types 0, 1, and 2. Status 0 also indicates charging on external (type 0) and solar (type 2) supply. |
| Camera work-mode picker | `devices.battery`: `battery_work_mode_options` and `set_battery_work_mode` validate advertised non-Custom choices. The legacy client and camera methods keep their contracts. |
| Lock energy-mode picker | `devices.battery`: `get_battery_energy_mode` and `set_battery_energy_mode` use `Video/1/EnergySaving/EnergyModeCfg` on a profile exposing it. The values are `normal`, `super-saving`, and `user`, not numeric camera modes. |
| Keep-alive and health | `devices.battery`: `get_battery_status` reads `BatteryMgr/BatteryStatus` at the profile's `Video/1` or `global/0` route. `get_battery_details` returns separate `PowerMgr/BatteryDetails` rows. Neither guesses a route after failure. |
| Advanced power saving | `devices.battery`: `get_advanced_power_saving` and `set_advanced_power_saving` read and patch `Video/1/PowerMgr/AdvancedPowerSavingParam`. Threshold choices are 10, 20, 30, and 40 percent. |
| Custom schedule | `devices.battery_schedules`: `get_battery_work_schedule`, `set_battery_work_schedule`, and `activate_custom_battery_work_mode`. |
| Timed wake-up and time-lapse | `devices.battery`: `get_battery_wakeup_strategy`, `set_battery_wakeup_strategy`, `get_battery_time_lapse`, and `set_battery_time_lapse`. |
| History and remaining battery life | `devices.battery_statistics`: `get_battery_history` and `get_battery_estimates`. |
| Peak mode | `devices.battery`: `supports_battery_peak_mode`, `reported_battery_peak_mode`, and `set_battery_peak_mode`. |
| Battery bank and battery bar | `devices.battery_bank`: `get_battery_bank_details`, `get_battery_bank_description`, `bind_battery_bank`, `reconnect_battery_bank`, and `unbind_battery_bank`. |

The module paths above are relative to `pyezvizapi`. Consult the matching
profile rather than polling every possible route. For snapshot helpers, use
the raw per-device result from `client.get_device_infos(serial)`.

## Numeric mode families

Support flags hold **tokens**, not the values to send. Android checks 687
before 502 before 797 for non-lock devices. The token → mode mappings are:

- 687: 8→7 (AOV), 2→5 or 9→1 (Standard; token 2 takes precedence),
  1→3 (Saving), 3→2 (Normal), 10→4 (Custom).
- 502: 3→2 (Normal), 5→5 (Use), 2→1 (Best Performance), 1→0
  (Saving), 4→3 (Super Saving), 10→4 (Custom).
- 797: 1→2 (Normal), 2→5 (Battery).

The enum names are stable SDK identifiers, not display labels. For example,
`PLUGGED_IN` is the legacy enum name of code 2, even on models where it is
labelled Normal. Unknown reported values are not writable options.

## Custom work-mode schedules

Use the type-17 plan (not the read-only `BatCustomSpecial/WorkRecordMode`
mapping). Pass the selected devconfig channel and the matching Android
editor's overnight behavior explicitly. The general Custom editor allows
overnight windows; some products use a same-day editor. Check the actual
device menu for model-specific picker restrictions. Each of the four
possible slots uses an advertised non-Custom mode, minute-precision local
wall times, and ISO weekdays (Monday 1, Sunday 7). Overnight slots count
towards both days; slots must not overlap or share endpoints.

`get_battery_work_schedule` returns the raw plan group
(`enable` and `timingBasicPlanVos`), or `None` if no plan is returned.
Replacing the slots does not select Custom. Activation re-reads the chosen
channel's plan and requires an enabled, valid, nonempty plan. To clear it,
first call `set_battery_work_mode(..., channel=channel)` with an advertised
non-Custom mode and the same channel, then pass an empty list. The SDK checks
the current mode before clearing. These calls are not an atomic transaction
with other app or SDK clients.

For example, this explicit device write uses the overnight editor and
assumes the inventory advertises both code 2 and Custom:

```python
from datetime import time

from pyezvizapi.constants import BatteryCameraWorkMode
from pyezvizapi.devices.battery import set_battery_work_mode
from pyezvizapi.devices.battery_schedules import (
    BatteryWorkSlot,
    activate_custom_battery_work_mode,
    set_battery_work_schedule,
)


def configure_weeknight_schedule(client, serial, inventory, channel):
    slots = [
        BatteryWorkSlot(time(22), time(6), (1, 2, 3, 4, 5),
                        BatteryCameraWorkMode.PLUGGED_IN),
    ]
    set_battery_work_schedule(client, serial, slots, inventory, channel=channel, overnight=True)
    activate_custom_battery_work_mode(client, serial, inventory, channel=channel, overnight=True)


def clear_weeknight_schedule(client, serial, inventory, channel):
    set_battery_work_mode(
        client, serial, BatteryCameraWorkMode.PLUGGED_IN, inventory, channel=channel
    )
    set_battery_work_schedule(client, serial, [], inventory, channel=channel, overnight=True)
```

## Timed wake-up and time-lapse

- **Timed wake-up:** `Video/1/EnergySaving/WakeupStrategyCfg` reports Boolean
  `enabled` and a numeric `interval`. Use `battery_wakeup_interval_options`
  with the target device inventory to get the picker values (seconds; `666`
  is the app's Auto choice). Use `legacy_picker=True` on both the options
  helper and the setter only if the device uses the older dedicated picker.
  The optional `audio_enabled` patches the profile's AOV audio setting only
  when the device reports a recognized `audioEnable` value. When needed, the
  setter reads the current main microphone switch but never changes it.
  It refuses to enable AOV audio while the microphone is off. A saved AOV
  audio flag does not lock the wake-up interval while the mic is off. If
  the mic is on, disable AOV audio before changing the timing. An unknown
  mic state blocks those changes unless the device explicitly reports no
  master microphone switch. Timed wake-up is separate from PIR/radar
  event sensitivity and the legacy
  `delay_battery_device_sleep` awake-time extension.
- **Time-lapse:** On a profile exposing
  `Video/1/BatCustomSpecial/TimeLapseMode`, code 0 is off, 1 is on, and 2 is
  locked on. The switch cannot change state 2. When on, the interval can be
  set to 4, 12, 24, 60, or 300 seconds without clearing state 2. The numeric
  work-mode and Custom schedule writers resolve the current model and firmware
  profile from the pagelist before writing. If the profile defines time-lapse,
  they read the live setting and require it to be off, even when the caller's
  snapshot omits `FEATURE_INFO`. If the profile or required state cannot be
  read, they do not write.

Both setters read the current object before updating it, keep unrelated fields,
and skip unchanged writes. The generic [camera property APIs](camera-app-controls.md)
are unchanged.

## History and remaining-life estimates

`get_battery_history(client, serial, days=1)` requests 24 hourly buckets;
`days=14` requests daily buckets. Android's seven-day view sorts the daily
response by `timePoint` and drops the oldest seven rows; it does not use
a separate endpoint. Returned `timePoint` and `electricity` values keep the
server order and types, with no gap filling. Use an aware `end` datetime
to control the chart timezone; it otherwise uses the process's local timezone.

`get_battery_estimates` requests the server's predictions for all ten
forecast mode IDs. `remainValue` is in hours. These IDs are **not** work-mode
codes: e.g. the 687 picker uses forecast ID 2 for work modes 5 and 1,
ID 1 for work mode 3, and ID 4 for work mode 2. It does not show a forecast
for Custom or AOV. Android gates the forecast on support flag 722 in the
energy-mode battery menu. Empty responses are not zero charge or zero hours.

```python
from datetime import datetime
from zoneinfo import ZoneInfo

from pyezvizapi.devices.battery_statistics import get_battery_history


def daily_battery_samples(client, serial, zone):
    end = datetime.now(ZoneInfo(zone))
    return get_battery_history(client, serial, days=14, end=end)
```

## Peak mode

Support flag 691 and reported switch 800 are independent. Read switch 800
with `reported_battery_peak_mode`; an absent or unrecognized state is
`None`. Use `set_battery_peak_mode(..., enabled=True)` for an owner
device, and set `shared=True` only for a shared device where the account
can change this setting. The write uses the account scope, **not** a lens
channel, and does not fall back to the legacy switch endpoint.

## Battery bank and battery bar

The app exposes the accessory family on cameras with support flags 742 or 785.
`get_battery_bank_details` selects the type-2 row from
`PowerMgr/BatteryDetails`; use `get_battery_bank_description` for the
model, accessory serial number and firmware shown in the app. The vendor
fields include `boundingStatus` (`bounding` means paired, `unbound` means not
paired) and `commnuicationStatus` (0 means connected). Readers use the
profile-selected resource if provided, or `Video/1` if no profile is supplied.

For **writes**, pass the camera's decoded product profile for its actual
model and firmware. In `client.get_page_list()`, find `deviceType` and
`version` for the serial in `deviceInfos`, then select
`PRODUCTS_INFO["PV(productId=<deviceType>, version=<version>)"]["profile"]`.
The profile must expose `PowerMgr/BatteryDetails` and advertise the bind
or unbind action. Reconnect and unbind also require `InfoMgr/DeviceDescription`
and check its fresh serial against the caller's explicit accessory serial.
Each profile-selected property or action must identify one valid route.
If a matching resource lists multiple distinct local indexes, the SDK
rejects the route instead of choosing the first index.

Reconnect requires the profile to advertise `SearchDevices`. If it is
absent, the Android UI only refreshes battery-bank status. Use
`get_battery_bank_details` to do that on refresh-only profiles such as the
EB3 fixture; the SDK does not send a reconnect write.

Binding requires the serial, verification code, and `CS-PB…` or `CS-PBC…`
model from the accessory label/QR. Pairing stops if any battery row has a
missing or invalid type, or if the reported accessory is not explicitly
unbound. Keep the verification code private. Accessory actions do not
follow redirects or retry on authorization failure. A successful action
response acknowledges the request, not the physical pairing, reconnection,
or removal. Read `get_battery_bank_details` again to check the outcome
before considering a retry.
