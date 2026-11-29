# Battery controls in EZVIZ Android

This audit covers the retained Android 7.6.9.1104 RevisionSetting bundle.
Availability depends on the product profile, firmware, and account. The SDK
tests verify prepared requests offline; no live hardware writes were made.

| App surface | SDK coverage |
| --- | --- |
| Battery percentage and charging | `battery_telemetry(snapshot)` reads `powerRemaining`, `powerType`, and `powerStatus` without I/O. Missing or invalid percentages stay unknown. Type 1/status 1 is charging; type 1/status 2 is full. Other status codes remain available without a guessed charging flag. |
| Camera work-mode picker | `reported_battery_work_mode` reads the numeric mode independently of `battery_work_mode_options`. `set_battery_work_mode` validates advertised choices and uses the app's query PUT. Existing client and camera methods keep their legacy contracts. |
| Lock energy-mode picker | On a profile advertising `Video/1/EnergySaving/EnergyModeCfg`, use `get_battery_energy_mode` and `set_battery_energy_mode`. They use `normal`, `super-saving`, and `user`, not numeric camera mode IDs. |
| Low-battery and temperature keep-alive | `get_battery_status` reads `BatteryMgr/BatteryStatus`; select `Video/1` or `global/0` from the profile. No fallback is attempted after a failure. The previous generic keep-alive getter remains available. |
| Battery health / report time | `get_battery_details` returns separate `Video/1/PowerMgr/BatteryDetails` rows on a profile exposing it. It does not collapse multiple batteries into one percentage. |
| Advanced low-battery power saving | `get_advanced_power_saving` and `set_advanced_power_saving` use `Video/1/PowerMgr/AdvancedPowerSavingParam`. The setter reads and preserves sibling fields; the Android threshold choices are 10, 20, 30, or 40 percent. |
| Wake-up, custom schedules and time-lapse | Separate controls. The app reads `EnergySaving/WakeupStrategyCfg`, `BatCustomSpecial/WorkRecordMode`, and `BatCustomSpecial/TimeLapseMode`. No dedicated editor is included; the numeric setter does not enter Custom mode. An awake-time extension already exists as `delay_battery_device_sleep`; it is not a wake-up schedule. |
| Estimates, history, peak mode, battery banks | Not exposed by the new helpers. The app has distinct screens for these, including the statistics prediction endpoint and accessory pairing, not additional values in the numeric mode picker. |

All new helpers live in `pyezvizapi.devices.battery`. Choose the getter that
matches the device's profile rather than probing every route at each poll.

## Numeric mode families

The numbers in support flags are **tokens**, not the values to send. The
main `workModeViewModel` checks 687 before 502 before 797 on non-lock
devices. The mappings below are token → mode code:

- 687: 8→7 (AOV), 2→5 or 9→1 (Standard; token 2 takes precedence),
  1→3 (Saving), 3→2 (Normal), 10→4 (Custom).
- 502: 3→2 (Normal), 5→5 (Use), 2→1 (Best Performance), 1→0
  (Saving), 4→3 (Super Saving), 10→4 (Custom).
- 797: 1→2 (Normal), 2→5 (Battery).

The existing enum names are stable SDK identifiers, not display labels:
in particular, mode 5 is not universally Hibernate. Unknown reported codes
do not create write options. Custom is advertised separately from its
schedule prerequisite; omit it from a simple writable dropdown.
