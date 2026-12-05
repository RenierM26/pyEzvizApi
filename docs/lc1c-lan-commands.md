# LC1C LAN commands: requests, replies and evidence

[Documentation index](README.md) · [Device switches](device-switches.md) · [Issue #6](https://github.com/RenierM26/pyEzvizApi/issues/6)

Scope: LC1C, model CS-LC1C-A0-1F2WPFRL, firmware V5.3.4 build 240524. **Live** means an authenticated operation on that camera. **Traced** means the matching-model firmware or vendor client, not a captured successful transaction. This is not a complete list of every command on either port. A parser, a socket accepting a connection or a command listed in a multi-model SDK is not evidence that a particular camera implements it.

## Choosing the right operation

| If you need to… | Use | What success tells you |
| --- | --- | --- |
| Identify a camera without opening a stream | [Port-9010 basic info](#read-identity-without-opening-a-preview) | The reply contained the expected serial. First-time CAS credential provisioning is separate. |
| Check imaging options or change a setting | [Port-8000 picture controls](#current-imaging-settings-and-picture-adjustments) | A capability is advertised, or a write was read back. Neither proves a visible change. |
| Interrupt and restart the device | [Port-8000 reboot](#reboot-the-whole-camera) | The camera acknowledged the request. Confirm recovery with a fresh authenticated read. |

Configuration setters read and write whole device records. Avoid concurrent edits
from the app or a second client: readback verifies the stored result, not that
the camera applied the update atomically. After an interrupted write, read the
current state before deciding whether another write is needed.

## Port 8000: HikSDK device management

Use the authenticated HikSDK client. The paths below are request text for `NET_DVR_STDXMLConfig`, **not** URLs to open on port 8000. The numbers for configuration reads are SDK command constants, not raw network opcodes.

| Request (SDK level) | LC1C response | Evidence |
| --- | --- | --- |
| `GET /ISAPI/EZVIZ/IPC/capabilities?format=json` | 186 bytes JSON. `Capabilities.SystemCap.ServicesSwitchCap` advertises service switching, RTSP and HikSDK (1); UPnP and WEB (0). `SystemCap.HardwareCap` and `Capabilities.ImageCap` are empty objects. | Live, native and pure Python |
| Same GET without the query string | Native error 11; zero output and status bytes with the same 64 KiB output buffer. | Live |
| `NET_DVR_GetDVRConfig`, device config V40 (1100) | 180-byte binary device configuration; zero alarm outputs. | Live |
| `NET_DVR_GetDVRConfig`, channel 1, basic CCD (1067) / extended CCD (3368) | 152 / 492 bytes of imaging parameters, not a manual white-light switch. | Live |
| `NET_DVR_GetDeviceAbility(IPC_FRONT_PARAMETER)` | 1,990 bytes of XML rooted at `CAMERAPARA`; backlight entries describe exposure. | Live |
| `GET /ISAPI/EZVIZ/IPC/Hardware/securityLight?format=json` | Native error 23 (not supported); no output or status bytes. Same session succeeded on the root JSON GET. | Live |
| `GET /ISAPI/EZVIZ/IPC/{System,OEM}`, bare or followed by `/capabilities` | Native error 23; no output or status bytes for all four GETs. | Live |
| External-device (3723), supplement-light capability/config (3727/3728), switch-lamp config (412) | Native reads not supported (23); no usable settings. | Live |
| EZVIZ-specific `SendAlarm` branch | Traced to a timed white LED request (60 seconds in this image). No captured reply or live timing test. The adjacent GetQos/SetQos operations concern network quality, not lighting. | Firmware only |

### Read advertised capabilities in Python

```python
from getpass import getpass
from pyezvizapi import HcNetSdkLanEndpoint, HcNetSdkPurePythonClient

endpoint = HcNetSdkLanEndpoint(serial="YOUR_DEVICE_SERIAL", host="192.0.2.10")
client = HcNetSdkPurePythonClient(endpoint, getpass("Device LAN password: "))
caps = client.ipc_capabilities()
print(caps.get("SystemCap", {}).get("ServicesSwitchCap"))
```

The method performs one capability GET via the existing authenticated transport, with no cloud fallback. It returns the contents of the `Capabilities` object, retaining unknown keys and empty sections. A missing flag is not false. An advertised service is not necessarily enabled. An empty reply, malformed JSON or a status-only document raises `PyEzvizError`, not an empty capability list.

### Read network diagnostics (verified on Air husky)

Using the authenticated port-8000 client above:

```python
network = client.network_diagnostics()
print(network.dhcp_enabled, network.http_port)
print(network.primary_dns_ipv4, network.secondary_dns_ipv4)
```

This reads **stored configuration**, not reachability. A configured HTTP port
does not establish that a web service is listening. DHCP is `True` or `False`
only for known codes; unavailable or unrecognized codes return `None`. A zero
IPv4 DNS address or zero HTTP port also returns `None`. `ipv6_mode_code` is the
device's raw code (0 = router advertisement, 1 = manual, 2 = DHCP); unknown
codes are preserved. It does not indicate that IPv6 is connected.

The client uses the existing device-wide V30 configuration read (SDK 1000)
and accepts only the verified 492-byte wire layout. It returns these five
fields, not the raw network record, which can include PPPoE credentials.
Air husky (CS-CV310 family) reported DHCP enabled, IPv6 mode 0 and HTTP port
80. Both IPv4 DNS entries and the other three fields matched independent
native SDK reads. No addresses or captured device records are included here.
This diagnostics call does not write settings or imply support on all EZVIZ cameras.
Neither the vendor SDK nor a cloud connection is required by the getter.

For interface details, use the existing `client.net_config_v30().ethernet`
getter. It returns two configuration slots in device order, not a count of
active connections. On Air husky, the IPv4 address, subnet mask, link-mode
code, configured port, MTU and MAC address for **both** slots matched a
separate native V30 read. The packed slots start at bytes 4 and 68 (64-byte
stride); a synthetic native-converter check independently distinguished the
slots, address byte order and numeric fields.

The corrected getter also reads the alarm host and port, resolver (IP or
domain), multicast address and gateway. The legacy `nfs_ip` attribute now
returns an empty string: this record has no NFS field. Unknown record sizes
are rejected rather than decoded at guessed offsets. Unlike
`network_diagnostics()`, the legacy result retains a sensitive `.raw` for
compatibility. Do not log or serialize that record; it is excluded from the
default object representation.

### Read the primary alarm destination (Air husky)

For downstream integrations, see the [LAN alarm listener and callback contract](ha-lan-alarm.md).

```python
destination = client.alarm_destination()
print(destination.host_ipv4, destination.port)
```

This is the device's **stored primary IPv4 alarm receiver and port**, not the
camera's own listening port. Unset IPv4 and zero port independently return
`None`; neither field establishes whether alarms are enabled or delivered.
The getter does not subscribe, listen, contact the receiver, or return the
network record. Both Python and a native V30 read found the primary IPv4 and
port unset on Air husky.

**Write investigation:** Against a loopback simulator, the vendor SDK's V30
network setter (1001) sent a complete 492-byte configuration. Comparing two
synthetic writes that differed only in their alarm destination confirmed IPv4
at bytes 180–183 (little-endian) and port at 208–209 (big-endian); every
other byte matched. This is not a field-only device command. The separate alarm-center configuration read (2715) returned SDK error 23
(not supported); it is not required for this V30 setting.

**Event decoding:** An outbound upload to a configured host is distinct from
an authenticated [SDK alarm subscription](https://open.hikvision.com/hardware/definitions/NET_DVR_SetupAlarmChan_V41.html).
A native subscription on Air husky opened and closed successfully but delivered
no callbacks during a 30-second observation. A
[listener callback](https://open.hikvision.com/hardware/definitions/NET_DVR_StartListen_V30.html)
can identify a vendor-decoded event via `lCommand`; its callback structure
is not a specification for raw TCP. See the receiver trial below for two independently verified channel-1 motion upload layouts.

To configure a receiver you control, start its listener **before** changing
the camera. Save the original destination; it need not be empty:

```python
original = client.alarm_destination()
client.set_alarm_destination("192.0.2.10", 7200, confirm=True)
# After the observation:
client.set_alarm_destination(original.host_ipv4, original.port, confirm=True)
```

Passing `None, None` clears the primary IPv4 destination. The setter requires
explicit confirmation, rejects incomplete or non-restorable pairs and refuses
populated PPPoE or IPv6-host fields. An unchanged setting sends no write.
For changes it requires two matching 492-byte reads from the expected camera.
The write login must also report that serial before the client sends the six-byte
edit inside the full record. A fresh read verifies the complete result, including
after a lost acknowledgment. If verification fails, re-read the destination
before considering another write. It never retries a write automatically.
Avoid concurrent network configuration changes: the device offers no atomic
field-only write, and a lost connection may prevent verification.

### Receive a test alarm connection (experimental TCP listener)

Run this **on the receiver**, not on the camera. Substitute the receiver’s
actual LAN IPv4 address for `192.0.2.10`, the camera’s for `192.0.2.20`, and
choose an unused local port. The command prints the listening address to
stderr, waits once, then exits. It does not change the camera’s destination.

```console
$ pyezvizapi-alarm-receiver --bind 192.0.2.10 --port 7200 --peer 192.0.2.20 --timeout 60
```

The command writes only JSON metadata to stdout: source IP, byte count and
stop reason. Exit status 0 means a matching TCP connection was observed (even
an empty one), 1 means no matching connection arrived in time, and 2 means
invalid arguments or a socket error. With no arguments it listens on loopback
at an OS-assigned port for 30 seconds. It never prints or saves the payload.

For private protocol analysis, the Python API also provides the stream prefix
in memory:

```python
from pyezvizapi.streaming.local.alarm_receiver import LanAlarmReceiver

with LanAlarmReceiver(bind_host="192.0.2.10", port=7200, expected_peer="192.0.2.20") as rx:
    try:
        capture = rx.receive(timeout=60)
    except TimeoutError:
        print("No connection from the expected peer")
    else:
        print(len(capture.payload), capture.end_reason)
```

Each call observes **one connection**, not one event. It joins TCP reads until
end-of-stream (`eof`), connection reset (`reset`), the shared accept/read
deadline (`timeout`), or the byte cap (`limit`, even if the stream was exactly
that long). The default cap is 64 KiB; the maximum is 1 MiB. Call `receive`
again inside the same context to accept another connection.

Use a trusted LAN, not a publicly forwarded port. A LAN bind requires an
explicit peer IP; this is a source filter, **not authentication**. Treat the
bytes as private and untrusted. This listener sends no application response,
does not decode messages, and is not an SDK alarm subscription. Silence does
not rule out alarms.

**Air husky live trial:** the Python client sent the traced network write to
set a temporary destination on the Nokia T20. The exact 492-byte trial record
matched. Over 90 seconds the tablet accepted 16 TCP connections from the
Husky and relayed their bounded prefixes to the Python receiver over ADB.
No application acknowledgment was sent. Clearing the destination reproduced
all 492 original bytes. The public setter also passed a live no-write check
on the restored setting.

The 16 observed prefixes had three layouts: 267 bytes (5), 391 bytes (1)
and 515 bytes (10). In each, two little-endian section lengths accounted
for the entire prefix. Use `husky_upload_section_sizes(capture.payload)` from
`pyezvizapi.streaming.local.alarm_receiver` to recognize just these layouts;
it returns the two sizes or `None`. This does **not** authenticate a sender,
identify a motion event, or establish the expected acknowledgment. Repeated
uploads may be retries. The raw captures contained identifiers and were not
retained or used as test fixtures.

A second 90-second trial checked the [alarm-server-mqtt parser’s marker-relative
offset](https://github.com/steelbrain/alarm-server-mqtt/blob/f78e7bccf3c910180d65dc91cfbfcd018ec3a78d/src/parser.ts#L7-L14)
against the independently known Air husky serial. All ten uploads (four
267-byte, six 515-byte) contained `EZVIZ` at byte 12 of the second section
and the exact nine-byte serial at byte 44, counting from the section's length
field. The 391-byte layout did not recur in this trial.

Use `husky_upload_matches_serial(capture.payload, expected_serial)` from
the same module to check this field without returning or logging the identifier.
It returns `False` for unsupported layouts (including 391 bytes) and mismatches.
A match is a comparison of self-reported data, **not** proof of who sent it or
why. Tests use synthetic data only.

**Recognizing motion without the cloud:** call
`husky_channel_one_motion_records(capture.payload)` from the same module.
It returns `1` or `3` for the two verified channel-1 motion signatures, and
`None` for unrecognized data (including the unverified 391-byte layout).
Do not interpret `None` as “no motion” or sum the counts as distinct incidents.

The private reference window contained two channel-1 “Motion Detection Alarm”
entries in the Husky’s unified message list (subtype 2401, alarm type 10002).
Using `ext.alarmStartTime` as Unix milliseconds, the first LAN receipt followed
each event start by 3.52 and 3.01 seconds respectively. Each burst contained
the same five complete uploads: short, long, long, long, short. All uploads
of each size were byte-identical, even across the two distinct cloud events.

Replaying each distinct upload separately on loopback to the vendor’s passive
listener produced one or three `COMM_ALARM_V30` callbacks, respectively:
`dwAlarmType=3` (motion), `byChannel[0]=1`. The Python recognizer matches the
paired 24-byte and 100-byte records, starting at offsets 11 of the first section
and 132 of the second. It requires the entire known record signature rather
than treating an isolated type byte as motion. It does not require the vendor
SDK, query the cloud, distinguish retries, or decode an event ID, timestamp,
or motion-end flag.

### Reboot the whole camera

With the LAN client above, call `client.reboot_camera(confirm=True)` deliberately.
This is the authenticated HikSDK management action, not a factory reset or a
per-channel action. Expect streams and recording to be interrupted. The client
checks the serial in the login reply and sends at most one reboot request.
`True` means **acknowledged**, not that the camera has finished restarting.
If the connection drops before the reply, the outcome is unknown: check
reachability or the camera's uptime before considering another reboot.

Evidence: the vendor's `NET_DVR_RebootDVR` emitted a body-less simple command
(no operation-specific payload) on an authenticated loopback simulator.
The native SDK accepted status 1 and failed on rejection. In a live LC1C test
(build 240524), the Python method sent one request and received an acknowledgment.
Relative to that request, ping and TCP port 8000 were both unreachable at 2.2 s.
Port 8000 briefly answered at 42.3 s, but a later probe failed; an open port alone
was not a reliable readiness check. Both ping and port 8000 answered at 108.5 s,
and an authenticated device-config read matched the original serial at 109.3 s.
These timings describe one restart, not a required wait. There is no automatic
cloud fallback. The existing, separate cloud API is `EzvizClient.reboot_camera(serial)`.

### Current imaging settings and picture adjustments

On the default camera configuration, `client.camera_param_config()` reads the basic CCD structure (SDK command 1067). In addition to the four picture levels and day/night values, the result exposes `exposure_mode`, `white_balance_mode`, `mirror_mode` (native integers), and `power_line_frequency_hz` (50 or 60). These are current settings, not the allowed options from `ipc_front_parameter_ability()`. Shorter structures return `None` for fields they do not contain. Unknown raw modes are preserved; an unknown frequency code has no Hz mapping.

```python
image = client.camera_param_config()
print(image.exposure_mode, image.white_balance_mode, image.power_line_frequency_hz, image.mirror_mode)
```

Read `configured_exposure_time_us` together with `exposure_mode`. In manual
mode it is the configured exposure time; in automatic mode it is the maximum,
not the exposure of the last frame. The retained LC1C configuration reported
automatic mode and 10,000 µs (10 ms). Missing or partial fields return `None`.

The imaging record also exposes `manual_white_balance_red_gain` and
`manual_white_balance_blue_gain`. These are stored manual color settings, not
the gains applied by automatic white balance. Both were zero in the retained
LC1C record; the camera advertised automatic and locked modes, not manual.

For image gain, read `gain_level` and `user_gain_level` from
`client.camera_param_config()`. The retained LC1C record reported 100 and 0,
respectively, under automatic exposure. These are stored native settings, not
instantaneous sensor gain or measurements in dB. Missing fields return `None`.

For image noise reduction, read `digital_noise_reduction_mode` and
`digital_noise_reduction_level` on the same configuration. The retained LC1C
record reported normal mode (1) and level 50. The separate
`digital_noise_spatial_level` and `digital_noise_temporal_level` fields are
stored expert settings, not active strengths in normal mode. Missing fields
return `None`. Levels are native values, not percentages or writable bounds;
the generic SDK header's normal-mode range of 0–15 does not fit this device.
A separate authenticated port-8000 capability read on this LC1C advertised
modes 0 (off), 1 (normal), and 2 (expert), with 0–100 for each of the normal,
spatial and temporal levels. No defaults were reported. A configuration read
in the same check returned normal mode at 50. Use `client.set_camera_normal_dnr_level(level)` to adjust the strength only
while normal mode is already active. It checks the advertised range, leaves
both expert settings untouched and verifies the complete record. A live Python
round trip changed 50 to 51 and restored all 152 original bytes. This verified
storage of the setting, not its visual effect or expert-mode writes.

For a deliberate picture adjustment, use `client.set_camera_video_effects(brightness=50, contrast=50, sharpness=40, saturation=45)` (each an integer from 0 to 100). Unlike four separate setters, this matches the four-field LAN video-effect update modeled by the SDK. It reads a fresh 152-byte default-camera configuration, edits only the four named bytes, issues at most one write, and checks the complete configuration readback. It skips an unchanged record and rejects an unfamiliar starting layout or invalid target value. It does not change hue, night-mode scheduling, or the security floodlight. Prefer the existing single-field method when changing just one level.

Evidence for this build: the basic CCD GET succeeded on the LC1C; the four-field write shape was cross-checked against Android’s `EZRNLanDevModule.apiGetVideoConfigWithHandle` and `apiSetVideoConfigWithHandle`. The latter reads the current struct, edits the four fields and calls the save helper once. Vendor-header `offsetof` checks put brightness, contrast, sharpness and saturation at bytes 4–7 respectively on the 152-byte record. Live Python check on this LC1C: the grouped setter changed brightness and contrast together from 50 to 51. A separate GET matched the expected 152-byte record exactly (sharpness and saturation stayed at 50, and hue was untouched). Restoring both levels to 50 reproduced all 152 original bytes. This LC1C advertises only automatic exposure, not manual exposure.
For white balance, `client.set_camera_white_balance_locked(True)` locks the
current balance; `False` selects AWB1. The setter requires advertised modes
1 and 3 and refuses to replace another mode such as manual. It does not set
red/blue gain. A live Python-client round trip on the LC1C changed only the
white-balance mode byte and restored all 152 original configuration bytes. For anti-flicker, use
`client.set_camera_power_line_frequency(50)` or `(60)`. It requires the device
to advertise the requested mode and verifies the full CCD record; the value
returned by `power_line_frequency_hz` is a setting, not a measurement.

The LC1C advertised both frequencies. A live vendor SDK write from 50 to 60 Hz
matched the target across all 152 bytes. The first restore timed out; a fresh
session found 60 Hz still selected, restored 50 Hz and verified the full
target built from the fresh record. On an ambiguous write, read the current
setting before retrying. A separate live Python setter trial also changed
50 → 60 Hz (confirmed in a fresh session). The command port temporarily
stopped answering during restoration. After a Python restore attempt raised
an error, a fresh native read found 50 Hz already selected, so no native
write was sent; a Python read independently confirmed 50 Hz. This verifies
both stored frequencies, not an uninterrupted round trip or a byte-for-byte
comparison with the pre-frequency baseline.

For scheduled day/night **imaging**, call
`client.set_camera_day_night_schedule(begin=(7, 12, 13), end=(19, 24, 25))`.
This selects timed mode (3). The endpoints are camera-local 24-hour times;
equal endpoints are ambiguous and rejected. The method requires the camera
to advertise timed mode. It preserves both thresholds, the reserved schedule
byte, and the rest of the CCD record. Like the Android
`apiSetDayNightConfigWithHandle` editor it sends the full record, not a separate
request for each time. To leave timed mode while retaining the saved times,
use `client.set_camera_day_night_mode(2)` for automatic imaging.

**Live native SDK check (channel 1):** the LC1C accepted the example interval
with both thresholds unchanged (0 and 4); all 152 readback bytes matched.
The original automatic configuration, including both stored 00:00:00 times,
was restored and matched byte for byte. The Python schedule setter was also exercised live with the same interval: a separate GET matched the expected 152 bytes, and restoring the original mode and stored times matched the entire pretrial record. This confirms storage, not which
physical transition occurs at either endpoint. It is unrelated to the floodlight.

SDK callers can distinguish capability from selection with `client.ipc_front_parameter_ability().timed_day_night_supported` and `client.camera_param_config().timed_day_night_active`. Both can be `None` when the respective data is absent or unrecognized. Neither reports the present optical state.

### Additional verified port-8000 imaging writes

Each setter below checks the camera's advertised options or range, reads the
full CCD record, changes one field, and verifies the entire readback. Where an
active mode is required, the setter refuses to switch modes implicitly.

| Control | Python method | Live LC1C trial (then restored) |
| --- | --- | --- |
| DNR mode | `set_camera_dnr_mode(value)` | Normal (1) → expert (2); both strengths preserved. Off (0) was advertised but not exercised. |
| Expert spatial and temporal strength | `set_camera_dnr_spatial_level(value)`, `set_camera_dnr_temporal_level(value)` | Each 50 → 51 independently, only in expert mode. |
| Auto day/night switch thresholds | `set_camera_day_to_night_threshold(value)`, `set_camera_night_to_day_threshold(value)` | 0 → 1 and 4 → 5, respectively, in auto mode. |
| Auto day/night filter time | `set_camera_day_night_filter_time(value)` | 3 → 4 native units (advertised 0–120). |
| WDR strength | `set_camera_wdr_level(value)` | Level 1 changed 50 → 51 with WDR already enabled. Not a WDR mode or contrast change. |
| Image gain | `set_camera_gain_level(value)` | 100 → 99 under auto exposure. This is configured gain, not a sensor measurement. |

The pure-Python client verified every successful trial against the expected
152 bytes. After the batch all 152 original bytes matched. This tests storage,
not the optical effect. The config also exposes `max_gain_db`,
`auto_aperture_level`, and `custom_shutter_setting` as read-only fields.

**Backlight compensation:** With WDR on, even native HCNetSDK acknowledged
region 1 but left mode 0 unchanged. With WDR verified off, the Python LAN
write from 0 to 1 (upper region) matched all 152 expected bytes. Restoring
mode 0 and switching WDR back on restored the entire original record.
`set_camera_backlight_mode(value)` requires WDR already off and an advertised
standard region (0–5); it never disables WDR for the caller. Only the 0 ↔ 1
transition was tested live. This is an exposure control, not the floodlight.

**Limits on this firmware:** Hue read as 50 but had no advertised
range; brightness and saturation ranges are not substitutes. WDR contrast
also had no advertised range.

### Automatic exposure ceiling

`client.camera_param_config().automatic_exposure_ceiling_us` reads the stored
maximum in automatic mode and returns `None` in other or unknown modes.
`client.set_camera_automatic_exposure_ceiling_us(20_000)` sets that maximum,
not a fixed shutter speed. The setter requires automatic mode to be active
and advertised, and both old and new ceilings to correspond to advertised
fixed presets. It does not change the custom shutter field or use its range.

The LC1C advertised codes 4–14. Hikvision documents the
[ExposureSet indices](https://open.hikvision.com/hardware/XMLs/IPC_FRONT_PARAMETER.html)
and the [corresponding microsecond values](https://open.hikvision.com/hardware/XMLs/IPC_FRONT_PARAMETER_V20.html).
The Python LAN client changed code 6's 10,000 µs ceiling to code 5's 20,000 µs
and verified the full returned record. Restoring 10,000 µs reproduced all
152 original bytes. This verifies the stored limit, not per-frame exposure;
only this pair of presets was tested live.

### Camera name and timestamp overlays

These methods use the default channel's legacy picture record (SDK GET 1002,
SET 1003). Name visibility and timestamp visibility are independent. To show
the name already stored on the camera or move the timestamp:

```python
name_was_visible = client.camera_name_visible()
original_position = client.timestamp_position()  # (x, y), not video pixels
client.set_camera_name_visible(True)
client.set_timestamp_position(32, 448)
# Restore the two original values.
client.set_timestamp_position(*original_position)
client.set_camera_name_visible(name_was_visible)
```

Coordinates use the SDK's 704 × 576 space regardless of stream resolution.
On the LC1C, enabling the name and moving the timestamp from (0, 544) to
(32, 448) were verified **both** by independent configuration reads and by
comparing snapshots. The setters do not rename the camera, change the date
format, or change timestamp visibility. Each live trial restored the complete
1,968-byte wire record. Other coordinates were not exercised on this model.

#### Position the name, choose the clock format, or show the weekday

| Setting | Getter → result | Setter |
| --- | --- | --- |
| Stored camera-name origin | `camera_name_position()` → `(x, y)` | `set_camera_name_position(x, y)` |
| Timestamp clock | `timestamp_hour_format()` → `12` or `24` | `set_timestamp_hour_format(hours)` |
| Weekday in timestamp | `weekday_visible()` → `bool` | `set_weekday_visible(visible)` |

Moving the name requires advertised channel-name support; it does not enable
the name or move the timestamp. Coordinates are in
the same 704 × 576 space as the timestamp, not pixels in a snapshot. The clock
setter accepts integer hours, not the raw wire code. It checks that both the
current and requested formats are in the camera's `OSDHourType` options.
The weekday setter requires weekday support and never turns on a hidden
timestamp. All three setters skip unchanged settings and, after a write,
verify the entire legacy picture record rather than just the changed field.

```python
ability = client.video_pic_ability()
print(client.camera_name_position(), client.weekday_visible())
print(client.timestamp_hour_format(), ability.osd_hour_type_option_list)
if "12Hour" in ability.osd_hour_type_option_list:
    client.set_timestamp_hour_format(12)
```

**LC1C build 240524:** The name position changed from `(608, 32)` to
`(416, 64)`; weekday display changed from off to on. Independent reads matched
the expected records, and restoration reproduced all 1,968 original bytes,
including the initially hidden name. The camera reported only `24Hour`:
setting 24 was a no-op and setting 12 was refused. Switching between formats
is covered by offline tests for cameras advertising both, not a live LC1C claim.
These trials verify **stored settings**. The available RTSP snapshots repeated
the same timestamp, so they could not verify that either change was rendered.

### Stored motion-detection grid

`client.motion_detection_config()` reads the default channel's packed picture
record once. `selected_cells` contains zero-based **(row, column)** pairs in
the SDK's 64-row, 96-column storage grid, not pixel or percentage coordinates.
The result also preserves the raw `sensitivity_code`, `handle_motion_code` and
`display_motion_code`. These fields do not indicate a current motion event or
the camera-wide Defence state.

The native V30 converter reads 12 bytes per row from offset `0x260`, least
significant bit first, followed by the three codes at `0x560–0x562`.
Sixteen asymmetric synthetic records matched the vendor decoder cell for cell.
On the LC1C, independent Python and native SDK reads matched all 6,144 cells:
396 selected (rows 0–17, columns 0–21), sensitivity 4, handle 1, display 0.
The ability reply supplied no usable grid granularity. The selected rectangle
does **not** prove the editable bounds or how it maps onto the image. No detection
settings were changed on the LC1C.

#### How the Android editor differs from the LAN record

In Android 7.6.9.1104, `AlarmAreaSelectView` takes the editor dimensions from
the area response, falling back to 22 columns by 18 rows if either is zero.
It divides the preview into equal rectangles: row zero is at the top, column
zero at the left. A drag can fill intervening cells on a row, not just the
cells directly touched. These are preview coordinates, not a calibration of
the sensor or of a rotated or mirrored stream.

For the ordinary (non-Hikvision-doorbell) branch,
`AlarmMotionDetectAreaInfo.encodeAreaToData` serializes a partial selection
as one big-endian 32-bit word per row, column zero in the least significant
bit, then Base64-encodes the bytes. **A valid empty selection and a full
selection both encode as all in-bounds cells selected.** A cleared editor
is not an instruction to disable detection. For example, selecting only
columns 0 and 8 on the first row yields cloud bytes `00 00 01 01`; the same
indices in LAN storage begin `01 01 00 00` in a 12-byte row. Do not copy
a cloud payload into the picture record.

The area presenter's typed save calls the remote form endpoint
`PUT /v3/devices/{deviceSerial}/{channelNo}/detectAreaInfo`; its untyped
save calls the legacy cloud endpoint `/api/device/configMotionDetectArea`.
Neither is a LAN write. The LC1C's full rectangular selection cannot show
whether an asymmetric region in this editor maps to exactly the same indices
in the camera. The LC1C did not expose the area editor in the app.

**Husky (CS-CV310-A0-1B2WFR):** On this model the editor was available.
Starting with all 396 cells selected, a channel-1 LAN picture write cleared
only row 5, column 13 (zero-based). Independent cloud and LAN reads agreed:
395 selected, with exactly that cell missing. The full LAN record differed
from baseline by that one bit. After reopening the editor, tapping the
missing cell and saving changed the app status from **Partial area** to
**All area**. The cloud and LAN both returned all 396 cells again, and all
1,968 bytes of the LAN picture record matched the original. This verifies
the stored mapping for that cell on this Husky, not the physical detection
response, the LC1C's editable bounds, or a universal grid size.

For a camera independently known to expose this 18-row, 22-column editor:

```python
client.set_motion_detection_cell(5, 13, False, editor_shape=(18, 22))
client.set_motion_detection_cell(5, 13, True, editor_shape=(18, 22))
```

The setter uses authenticated LAN port 8000, not the cloud, and is not gated
on a model name. Supply the camera's actual editor dimensions, not the bounds
of currently selected cells. The exact 1,968-byte layout and a nonempty mask
entirely inside the verified editor are required. A no-op sends no write;
clearing the last cell is refused. A write changes one bit, reads back the
full picture configuration, and raises on any mismatch. Avoid simultaneous
edits: this is a read/modify/write, not a device-side atomic operation.
Both public setter calls above were separately tested on Air husky: cloud
and LAN counts went 396 → 395 → 396, and the entire original record was
restored. No other model's write or physical detection response is implied.

To replace a whole zone in one LAN write, pass the **complete** desired set.
For example, to exclude two cells without changing the rest of the zone:

```python
current = client.motion_detection_config().selected_cells
client.set_motion_detection_area(current - {(1, 7), (1, 8)}, editor_shape=(18, 22))
```

Cells omitted from the set are deselected. The same layout and editor limits
apply as for the single-cell setter. An empty set is rejected, an unchanged
set sends no write, and a changed set is verified against the full picture
record. Do not use a stale selection or edit from two clients at once.

On Air husky a single replacement excluded (1, 7), (1, 8), (5, 13), and
(17, 21). LAN and cloud reads independently returned those exact four cells
missing (392 selected). Restoring all 396 cells restored all 1,968 bytes;
the trial verified storage, not motion-trigger behavior.

### Positive motion sensitivity and timestamp date format

On Air husky, `video_pic_ability().motion_sensitivity_range` reported (0, 5).
`motion_detection_config().sensitivity_code` reads the native setting;
`set_motion_sensitivity(3)` sets a **positive native level**, not an Android
slider index. Both the current and requested levels must be advertised and
motion handling must already be enabled. The setter will not arm the camera,
enable disabled detection, or request zero.

`timestamp_date_format()` returns a numeric date pattern.
`set_timestamp_date_format("YYYY-MM-DD")` accepts the dashed or slashed
year-first, month-first, or day-first patterns only when the camera lists
the corresponding SDK option and also advertises its current format. It
does not change timestamp visibility, 12/24-hour format, or weekday display.

The public LAN setters were tested separately on Air husky: sensitivity
4 → 3 → 4, and DD-MM-YYYY → YYYY-MM-DD → DD-MM-YYYY. Each trial changed one
byte and restoration matched all 1,968 original bytes. This verified stored
settings, not the motion response or the appearance of the rendered date.

### Motion arming schedule

`client.motion_detection_schedule()` reads channel 1's stored local motion
arming schedule in one authenticated picture GET. Index it as
`schedule[day_index][slot_index]`; each slot exposes `start_hour`,
`start_minute`, `stop_hour`, and `stop_minute`. All seven native rows and
all eight slots per row are returned, without merging duplicates, dropping
zeroes, or converting an end hour of 24 to midnight on the same day.
It is neither the notification schedule nor the SD recording plan.

On Air husky all 56 slots contained 00:00–24:00. The public getter matched
a separate [native V30 motion structure](https://open.hikvision.com/hardware/structures/NET_DVR_MOTION_V30.html)
read byte for byte. Sixteen asymmetric offline records verified the packed
ordering at offset `0x578`. The [motion-specific SDK demo](https://github.com/YChangYong/hikvision-winx64SDK/blob/b52f0d83d1b42fac288da192a237f6c2ce2ee359/src/ClientDemo/JDialogMotionDetect.java#L564)
labels the rows Monday through Sunday and uses that selector's zero-based
index unchanged for both reads and writes.

To write one same-day interval, or clear a stored slot without shifting its neighbors:

```python
from pyezvizapi.streaming.local.hcnetsdk.motion import EzvizLanMotionTimeSlot

client.set_motion_detection_interval(0, 0, EzvizLanMotionTimeSlot(8, 15, 17, 45))
client.set_motion_detection_interval(0, 1, None)  # Zero Monday’s second slot in place.
```

Monday is 0, Sunday is 6, and slots are 0–7. The setter requires eight
advertised intervals per day and preserves every other slot. It accepts
24:00 only as an end time. Passing a time slot can populate a previously
zeroed entry; passing `None` writes four zero bytes. An already-matching
entry sends no write. Creating or clearing a slot requires another nonempty
same-day interval and recognizable siblings, so the change can be undone.
Editing overnight intervals is refused. Other
intervals may still cover the same time.
Do not edit from two clients concurrently: this is a full-record write.

On Air husky, Monday's first slot changed from 00:00–24:00 to 08:15–17:45;
native SDK readback agreed on all 56 slots. The public setter restored the
original slot and all 1,968 bytes matched. This tested storage, not alarm
behavior at the interval boundaries.

In a separate test, Wednesday’s fourth slot went from 00:00–24:00 to
00:00–00:00 (cleared), then to 08:15–17:45 (created), then back to its
original value. Independent native SDK reads agreed on all 56 entries
after each change. The following slot did not move, and all 1,968 original
bytes matched after restoration. The [vendor motion editor](https://github.com/xiaocaovc/hkvs/blob/569c57b03adf5723ccc1df0de6c96858062d23e1/ClientDemo/DlgRemoteMotionDetect.cpp#L1280-L1365)
accepts equal endpoints and the [SDK structure](https://open.hikvision.com/hardware/structures/NET_DVR_SCHEDTIME.html)
has no separate enabled flag. Here “clear” describes the stored entry:
this trial did not establish what the alarm engine does at midnight or
when a whole day is zero. The getter retains the four zeroes.

### Microphone noise filter (read-only)

`client.audio_input_noise_filter()` returns the configured filter flag on
channel 1, not a measurement of audio quality. On this LC1C it returned
`False`. Attempting to enable only the filter failed full-record verification
in Python. Native SDK command 3202 also acknowledged the change, but three
reads over the next three seconds returned the original eight bytes (filter
off; microphone volume 75). No audio was recorded. There is no filter setter
in the public API on this evidence.

## Port 9010: EZVIZ direct-local SDK

These are SDK frame operations, not HTTP endpoints or plaintext XML sent to the port. The frame command selects the handler; an XML `OperationCode` is a device credential, **not** that selector. Never publish it with a capture.

| Request | Reply / limits | Evidence |
| --- | --- | --- |
| Basic information, `0x3003`: XML `Request` containing `OperationCode` | Android looks for `Response` and `Result`. Model, firmware and channel count (`DevType`, `FirmwareVersion`, `ChanSum`) match the firmware response fields. Live: using CAS-provisioned device credentials, direct request 0x3003 received reply 0x3004 with header status 0. The 416-byte frame had a 352-byte body and a matching trailer digest. The body contained plaintext Response XML with Result 0, matching serial, LC1C model and firmware build 240524. No cloud relay carried the basic-info query. | Client, firmware and live |
| Preview, `0x2011`: channel, operation code and receiver information | `0x2012`; the SDK reads the returned `Session` for stream setup. | SDK and matching preview registration |
| Stream setup, `0x3105`: `Session`, `Rate`, `Mode` on the stream socket | `0x3106` setup reply; media is separate from the command reply. | SDK and matching stream registration |
| Session control, `0x2013`: the existing stop helper supplies the operation code and its own accepted preview session | `0x2014`; the stop helper checks `Result=0`. The SDK also recognizes this command pair in a pre-start flow; the ID alone does not mean stop. | SDK and firmware; no new stop test on LC1C |
| Playback family | Playback registrations are present. No LC1C footage or successful playback reply was established; the tested unit has no SD card. | Firmware only for this model |
| Generic direct switch | Android's builder has a `Switch` element with `Channel`, `Enable`, `Type` attributes, but this operation was **not** found in the three recovered LC1C registration lists. No LC1C success reply. | Client syntax only; not an SDK feature for this model |

The 9010 tables recovered for basic info, preview and playback contained 1, 3 and 9 rows, respectively. That is not a count of distinct, tested commands. The 8000 service is a different dispatcher; these tables cannot exclude a feature there. On neither port is there a verified route to the persistent manual floodlight state. Cloud switch 303 and the timed alarm should not be presented as interchangeable LAN controls.

### Read identity without opening a preview

With an existing device-matched CAS credential and trusted LAN endpoint, the
getter opens one command connection. It needs neither a media key nor a stream
port and does not send a cloud request:

```python
from pyezvizapi.streaming.local.basic_info import query_basic_info

info = query_basic_info(credentials.endpoint, credentials.device_info)
print(info.model, info.firmware_version)
```

If starting from a signed-in cloud client instead, obtain `credentials` with
`get_local_sdk_stream_credentials_from_client(client, serial, fetch_media_key=False,
register_p2p_session=False)` from `pyezvizapi.streaming.local.session`.
That provisioning step uses the cloud; the query itself does not. The getter
checks the response opcode, sequence, result, checksum and expected serial.
The trailer is a framing checksum, not proof of sender authenticity. Use a
trusted endpoint. `channel_summary` preserves the reported `ChanSum` text;
the LC1C returned `"0"` despite having a working camera.

The same reply can supply `device_name` (the name on the device, not necessarily
the cloud alias), `alarm_io_summary`, and `audio_channel_summary`. Missing or
blank tags yield `None`. The matching-model firmware's basic-info serializer
writes literal zeroes for `ChanSum`, `AlarmIOSum`, and `AudioChannel`: these
are raw reports, not a capability test, an armed-state read, or a microphone
status. No additional command or permission is required to parse them.

### Defence: a CAS write is not a port-9010 getter/setter

In Android 7.6.9.1104, `CASClient_DevDefence` calls
`CreateChangeDefenceStatusReq`, sends operation **0x300f** via
`SendTransferDataToCAS`, then calls `ParseChangeDefenceStatusRsp`. Unlike
`CASClient_QueryBasicInfo`, this routine has no direct-to-device send branch.
The inner operation agrees with [the Python CAS client](../pyezvizapi/cloud/cas.py);
the outer CAS verification envelope goes to the cloud service over TLS.

The matching-model firmware contains a `ChangeDefenceStatusReq` diagnostic.
Its resource mapping includes `Video/EventSubscription/DefenceStatus` for
0x300f, but also maps that number to an outlet power operation in a different
context. This is a resource translation table, not a list of handlers exposed
by the port-9010 listener. Device-side support for a relayed write therefore
does not establish direct LAN dispatch.

The change-response parser reads `Response/Result`, not the persisted armed
state. The basic-info reply's `AlarmIOSum` describes alarm I/O counts, not
whether defence is armed; cloud `STATUS.globalStatus` is an aggregate, not
a local readback. No authenticated local defence read or direct write has
been verified on this LC1C. Do not report a cloud fallback as a LAN operation.

**Air husky (CS-CV310-A0-1B2WFR), paired cloud/LAN test:** A
device-specific cloud Defence change (not a group-mode change) took the
app’s `STATUS.globalStatus` from 1 to 0 and back to 1, each confirmed by
a fresh cloud read. Two stable authenticated port-8000 picture reads in
the disarmed state matched the entire armed 1,968-byte record, including
motion handling, sensitivity, zone and arming schedule. The separate
`ezviz_access_config().device_status` was 1 throughout; the SDK defines it
as **online status**, not Defence. The original armed state and picture
record were restored. This rules out these candidate getters on the tested
Husky, not all possible LAN commands. No LAN Defence setter is exposed
without an independent current-state read.

**Where the Android display gets its value:** In 7.4.1.0421, the IPC branch of
`DetectionAlertActivity.isDefenceEnable()` reads the device status model's
`isDefenceOn()`. The player accessor `PlayDataInfo.getDeviceGlobalStatus()`
also reads that model and returns zero if the model is absent. Neither accessor
sends a camera request. In both the 7.4.1 bytecode and the 7.6.9.1104 status
model, integer values 0 and 32 mean off for this display. A cached off value
(or the player's zero default) is not proof of a successful local read.

The 7.4.1.0421 player's explicit refresh is remote too:
`PlayDataInfo.refreshDeviceStatus` calls `DeviceRepository.getDeviceInfo`
by serial via `asyncRemote`. The remote source executes the Retrofit GET
`v3/userdevices/v1/resources/{deviceSerial}` with the `filter` query.
The callback replaces the player's device model with the result. The
corresponding method on `DeviceLocalDataSource` queries the app database
by serial; “local” here is not a socket to the camera.

In the inspected 7.6.9.1104 Android CAS interface, `queryBindBossMAC` queries
an auto-defence *binding*, not the armed state. `ST_DEV_BASIC_INFO` contains
alarm input/output counts but no armed-state field. Neither supplies the
missing independent port-9010 readback.

Two further vendor-client checks distinguish client support from firmware
reachability:

- The Windows EZVIZ Studio plugin `hplugin/netstream/libCASClient.dll`
  (SHA-256 `8976e1e7886134825b5be4e84bbfe38c16ff57b20b134bab88daaa9df221555e`)
  contains the diagnostic “ChangeDefenceStatus not supported by Send to device
  directly” and a separate CAS-transfer failure diagnostic for the same request.
  This corroborates the Android relay path; it is not a rejection captured
  from the LC1C.
- The Android CAS export `CASClient_GetDevStatusInfo` looks like a possible
  getter by name, but in the inspected library its entire implementation
  logs a failure and returns `-1`. It performs no device query and does not
  populate an armed-state result. This observation is specific to that build.

**Firmware-side cross-check:** Following the references to the actual
`ChangeDefenceStatusReq` parser (not just searching its name) leads to
an alarm request dispatcher. The same dispatcher references the distinct
`GetDefenceScheduleReq` parser. The initialization code installs the
dispatcher as a callback in an extension named `alarm`, version `V2.0.0`.
This identifies a device-side consumer, not its network ingress. It is not
one of the three direct-local basic-info/preview/playback registration lists
described above. No link from the authenticated 9010 listener to this
extension has been established.

Do not substitute the schedule reader for a current-state getter. The
schedule diagnostics describe enablement and per-day begin/end times.
The firmware separately names platform-facing alarm-defence status reporting
and set parsing; those names do not identify a direct-LAN request/reply.

**Listener-side check:** The ordinary client registrar (identified by the
`ezdev_sdk_client_extend_register` and `client_extend_register malloc err`
diagnostics) stores command rows and a callback for each registered group.
The three direct call sites in this image correspond to basic info, preview
and playback; the latter two supply distinct client-route callbacks. The
underlying registration routine has a single direct branch from that wrapper.
The readers of this registry compare the incoming ID to individual command
rows. With no matching ID they return a negative result; they do not themselves
forward the message to the platform's `alarm` extension. These are internal
return values, not observed wire responses. This accounts for the ordinary
registration path without excluding other entry points or proving a live
rejection. The cloud-facing change handler and an authenticated LAN setter
remain separate claims.

## Provenance

[Matching-model vendor firmware](https://usdownload.ezvizlife.com/device/CS-LC1C-A0-1F2WPFRL/2.0/CS-LC1C-A0-1F2WPFRL.dav): extracted `ezapp` SHA-256 `38c32670da9b30f5adb129ec9a1da870aeed5df86a24143fc1b3634017d8c8c2`. Build date matches; the installed camera binary was not hashed. The Android `libezstreamclient.so` used for the 9010 request/response cross-check had SHA-256 `9e05e2929a585e7165a0b0e3dabd2b43dcf2afa3b95b07a10dc0a1ebe585e0a5`.
