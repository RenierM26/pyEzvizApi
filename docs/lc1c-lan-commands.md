# LC1C LAN commands: requests, replies and evidence

[Documentation index](README.md) · [Device switches](device-switches.md) · [Issue #6](https://github.com/RenierM26/pyEzvizApi/issues/6)

Scope: LC1C, model CS-LC1C-A0-1F2WPFRL, firmware V5.3.4 build 240524. **Live** means a previous authenticated read on that camera. **Traced** means the matching-model firmware or vendor client, not a captured successful transaction. This is not a complete list of every command on either port. A parser, a socket accepting a connection or a command listed in a multi-model SDK is not evidence that a particular camera implements it.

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

## Port 9010: EZVIZ direct-local SDK

These are SDK frame operations, not HTTP endpoints or plaintext XML sent to the port. The frame command selects the handler; an XML `OperationCode` is a device credential, **not** that selector. Never publish it with a capture.

| Request | Reply / limits | Evidence |
| --- | --- | --- |
| Basic information, `0x3003`: XML `Request` containing `OperationCode` | Android looks for `Response` and `Result`. Model, firmware and channel count (`DevType`, `FirmwareVersion`, `ChanSum`) match the firmware response fields. No successful LC1C frame pair is retained for this operation. | Client and firmware trace |
| Preview, `0x2011`: channel, operation code and receiver information | `0x2012`; the SDK reads the returned `Session` for stream setup. | SDK and matching preview registration |
| Stream setup, `0x3105`: `Session`, `Rate`, `Mode` on the stream socket | `0x3106` setup reply; media is separate from the command reply. | SDK and matching stream registration |
| Session control, `0x2013`: the existing stop helper supplies the operation code and its own accepted preview session | `0x2014`; the stop helper checks `Result=0`. The SDK also recognizes this command pair in a pre-start flow; the ID alone does not mean stop. | SDK and firmware; no new stop test on LC1C |
| Playback family | Playback registrations are present. No LC1C footage or successful playback reply was established; the tested unit has no SD card. | Firmware only for this model |
| Generic direct switch | Android's builder has a `Switch` element with `Channel`, `Enable`, `Type` attributes, but this operation was **not** found in the three recovered LC1C registration lists. No LC1C success reply. | Client syntax only; not an SDK feature for this model |

The 9010 tables recovered for basic info, preview and playback contained 1, 3 and 9 rows, respectively. That is not a count of distinct, tested commands. The 8000 service is a different dispatcher; these tables cannot exclude a feature there. On neither port is there a verified route to the persistent manual floodlight state. Cloud switch 303 and the timed alarm should not be presented as interchangeable LAN controls.

## Provenance

[Matching-model vendor firmware](https://usdownload.ezvizlife.com/device/CS-LC1C-A0-1F2WPFRL/2.0/CS-LC1C-A0-1F2WPFRL.dav): extracted `ezapp` SHA-256 `38c32670da9b30f5adb129ec9a1da870aeed5df86a24143fc1b3634017d8c8c2`. Build date matches; the installed camera binary was not hashed. The Android `libezstreamclient.so` used for the 9010 request/response cross-check had SHA-256 `9e05e2929a585e7165a0b0e3dabd2b43dcf2afa3b95b07a10dc0a1ebe585e0a5`.
