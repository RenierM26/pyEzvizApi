# selfhosted

Server side of the device LBS (TCP 8666) and DAS (encrypted MQTT, TCP 8820)
link, mirroring the client codec in [`push/longlink/`](../push/longlink/).
See [the self-hosted server guide](../../docs/selfhosted.md).

| Module | Responsibility |
| --- | --- |
| `codec.py` | Pure frame builders/parsers: full and fast authentication, DAS redirect, MQTT packets, device XML |
| `diagnostics.py` | [Offline camera route and payload inspection](../../docs/selfhosted.md#inspecting-camera-captures-offline), without values or device state |
| `native_hub.py` | `NativeRecordingHub`: [shared ports, per-camera recording and lifetime](../../docs/native-motion.md#continuous-multi-camera-service) |
| `server.py` | `SelfHostedServer`: public methods, listeners, handshakes and message dispatch |
| `_events.py` | Normalize passive camera observations independently of media permissions |
| `_pictures.py` | One-use motion picture replies, multipart validation, decryption and alarm correlation |
| `_picture_http.py` | [Optional picture listener](../../docs/selfhosted.md#receiving-original-alarm-pictures) configuration and bounded HTTP/1.1 requests |
| `_policy.py` | [Device categories and explicit per-device command grants](../../docs/selfhosted.md#per-device-capabilities), separate from observed features |
| `_commands.py` | Request/reply topics, wire versions, reply decoders and per-device switch routing |
| `_session.py` | Per-device command queue, active connection, pending reply and deadline |
| `_state.py` | Merge reports, track picture freshness and expose immutable `DeviceState` snapshots |
| `_settings.py` | Encode setting requests and validate replies, reports and plans |

A command binds its expected reply topic and decoder before sending. Only a
matching reply on the current connection can complete it. Reports follow a
separate path: a repeated picture report can refresh the evidence for a write
without changing the snapshot or notifying subscribers. Diagnostic topics do
not register commands or expand a profile's permissions.
