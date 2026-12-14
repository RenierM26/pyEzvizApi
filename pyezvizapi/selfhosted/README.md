# selfhosted

Server side of the device LBS (TCP 8666) and DAS (encrypted MQTT, TCP 8820)
link, mirroring the client codec in [`push/longlink/`](../push/longlink/).
See [the self-hosted server guide](../../docs/selfhosted.md).

| Module | Responsibility |
| --- | --- |
| `codec.py` | Pure frame builders/parsers: full and fast authentication, DAS redirect, MQTT packets, device XML |
| `diagnostics.py` | [Offline camera route and payload inspection](../../docs/selfhosted.md#inspecting-camera-captures-offline), without values or device state |
| `server.py` | `SelfHostedServer`: asyncio listeners, per-device sessions, pushed switch state, commands |
