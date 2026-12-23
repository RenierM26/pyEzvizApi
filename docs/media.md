# Media paths and their requirements

[Documentation index](README.md)

Choose a path by the output you need. A descriptor, authenticated socket or
successful remux is not evidence of HA/browser playback or audible audio.

| Goal | Path | Extra requirements / boundary |
| --- | --- | --- |
| Record video when the camera signals motion | [Local motion clips](motion-clips.md) | Authorized LAN feed and a self-hosted event; video only |
| Existing HA camera playback | Consumer's RTSP URL → HA stream/FFmpeg | Device RTSP support, correct credentials and reachable LAN endpoint; [HA status](home-assistant.md) |
| Save an image or bounded clip | CLI `save` or `EzvizClient.save_*` | Credentials/keys and source support; FFmpeg for remux, sometimes FFprobe; [saving guide](media-saving.md) |
| LAN-only SD-card recording download | `save clip --source local-playback` | Explicit IP, device password and UTC range; no account/cloud; [LAN SD downloads](lan-sd-playback.md) |
| Camera SD-card recording download | `save clip --source cloud-playback` | Explicit UTC range, MPEG-PS, byte/time budgets; [SD playback](cloud-sd-playback.md) |
| Automatically save camera-uploaded audio and video | [Native motion recorder](native-motion.md) | Linux, isolated LAN, private direct TLS, media key, PyAV and FFmpeg |
| Receive one bounded native recording set | [Native upload receiver](native-upload.md) | Linux, isolated LAN, explicit camera grant, direct TLS and private storage; no automatic enable or decode |
| Convert a closed, confirmed H.264 or HEVC set with optional AAC | [Offline native recorder](native-recording.md) | Linux, PyAV, FFmpeg, configured media key; no receiver or plan management |
| Catalog and resume a batch of SD downloads | `recordings list` / `recordings download` | Choose LAN or cloud-mediated routes explicitly; [catalog guide](recording-catalog.md) |
| Decode or split multi-image responses | `pyezvizapi.devices.images` | Pillow for image processing, not for basic decryption; [image formats and helpers](image-decryption.md) |
| Cloud replay download | `cloud_video_download` | Account recording access and ticket/replay metadata; [CLI](cli.md#cloud_videos) |
| Inspect VTM/local transports | `stream trace`, `dump`, `proxy`, local SDK commands | Specialist/debug workflow, source-specific credentials, finite limits; [stream CLI](stream-cli.md) |
| Continuous native MPEG-PS owner | `NativeMpegTsStream` | `pyezvizapi[streaming]` / PyAV 19.x and an explicit supported source/track selection; [API](native-ha-stream.md) |
| Native stream inside HA | Isolated `ezviz_native` validation example | Real HA/PyAV test environment and explicit configuration; not the cloud integration; [validation](ha-native-integration.md) |
| Inspect configured capabilities offline | `pyezvizapi-capabilities` | Explicit inventory/optional saved samples; does not acquire a stream; [capability schema](ha-streaming-plan.md) |
| Compare native player behavior | Developer playback/decoder tools | Separate platform-specific software; [specialist guides](development-and-evidence.md#development-media-and-protocol-guides), not runtime library dependencies |

## Install only the selected dependencies

See [optional dependencies](getting-started.md#optional-dependencies) for install
commands. PyAV-backed APIs and subprocess remuxing are separate: installing PyAV
does not install the FFmpeg or FFprobe executables. Check `ffmpeg -version` and
`ffprobe -version` if your selected route invokes them. The cloud/device client
does not require Home Assistant or media extras.

## Choose explicit bounds and keep original clocks

Prefer finite packet/byte/duration limits. Encrypted capture, mux, cleanup and
publication rules differ by source; read the [conformance/lifecycle reference](streaming.md)
before implementing retries. Missing audio metadata must not be replaced with
assumed cadence. Experimental shared/app-relative clocks require explicit input
evidence and are not general lip-sync corrections.

The `stream proxy` command creates a server; it is not an installation recipe for
production HA ingress. The native HA example uses HA's existing server with its
own admission/authentication boundary. Do not conflate these two topologies.

Protocol crypto is dictated by vendor compatibility. Its
[documented limitations](codeql-triage.md) are not removed by decoding successfully.
