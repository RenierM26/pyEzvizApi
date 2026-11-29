# Cloud two-way Talk: experimental SDK foundation

This draft adds private building blocks, not a supported Cloud Talk API.
It does not change the existing LAN Talk path, CLI, or Home Assistant
behavior. There is no automatic route selection or fallback.

## What is implemented

- Ordinary cloud Talk: parse the selected device's advertised relay metadata
  and encode bounded control and audio records. The private control-only
  probe requires the device to advertise ordinary TLS Talk mode and a TLS
  port. It verifies the relay certificate and hostname before requesting a
  separate Talk token, then attempts start and stop without opening an audio
  stream. Sending stop does not establish that the camera acknowledged it.
- QoS/BAV: private control and AAC/RTP framing, tested offline. No live
  transport or session negotiation is enabled.
- Legacy V2: private TCP control and TCP/UDP audio framing, exercised with
  synthetic data over loopback. Reachability probes are not peer
  authentication. No live legacy V2 path is enabled.

## What has been verified

The wire tests use synthetic fixtures. The ordinary control probe uses a
local TLS relay and a mocked account API. Legacy V2 tests exercise
bidirectional synthetic media and stop handling over loopback.

A separate Android diagnostic verified TLS 1.3 and the hostname on an
advertised relay, but the tested camera did not advertise ordinary TLS Talk
mode. No SDK Talk call was opened on that camera. A valid relay certificate
does not show that the camera supports Talk on that relay, or that the
working stock-app route protects audio in both directions.

Before exposing a cloud Talk API, verify authenticated startup, protected
media in both directions, the negotiated codec, and clean teardown on an
eligible camera. Do not treat a listening TLS port as capability or fall
back to unprotected transport.

## Offline regression tests

```sh
python -m pytest tests/streaming/test_tts*.py tests/streaming/test_bav_wire.py
```
