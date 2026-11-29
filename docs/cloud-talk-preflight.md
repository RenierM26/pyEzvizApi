# Private offline Cloud Talk preflight

`pyezvizapi.streaming.cloud._tts_preflight.inspect_tts_preflight` inspects a
**supplied pagelist snapshot**, an exact serial and an explicit positive integer
channel. It performs no requests, probes, login, key parsing, crypto, audio
imports, connection, START or fallback. It is not a public client method.

This is a small diagnostic step toward the [release target](cloud-talk-release.md),
not the release target itself. The report always has
`live_release_status == "unqualified"` and `connection_authorized is False`.
No raw input, including a claimed success code or token, can make it ready.

## What the report means

- `inventory_metadata`: the supplied envelope reports success (`200` or
  `"200"`). That is a shape observation, **not authenticated acquisition**.
  Missing, invalid and unsuccessful envelopes are distinct; their rows are
  not used. No account-error code is guessed to mean a particular login fix.
- `device_metadata`: exactly one `deviceInfos` row matches the supplied serial,
  case-sensitively. Duplicate rows are ambiguous even if byte-for-byte equal.
- `channel_metadata`: exactly one `resourceInfos` row matches that serial and
  canonical `localIndex` (integer or decimal string). Its nonempty `resourceId`
  must occur only once across the supplied resources. Missing channels are
  not replaced by the first channel, a neighboring channel or a model default.
  Malformed indexes on the selected device are invalid, not silently ignored.
  Channel zero is outside this helper's positive Talk selector contract.
- `observed_online`: the selected device's `status`, using `DeviceState.online`
  semantics: `1`/`"1"` is true, `2`/`"2"` is false, everything else is unknown
  (`None`), including booleans, floats and zero. This is not a reachability
  check. Offline/unknown observations remain visible separately from the
  advertised route; even an offline device can have route metadata.
- `ordinary_tls_advertised`: the shared `ordinary_tts_tls_capability` parser
  reads device `supportExt`, as a dictionary or JSON string. Canonical mode
  lists containing `3` return true; valid explicit lists excluding it return
  false; absent, malformed or ambiguous values return unknown. This means
  **ordinary TLS mode advertisement**, not general Talk support. No model
  whitelist, public key, listening port, other TLS mode or codec label can
  substitute for it. `capability_metadata` separately explains missing,
  invalid or ambiguous evidence. JSON duplicate members (including escaped
  aliases and nested duplicates) are rejected. Conflicting `964` and
  `support_tls_media` aliases are ambiguous; equal mode sets are consistent.
- `endpoint_metadata`: only the selected device's `TTS` dictionary entry is
  inspected. It needs a vendor hostname and valid `tlsPort`, validated by the
  existing ordinary relay rules. An embedded contradictory `deviceSerial` is
  ambiguous. Ordinary ports, backup IPs, neighboring relays and LAN metadata
  are not replacements.
- `route_availability`: `advertised_candidate` only combines unique selection,
  explicit mode 3 and valid TLS endpoint metadata. `not_advertised` requires
  unique selection and a valid mode list explicitly excluding mode 3;
  otherwise it is `unknown`. These are **snapshot metadata observations**,
  not connection availability or transport security tests.

The device flag cannot establish per-channel Talk support:
`channel_talk_support` always remains `not_established`. This helper does not
understand QoS, legacy V2 or LAN capability selection and never chooses them.
It does not assert that the supplied snapshot is complete or current. A
previously decoded dictionary cannot reveal duplicate JSON members already
lost upstream; the original `supportExt` JSON string retains that evidence.

## All live gates remain open

Authentication, freshness, key binding, verified transport, peer authentication,
media protection, negotiation, codec, duplex and cleanup are always `unverified`.
Optional audio dependencies are `not_checked`; this helper does not import
PyAV just to inspect inventory. Key and codec blobs are not interpreted.
Successful inventory shape and device online status cannot close these gates.
Neither can a successful offline test suite.

The frozen, slotted report contains only fixed enums, fixed gate strings and
booleans/unknowns. It retains no input dictionary, serial, channel identifier,
resource ID, host, URL, token, key, model, firmware or response text. Its repr
and dataclass serialization are safe to inspect. Invalid selector exceptions
use a fixed message without echoing the input. The function never mutates the
snapshot. It assumes ordinary in-memory JSON-compatible data, not executable
custom mapping implementations.

## Synthetic example (no network)

```python
from pyezvizapi.streaming.cloud._tts_preflight import inspect_tts_preflight

snapshot = {
    "meta": {"code": 200},
    "deviceInfos": [
        {"deviceSerial": "SYNTHETIC", "status": 1, "supportExt": '{"964":"3"}'}
    ],
    "resourceInfos": [
        {"deviceSerial": "SYNTHETIC", "localIndex": 1, "resourceId": "synthetic-video"}
    ],
    "TTS": {"SYNTHETIC": {"domain": "synthetic.ezvizlife.com", "tlsPort": 443}},
}
report = inspect_tts_preflight(snapshot, serial="SYNTHETIC", channel=1)
assert report.route_availability == "advertised_candidate"
assert report.channel_talk_support == "not_established"
assert report.live_release_status == "unqualified"
assert report.connection_authorized is False
```

The report is intentionally not a transport receipt and supplies no endpoint
or credential. Do not turn its candidate field into a call authorization.
Fresh authenticated metadata, an explicitly negotiated channel/profile,
protected hops and the attended hardware/failure matrix remain prerequisites
for any future supported API. Raw snapshots cannot supply those guarantees.
