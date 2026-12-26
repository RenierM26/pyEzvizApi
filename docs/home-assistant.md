# Home Assistant consumers and current status

[Documentation index](README.md) · [Integration API contract](home-assistant-contract.md)

There are three distinct consumers. Installing this library does not install,
upgrade or migrate any of them.

| Consumer | Role | Current boundary |
| --- | --- | --- |
| HA core `ezviz` | Official cloud integration, with HA's own dependency pin | Validate the exact HA version/source before a dependency bump; not covered by the custom integration's import snapshot |
| `RenierM26/ha-ezviz` / `ezviz_cloud` | Separate custom cloud integration | The pinned test fixture predates the channel-99 migration in the released integration |
| Repository `ezviz_native` example | Isolated native media validation integration | Development/test example, not a released cloud replacement or upstream HA feature |

For integrations adding optional local motion, see the [LAN alarm consumer API](ha-lan-alarm.md).

For an entry-owned self-hosted receiver and local video input, see the
[motion recording worker example](motion-clips.md#home-assistant-consumer).

## Custom cloud integration qualification

The [0.4.2 release](https://github.com/RenierM26/ha-ezviz/tree/0.4.2/custom_components/ezviz_cloud)
already enables channel-99 and persists token updates. Its manifest allows
`pyezvizapi>=2.8.0`; its [test profile](https://github.com/RenierM26/ha-ezviz/blob/0.4.2/requirements/sdk.txt)
pins 2.8.0. A version satisfying the manifest is not necessarily one tested
by that release. Recheck the audio-write contract when updating the test pin.

Raw callbacks are not filtered by the SDK's cache or [channel helpers](camera-channels.md).
In 0.4.2 a conflicting alarm can still change a camera's motion or last image.
Consumers must reject conflicting device IDs before routing the callback,
not just before updating a lens. This requires an integration change too.

### Older pinned test fixture

The [acceptance suite](../examples/ha_ezviz/README.md) pins unmodified `ha-ezviz`
commit `aa37ffa0349d26bcc7ba262c9ad90f50d904b4af`. It verifies 50 imported symbols,
actual cloud parsing/coordinator/camera setup, account setup/unload, motion-control
request construction, RTSP source/image delegation, error recovery and synthetic
push callback handoff against real HA 2026.12.3. Network/FFmpeg boundaries are
stubbed where stated. Those checks do not prove live RTSP playback or broker delivery.

**The older fixture cannot start push with the current library.** The
consumer reconstructs a legacy token and supplies neither `enable_channel99()`
migration nor the required durable `on_token_updated` callback. Real startup
rejects both missing prerequisites; retries alone cannot repair them. Polling
remains independent and the failure is contained.

Older consumers must persist the complete token, migrate explicitly, provide a
worker-safe durable save callback, and monitor fatal push-worker health. Do not
weaken library persistence requirements to make the old startup appear successful.
See [channel-99 migration](channel99.md) and the
[consumer finding](../examples/ha_ezviz/README.md#finding-push-migration-is-still-required).

## Import compatibility is not full runtime compatibility

Four [legacy paths](ha-compatibility.md) retain only symbols used by that pinned
consumer. Import success does not cover future consumers, every HA core version,
push lifecycle, native media support or live delivery. New code should use
canonical imports. Removed flat paths and historical pickle names intentionally break.

## Native validation and source-review proposals

Start with [native HA validation](ha-native-integration.md) for the isolated
example, and [the continuous owner API](native-ha-stream.md) for library-only use.
Its fixtures can exercise real HA ingestion while remaining offline.

The [consumer-runtime review bundle](consumer-runtime-review/README.md) and older
HA qualification pages retain pinned source patches and evidence. They are not
upstream-merged HA/Pion/relay features, supported installation instructions, or
proof that a running system has those patches. Use the
[historical evidence index](development-and-evidence.md#historical-plans-and-qualification-evidence) to
find these records without treating them as current product status.
