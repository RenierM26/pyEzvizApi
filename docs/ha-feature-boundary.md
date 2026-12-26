# Reusable device controls for application consumers

These public modules have no Home Assistant dependency:

- `pyezvizapi.devices.audio`: chime (`alarm_volume_getter`, `alarm_volume_max`,
  `set_alarm_volume`), alarm voice (`alarm_voice_volume_getter`,
  `set_alarm_voice_volume`) and microphone (`microphone_volume_getter`,
  `set_microphone_volume`) rules. Setters take `(client, serial, value, camera_data)`.
  Call them with the latest reported device snapshot, serialized with refreshes
  and other commands. They are synchronous; async consumers must use a worker.
- `pyezvizapi.devices.controls`: `SupportExtView`, feature readers, intelligent-app
  helpers, linked-tracking commands and `set_port_security_ports(client, serial,
  ports, enable)`. The latter fetches fresh port configuration, preserves reported
  fields and changes only requested port enable flags. Cached fallback and empty
  payload synthesis retain the prior HA behavior when the server returns no usable
  configuration. Transport errors propagate rather than becoming successful writes.
- `pyezvizapi.devices.images`: `select_alarm_image` for
  [alarm records](image-decryption.md#selecting-an-alarm-image),
  `process_image_bytes` for legacy positional selection, `extract_jpeg_segments` and
  `split_composite_image`. Only [stacked JPEGs](image-decryption.md#stacked-jpeg-snapshots)
  need PyTurboJPEG and its native library. Processing is synchronous/CPU-bound.
  It does not fetch URLs, cache credentials or own entities.

Audio keeps app-backed capability/range rules: DBScreen chime is 0–7, other chime
sliders 0–100; voice writes accept 10–100 and a reported zero remains readable.
Microphone writes now retain **all** reported sibling fields, including unknown
vendor extensions, and never invent a missing speaker-volume setting. Missing
microphone configuration and non-finite writes raise `PyEzvizError` before I/O.
This is an intentional correction to HA's former two-field/default-100 payload.

Legacy image helpers retain no-password passthrough, concatenated JPEG selection, vertically
stacked lens splitting and undecodable-image passthrough. The SDK loads the
codec on first split, not during import. Keep this work off the event loop.

Applications continue to own executor selection, lifecycle, command serialization,
refresh/caching policy, entity IDs, config flows, translations and persistence.
The helpers do not perform live validation or imply new model discovery support.

## Focused modules and compatibility

`devices.controls` remains a compatibility facade: its public names re-export
identical objects from `devices.capabilities`, `devices.metadata`, `devices.ports`,
`devices.tracking` and `devices.lens`. New code can import those modules directly.
Audio imports only capabilities, rather than the complete compatibility facade.

Normalized port reads and field-preserving port writes share one internal payload
traversal. Their projection and search-order policies remain distinct: normalized
reads prioritize recognized wrapper keys, while lossless writes retain insertion
order and extension fields. Both propagate enclosing boolean enable hints. Write
objects remain detached from input/cache; malformed raw lists stop that branch.

Audio operations decode the optional configuration once, then apply dedicated
chime, voice or microphone policy. The legacy microphone reader still accepts
coercible numeric strings/booleans; this refactor does not tighten that contract.
The legacy control `coerce_int` adapter retains NaN/infinity exceptions rather
than silently adopting the shared helper's more tolerant numeric behavior.

Aligned splits preserve JPEG coefficients without re-encoding. Other splits
use views into a single decoded buffer. Decode errors fall back to the original
bytes; encoding failures propagate without returning partial results. The JPEG
marker parser is independent of the codec.

Traversal also retains visited decoded containers for the duration of the walk.
This corrects an existing edge case where Python reused an already-freed JSON
object's ID and a later valid sibling was skipped as a false cycle. Established
projection, ordering and enable-hint policies are unchanged.
