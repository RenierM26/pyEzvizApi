# Cloud image encryption and multi-image framing

`decrypt_image` accepts legacy `hikencodepicture` blocks and the observed
length-delimited `mutichhikpic` envelope. This is separate from JPEG framing:
EXIF thumbnails inside a JPEG are not additional cloud encryption records.

## Length-delimited envelope

The observed structure begins with 12 ASCII bytes `mutichhikpic` and two opaque
suffix bytes. Records start at offset 14. At each record start `p`:

| Relative offset | Width | Interpretation |
| --- | --- | --- |
| 0 | 4 | Opaque record metadata |
| 4 | 4 | Big-endian unsigned remaining-record length |
| 8 | 4 | Big-endian unsigned encrypted-block length |
| 12 | declared block length | Complete `hikencodepicture` block, including hash header |
| after block | bounded by record end | Opaque trailer |

The encrypted range is `[p + 12, p + 12 + encrypted_length)`. The next record
starts at `p + 8 + remaining_length`. Both bounds must fit the response and the
block must fit its record. The block must contain its encryption/hash header and
at least one aligned AES block. The parser requires the encryption magic at the
declared block start; it does not search ciphertext or trailers for more records.

The suffix, metadata and trailer bytes are not assigned version/count/ordinal/
zero-padding semantics from one observed sample. Trailer length is derived from
record extents, not hardcoded to six or eighteen bytes. Truncated/malformed later
records fail the entire image response rather than silently returning earlier
lenses. Password hashes and PKCS7 padding still must validate; there is no
padding-search recovery or ignored decryption failure.

## Compatibility and limits

Legacy bare/concatenated `hikencodepicture` blocks retain their existing behavior,
including arbitrary legacy preambles. The length-delimited path is selected only
by its recognized outer magic, before the old preamble trimming can discard it.
Existing unframed trailing-alignment handling is not used for framed records.
The SDK helper itself was unchanged between 2.2.0 and 2.3.0; the envelope bug was
exposed during current multi-lens qualification, not caused by an AES/Pillow
installation failure.

Offline fixtures create synthetic images, encryption and varied opaque framing.
They cover declared bounds, one/many records, variable trailers, malformed fields,
truncation, wrong keys/padding and encryption magic inside ciphertext/trailers.
No private images, hashes, keys, signed cloud URLs or authentication tokens are
stored in the fixtures. Live recovery of a particular installation remains
unverified until the corrected SDK is installed and its consumer cache is reset.

## App image variants and structured decoding

Import `pyezvizapi.devices.images` with the base SDK. Envelope parsing, AES,
`EzvizClient.download_alarm_image`, separate JPEGs and channel-indexed records
do not require a pixel decoder. Run CPU-bound work in a worker in async apps.

```python
from pyezvizapi import ImageKeyMode, ImageRecord
from pyezvizapi.devices.images import decode_image_records, process_image_bytes

# Use only credentials already known to the caller; the SDK does not persist
# history, try a default credential, rotate a key or mutate camera settings.
records: tuple[ImageRecord, ...] = decode_image_records(
    response_bytes, current_key, key_candidates=known_previous_keys
)
for record in records:
    consume(record.channel_id, record.image_data, record.detection_data)

# This positional API takes a one-based lens and a zero-based occurrence.
selected = process_image_bytes(
    response_bytes, current_key, 2, 2, image_index=0
)

# Only use this explicit mode when the upstream route declares a raw key.
records = decode_image_records(
    response_bytes, raw_16_byte_key_as_32_hex_characters, key_mode=ImageKeyMode.HEX
)
```

`decode_image_records` returns ordered, immutable records, retaining original
channel IDs and repeated images. It separates top-level JPEGs without splitting
EXIF thumbnails. Only JPEG-signatured payloads enter the JPEG scanner; recognized
PNGs are preserved, even if their compressed pixels contain JPEG marker bytes.
Observed cloud snapshots are JPEGs; PNG network responses are not established.
The cached app's `DecryptFileOpener.o` does locally encode one multi-image Glide
stream as PNG (`CompressFormat.PNG`, verified in smali), while its `BitmapUtils.d`
disk-cache path encodes JPEG. Decoder format preservation is not a claim that
the camera or cloud sends PNGs. Byte payloads are omitted from record reprs. A channel-indexed
envelope requires an exact channel and occurrence; missing values raise
`PyEzvizError`. An unspecified zero channel retains positional compatibility.
Unindexed raw images retain positional clamping; only JPEGs undergo heuristic
vertical composite cropping in `process_image_bytes`. Non-JPEG images remain
unchanged, without guessing lens splits, color conversion or transcoding.
Unlike the old helper, clear images are unpacked and
selected even when no password is configured. A single channel-indexed record is
not heuristically split into additional channels.

`record_header` and `trailer` retain encoded bytes without interpreting unknown
fields. `detection_data` retains the bounded decrypted footer payload: image bytes,
metadata bytes, BE uint32 image length, BE uint32 metadata length, then `$`.
Both lengths must account for the entire decoded record. This is preservation,
not a face/detection schema or overlay renderer. Versioned auxiliary TLVs remain
in `trailer`, distinct from the decrypted footer. Framing and decryption of all
records must succeed before any result is returned.

### Selecting an alarm image

Keep the original response and the **same alarm's** channel and extension
together. For example, given a normalized alarm with a real snapshot URL
and the corresponding camera serial:

```python
from pyezvizapi.devices.images import select_alarm_image

records = client.download_alarm_image_records(alarm["picUrl"], serial)
picture = select_alarm_image(records, alarm)
```

- The download returns an ordered tuple of `ImageRecord` objects, without
  resizing, flattening or caching. It supports the same key options as
  `download_alarm_image`. If you already have the original response body,
  use `decode_image_records(body, key, preserve_zero_channel=True)`. Do **not**
  decode the default byte downloader's flattened result to infer channels:
  the headers are already gone.
- `alarm["channel"]` must be explicit, including channel zero. Match tagged
  pictures by ID, not position. For a second picture on the **same** channel,
  pass `image_index=1`. A repeated ID does not imply another lens.
- For horizontal picture lists, `alarm["ext"]["customerInfo"]` may be a
  mapping or JSON object string with `image_layout: "horizontal"` and
  `jointChan` as a list or JSON array string. For example, `[2, 1]` puts
  channel 1 second. Require a unique ID for each picture, in agreement
  with any record tags. This is **not** a request to cut a wide JPEG.
- Some alarms (observed on an H9c) send `{"jointChan":"[2,1]"}` without
  `image_layout`. Accept this only when **every** record has a unique
  channel tag and the tags match the list exactly, in order. Here channel 2
  is the first picture. The list alone cannot identify untagged pictures.
- With no layout or order, a sole untagged image is returned intact for the alarm's
  channel. A missing channel or occurrence, ambiguous list or conflicting
  layout raises `PyEzvizError` rather than substituting another view.
  Keep the records for inspection; do not fall back to positional selection.

EZVIZ Android 7.6.9.1104 distinguishes a multi-picture message from
a horizontal one. Its message model checks for multiple `jointChan` entries;
the message view requires `image_layout: "horizontal"` to select a record
by list position. Preview loaders can stack or scale pictures **for display**.
A screenshot, lens count or advertised sensor resolution does not establish
where to cut the original response. The SDK leaves display scaling to the UI.

### Selecting a push alarm for multiple viewers

For a decoded MQTT or Channel-99 alarm, keep the push **source** separate
from the channel requested by the viewer. Given the original response body
for this event, decode once and reuse its records, not a selected JPEG:

```python
from pyezvizapi.devices.images import AlarmPicture, decode_alarm_records

picture = AlarmPicture.from_push(notification["ext"])
if picture is not None:
    records = decode_alarm_records(body, key)
    jpeg = picture.select(records, channel=2)
```

- Use the decoded extension, not the whole message. The immutable picture
  snapshots `channel_no` and `customerInfo`. Only if the latter is absent or
  null can a base64 JSON object in `media_url_alt2` supply it. With no source
  field or layout metadata the factory returns `None`.
- A single untagged JPEG is **only** for its explicit source. A source mismatch
  for that JPEG or a conflicting source for channel zero returns `None`.
  Tags or a validated horizontal order can identify other lenses. Pass
  `image_index=1` for a second occurrence on the same channel.
- The [selection rules](#selecting-an-alarm-image) above still apply.
  Invalid layouts or missing tagged views raise `PyEzvizError`. Never substitute
  another lens on either outcome. `decode_alarm_records` accepts the same
  `key_mode` and `key_candidates` options as `decode_image_records`.
- Equality covers only channel and layout, including the JSON types, not the
  camera, URL, event ID or time. Check all relevant event and request inputs
  before sharing work. Keep decoding and selection off an async event loop.

### Stacked JPEG snapshots

Only request a vertical crop when you know the top-to-bottom channel order
and the exact row counts **in the stored image**. For example, one untagged
1920×2160 JPEG could be 1440+720, 720+1440 or 1080+1080. For a confirmed
1440-row view of channel 2 over 720 rows of channel 1:

```python
picture = select_alarm_image(records, alarm, vertical_layout=[(2, 1440), (1, 720)])
```

For all views in that order, use
`split_composite_image(data, 2, row_heights=[1440, 720])`. Provide one
positive integer per view, covering the full height. Explicit splits reject
invalid boundaries and decode failures. The selector also rejects combining
a vertical layout with record tags, multiple pictures or a horizontal list.

Only splitting a **single JPEG containing vertically stacked views** needs a
codec. This includes `split_composite_image(data, parts)` and the stacked case
of `process_image_bytes`. A single lens, concatenated JPEGs and PNG passthrough
do not load it.

- Standalone: install `pyezvizapi[images]` (PyTurboJPEG 1.x and NumPy) **and**
  the native libjpeg-turbo runtime. On Debian/Ubuntu the library package is
  `libturbojpeg0`; on macOS use `brew install jpeg-turbo`. On Windows use the
  [official installer](https://github.com/libjpeg-turbo/libjpeg-turbo/releases)
  for the Python process architecture. The Python package is **PyTurboJPEG**,
  not the similarly named `turbojpeg` distribution.
- Check the runtime in the same environment with
  `python -c 'from turbojpeg import TurboJPEG; TurboJPEG()'`. A missing wrapper
  or native library raises `PyEzvizError` when a split is requested.
- Home Assistant Core 2026.12.3's official image and camera component already
  provide these dependencies. The SDK does not import Home Assistant. This
  change does not replace HA's own dependencies or change a consumer that
  splits images itself.

The splitter uses a single lossless crop operation when every lens starts on
a JPEG block-row boundary. For example, 4:2:0 uses 16-row groups, so a 1080-row
cut needs a full decode and quality-90 re-encode, not a rounded cut. Without explicit heights,
any remainder rows stay with the last lens. Crops omit source EXIF thumbnails.
Lossless refers to the compressed coefficients; colors at a new edge may
interpolate differently.
Do not rely on identical JPEG bytes or file sizes across SDK versions.

Only the legacy split without explicit heights passes undecodable snapshots
through as one original payload. A split exceeding 64 parts or 33,554,432 source
pixels, or requesting more lenses than rows, raises `PyEzvizError` before
allocating the crop buffers.

### Route-specific envelopes

The follow-up parsers are based on cached Android `com.ezviz` **7.4.1.0421**,
version code **1676**, APK SHA-256
`90d1007934e7878f44b3e1f94b65ccd2d0a29f967b23882cd54c9e5e815fd663`.
This is not a fresh app download or proof of every firmware's format. Control
flow was checked against smali where JADX produced inverted branches.

| Family | Prefix and records | Auxiliary extent |
| --- | --- | --- |
| `mutichhikpic` | Existing 14-byte prefix and 12-byte records above | Proven remaining-record length; unknown trailer bytes stay opaque |
| `hikpic` | 6-byte magic, BE u16 version, one opaque byte, BE u32 block length, payload (13-byte header) | Version 2 has u16 type + u32 length + auxiliary data |
| `hiklittlepic` | 12-byte magic + u16 version; records: u32 opaque group field, u16 channel, u32 block length, payload | Version 3 has a type/length auxiliary block |
| `mutichhiklit` family | App recognizes 12 bytes, consumes six opaque continuation bytes and u16 version; records: two opaque bytes, u16 channel, u32 opaque group field, u32 block length, payload | Each record has a type/length auxiliary block |

Channel interpretation follows the app's message-loader route: the first u16 of
`mutichhikpic` record metadata, the u16 at record offset 4 in `hiklittlepic`, and
the u16 at offset 2 in `mutichhiklit`. These are not universal meanings for every
opaque metadata field or a reinterpretation of the low-level legacy decrypt API.
The `mutichhikpic` suffix remains opaque (`version=None`). No six-byte trailer,
frame count, alternative magic continuation or group-length semantics are guessed.

Source anchors in the cached decompile: `DecryptFileOpener.o/p/j` and its smali
for dispatch, clear-data bypass, hex-key conversion and footer handling;
`AlertImageLoader.GetImageData` and its smali for message-loader channel maps and
the alternate prefix; `DeviceInfoEx.getCloudSafeModePasswd` for hash-selected
credential history. Tests use generated images and public synthetic test keys,
not captured images or app/account credentials.

### Key modes and compatibility

Text mode selects a supplied key by the embedded vendor double-MD5 hash, then
encodes UTF-8, truncates to 16 bytes and zero-pads to 16 bytes. This corrects a
character-versus-byte sizing mismatch for multibyte inputs; actual device support
for non-ASCII credentials is not established. Explicit known candidates may
match different records' historical keys. Wrong keys and malformed PKCS7 padding
remain errors, never a reason to return ciphertext.

Hex mode corresponds to app `encryptType == 2`: exactly one explicit 32-hex-digit
key representing 16 raw AES bytes. It skips the 48-byte record header without
treating it as a text-password checksum, and uses the same CBC IV and strict
padding. The SDK deliberately rejects shortened, odd-length and non-hex keys
instead of copying permissive app conversion behavior. A hex-looking text key
stays a text key unless the caller explicitly requests hex mode.

`download_alarm_image` accepts the same key-mode/candidate options and returns
flattened decoded image bytes. It fetches a current cloud key only for encrypted
text-mode data lacking supplied credentials. Clear records and opaque trailer
magic do not trigger key acquisition. `decrypt=False` preserves the original
response bytes. The existing `decrypt_image(data, password)` remains the narrow
legacy encrypted helper; use the structured/high-level APIs for new variants.

## Consumer failures

A cloud HTTP 200 body is not necessarily a usable JPEG. Consumers must not label
or cache ciphertext as `image/jpeg` after a decoder failure or missing key.
The HA companion fix rejects such responses, evicts encrypted cached content and
allows a subsequent request to recover. Reload updated integration code to make
it active; neither these SDK changes nor the tests perform a live HA reload.
