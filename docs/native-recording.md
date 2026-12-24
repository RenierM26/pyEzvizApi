# Save a confirmed native recording offline

Use this experimental Linux worker if a trusted receiver has **already saved
and confirmed** a set of H.264 or HEVC video parts with optional AAC audio. It can
check the parts without a key, verify conversion in memory, or write a private
MP4. The worker selects the video codec for each recording. No camera model
or per-camera codec setting is required.

If you have a motion event and an authorized LAN feed instead, use
[local motion clips](motion-clips.md). That recorder saves video only.
The motion callback and default [self-hosted server](selfhosted.md) do not
produce this set. The separately opted-in [native receiver](native-upload.md)
can create the closed handoff. To join reception, verification and private
MP4 retention automatically, use the [native motion recorder](native-motion.md).

## Check a recording before saving it

Install the SDK's `streaming` extra (PyAV 19) for conversion. Use Linux with
memfd and `/proc`. PyAV's FFmpeg libraries must support the clip's codecs;
conversion does not launch a system FFmpeg executable. Inspection alone
requires neither PyAV nor FFmpeg.

Run the synchronous worker **after the set is closed**, outside the receiver's
event loop. Use trusted parent directories and a resource-limited process.
Keep the configured recording-time media key private. Do not put it on a
command line or assume the label code still applies after a password change.

```python
from pathlib import Path

from pyezvizapi.streaming.native_recording import (
    inspect_native_recording,
    record_native_clip,
)


def process_event(closed_set: Path, media_key: bytes, output: Path | None = None):
    # No credential or player is needed for this first check.
    counts = inspect_native_recording(closed_set)
    # Only a non-None output requests a decrypted file on disk.
    checked = record_native_clip(closed_set, media_key=media_key, destination=output)
    return counts, checked
```

Both calls return `NativeRecordingInfo`. Inspection counts timestamps; it does
not decode pictures. Its `verified_video_codec` and `verified_size` are `None`
and `mp4_bytes` is zero. Successful conversion reports the verified codec
(`"h264"` or `"hevc"`), dimensions and byte count, even without a destination.
`video_span_seconds` is the first-to-last picture timestamp difference,
not the playback duration.

- For AAC, `verified_audio_sample_rate` (Hz) and `verified_audio_channels`
  are set only after playback verification. Inspection alone leaves both
  fields at `None`. `audio_offset_seconds` measures the first audio timestamp
  relative to the first picture. `audio_gaps_seconds` reports excess intervals
  beyond one sample at the recording's actual rate. No gaps are filled.
- For video-only clips, `audio_blocks` is zero, `audio_gaps_seconds` is empty
  and the offset and both verified audio fields are `None`. Use
  `info.audio_offset_seconds is not None` before doing arithmetic on it.
  Zero offset means the tracks start together, not that audio is absent.

The worker rechecks the input during conversion. It copies compressed tracks
without re-encoding and places the MP4 index at the front. Before publishing,
it compares video codecs, decoded pixels, dimensions, keyframes and every
decoded sample of each audio channel.
The worker decodes the source once, copies packets in timestamp order without
queuing the entire set, then independently decodes the resulting MP4.
Every source access unit comes from complete, length-delimited PES packets;
untimed video continuations remain attached to their original timed unit.
The generic program-stream reader supplies codec parameters, not source
packet admission. A packet cannot silently disappear during stream copy.
Relative video timing must match exactly; audio timing may round by at most
one sample, relative to the same first picture.

## Private output and errors

Leave `destination` unset to discard the MP4 after verification. Conversion
uses memory, including an anonymous seekable file; protect swap and crash
dumps. To retain **decrypted** media, specify a new `.mp4` name in a separate
`0700` directory owned by the worker. The filesystem must support hard links
and directory sync. Publication links a fully written private file without
replacing any existing name. No retention or automatic deletion is applied.

On `PyEzvizError`, check the format and handoff first. A failure does not
identify a bad password. Do not retry with other devices' keys. If publication
reports an I/O error, check for the target before retrying: a directory sync
can fail after the name becomes visible. The owner manages crash cleanup.

## Receiver handoff

The receiver, not this worker, must authenticate the source, match the camera
reports and close the set. Checksums protect against accidental changes; they
do not authenticate a manifest supplied by an arbitrary sender. Do not move
or change the set while it is being read.

Both `inspect_native_recording()` and `record_native_clip()` accept the
keywords `max_part_bytes` (default **4 MiB**, maximum 16 MiB) and
`max_set_bytes` (default **64 MiB**, maximum 80 MiB). Use the same positive
integers as the receiver. These are local limits, never read
from the manifest. For example, `inspect_native_recording(closed_set,
max_set_bytes=16 * 1024**2)` enforces the former 16 MiB limit.
The MP4 must be smaller than the validated program stream plus 2 MiB of
container overhead. Allow additional memory for working copies and decoding.

- A private directory (`0700`) contains only `manifest.json` (up to 32 KiB)
  and the listed files. All are regular, owner-only files (`0600`, one link).
- The manifest has `schema: 1`, `status: "matched-objects"`,
  `layout: "inline-imkh"`, `complete_clip: false`, `tick_delta_ms: 1000`,
  `span_ms` and an ordered `objects` array. A matched set does **not** promise
  full event coverage.
- Each object has `file`, `size`, lowercase `sha256`, `report: true` and
  `offset_ms`. Use 2–20 consecutive `part-NNNNNNNNNNNN.bin` names (12 decimal
  digits), each within the configured part limit and together within the total including all
  inline headers. Offsets start at zero.
  The second offset is 1–5 whole seconds; subsequent steps are five seconds.
  The span ends 0–4 whole seconds after the last offset. A zero final span
  represents one inclusive time label, not empty media. These labels do not
  set the playback clock or prove decoded duration.
- Each part has the same parsed 40-byte IMKH media description followed by
  complete length-delimited MPEG program-stream packets. The supported profile
  is H.264 (AVC) or HEVC 4:2:0 with optional AAC-LC. Each part needs a timed
  picture. The set begins with a program-stream pack; later parts may
  begin on a complete supported audio or video PES packet boundary. No prefix
  scanning, byte skipping or packet repair is performed. The first picture of
  the **set** must be a keyframe. Each timestamped video PES starts a new
  picture, including any repeated parameter sets. Untimed continuations
  stay with that picture even when interleaved with audio.
- Use the codec declared by the inline header (H.264 code 1 or 256, HEVC
  code 5). Each part must have the same header fields, including the original
  codec code. Video entries in program stream maps, when present, must agree.
  The recorder supports Annex B with a clear one-byte H.264 or two-byte HEVC
  NAL header. H.264 must supply an in-band sequence parameter set in its first
  picture. PyAV must recognize the declared tracks and confirm the video
  codec. It is not enough to rename an input or change its header.
- For AAC (IMKH code 0x2001), each part must contain timed audio. Each
  audio packet carries one AAC-LC block of 1,024 samples with a seven-byte
  ADTS header. All blocks must agree on one or two channels and one of the
  13 standard rates: 7,350, 8,000, 11,025, 12,000, 16,000, 22,050, 24,000,
  32,000, 44,100, 48,000, 64,000, 88,200 or 96,000 Hz. ADTS supplies
  missing rate or channel hints, never overrides nonzero ones. The 3,200
  timestamp limit per track still applies (about 68 s at 48 kHz).
- For video only, the IMKH audio code, channels, bit depth, sample rate
  and bitrate must all be zero, with no audio declared in the program
  map or carried in audio packets. The worker never invents silence,
  drops a declared audio track or treats an unsupported codec as muted.
- The worker copies H.264 to an `avc1` MP4 track and normally uses `hvc1` for
  HEVC. When a new or changed HEVC parameter set (VPS, SPS or PPS) appears,
  it uses `hev1` to retain those headers with the pictures that need them.
  Players limited to `hvc1` may not support these files. The decoded output
  must still match the source, and resolution changes within a clip still fail.
  A later clip can use a different codec or resolution on the same connection.
  The worker does not try other codecs after a failure or transcode video.
- Track timestamps must increase within 101 seconds, up to 3,200 points per
  track and 40,000 packet records. No wraparound or reordering is supported.
- Dimensions come from the recording, not the model. Portrait, panoramic,
  square and landscape clips use the same rules. If the program stream
  omits a dimension, parse the first complete video picture without decoding
  image planes. It must supply a usable size consistent with any known axis.
  PyAV can emit the picture and then a separate access unit delimiter (AUD)
  on parser flush. Only one exact trailing H.264 or base-layer HEVC AUD is
  allowed as that second packet, not another picture or extra parameters.
  This affects only the size check: decoding and MP4 copy still receive
  the original complete unit. See [first-picture diagnostics](native-upload.md#locating-a-conversion-rejection).
  Never skip pictures, guess a default size or reuse a previous clip's size.
  The MP4 must report its own dimensions and pass the full comparison.
- A clip has one fixed decoded size. Apply the same resource limits in either
  orientation: at most 16,777,216 visible pixels per picture and 8,192 on
  either edge. The supported 4:2:0 picture has positive even dimensions.
  The decoder has a separate pixel ceiling allowing for padding. These are
  allocation limits, not a list of supported camera resolutions.
- Count actual width × height for every frame, separately for source and MP4.
  The base budget is 6,635,520,000 pixels (3,200 full-HD frames). If the
  probed or recovered size matches the decoded pictures, allow up to 900
  frames when the base would allow fewer, subject to an absolute ceiling of
  7,464,960,000 pixels. For example, 3840 × 2160, 2160 × 3840 and
  5120 × 1620 each allow 900 frames; 4000 × 3000 allows 622.
  Exceeding a limit rejects the whole recording, not just the excess frames.
  This does not extend the [upload window](native-motion.md) or tickets.

## Evidence and camera compatibility

A separate attended C1C experiment obtained five confirmed parts without a
running RTSP feed. The original offline comparison decoded 323 full-HD
pictures and 293 mono AAC frames. The 320 ms audio gap inside part two was
also present in the source timestamps. The packaged worker's inspection
matched those counts. Its end-to-end tests use generated media, including
five parts and a timing gap, not private footage. Inclusive first/last-label
regressions include a one-second second offset and a zero final label span.
A later attended run independently obtained five newly confirmed uploads,
but playback of that new set was not verified; see the [receiver evidence](native-upload.md#evidence-and-limits).

The 4K and PES-boundary extensions have generated-media regressions. A retained
H80x set contains six exactly confirmed objects, 449 video pictures and 467
mono AAC frames over a 29.88-second first-to-last video timestamp span. The
initial generic program-stream conversion omitted three complete video units
and failed strict reference-frame decoding. The packet-preserving reader
verified every source and output frame, pixel, sample, timestamp and keyframe
position at 3840 × 2160, without re-encoding or changing crypto. The 68 ms
audio offset was preserved. This is offline playback of that receiver-confirmed
set, not a fresh trial or proof of automatic person-triggered recording.

A separate four-part H80x set exposed a short audio edit: AAC starts 31 ms
after video. A flat MP4 could trim the last decoded block to 528 instead of
1,024 samples. For a positive offset shorter than one AAC block (64 ms at 16 kHz),
the worker writes a fragmented MP4 with a delayed initialization header and
explicit AAC-LC configuration. It copies the compressed audio without the
validated ADTS wrappers. Other offsets retain the ordinary fast-start layout.
No timestamps are shifted to hide the offset, and verification still requires
every decoded sample. Offline replay verified all 298 4K HEVC frames and 311
AAC blocks, a 19.8-second first-to-last video timestamp span and the original
31 ms offset. Independent FFmpeg decoding also passed.

The original picture rejection is preserved separately. A later picture-only
run accepted a real JPEG with HTTP 200 and captured its matching named receipt.
The [person-picture handler](selfhosted.md#person-detection) verifies that sealed
pair offline and later delivered a confirmed JPEG on hardware. See the
[combined test and replay limits](native-motion.md#h80x-exchange-and-replay-checks).
A remuxed candidate remains unverified when either track fails; the worker
never drops a failing track or repairs missing references to publish it.

**Air Husky:** the earlier [H.264 LAN recording](motion-clips.md#evidence)
and [alarm JPEG tests](selfhosted.md#original-alarm-picture-air-husky-hardware-test)
do not establish native recording support. For a new device, check the
confirmed input's actual codec and framing before conversion. Native H.264
conversion is covered by generated recordings, not a hardware capture.
Tests include repeated parameter sets, short probes, partial video packets,
different audio offsets and gaps, and two simulated cameras swapping codecs
between clips. Generated tests also cover all 13 AAC-LC rates in mono and
stereo, right-channel-only corruption and video-only clips for both codecs.
This is not evidence that a particular camera uses those formats.

No camera connection, cloud account, RTSP stream or plan lookup is needed
to convert existing parts. This is not an upload listener, a subscription
test, an unattended capture service or a physical listening test. See
[media paths](media.md) for other sources.
