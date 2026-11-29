# Ordinary cloud Talk media: offline reference contracts

This is an offline reconstruction, not a supported Talk API or a successful
camera negotiation. It supplements [cloud-talk.md](cloud-talk.md). No network,
camera, microphone, app startup or media cryptography ran for this audit.

## Reference identities

Addresses below are ELF virtual addresses, not ASLR runtime addresses.

| Label | App / ABI | Library | GNU build ID |
| --- | --- | --- | --- |
| S32 | 7.4.1.0421 / ARMv7 | libezstreamclient.so | c22c1800f3de752c5240083b159b95334718ece8 |
| S64 | 7.6.9.1104 / ARM64 | libezstreamclient.so | 300ed56c35207ae5a7cdcfcf6a3fdeb16b252ee4 |
| A32 | 7.4.1.0421 / ARMv7 | libEZAudioSDK.so | d79444a5703286f767dd720dabc56b1e9d489baf |
| A64 | 7.6.9.1104 / ARM64 | libEZAudioSDK.so | 05f36876f066acc4edb393c1cf941eb42ebe13ba |

The relevant Java classes are `com.ez.stream.VoiceTalk`,
`com.ez.player.EZVoiceTalk`, and `com.mediaplayer.audio.AudioCodec`,
`AudioEngine`, `AudioRecoder`, `AudioCodecParam`. Both retained Java builds
agree on the ordinary codec-to-engine presets below.

Importantly, `AudioCodec` loads **EZAudioSDK**, not the similarly named
`libAudioEngine.so`. Disassembling the latter's similar classes alone would
not prove the Java call path.

## Negotiated enum to encoder/decoder configuration

Ordinary `VoiceTalk.start()` uses the successful stream start return value
as input to `getAudioCodecTypeParam()`. That method sets **both** recorder
and player codec, sample rate and bitrate. The constructor sets both channel
counts to 1 and both PCM bit-width enums to 2 (16-bit); the ordinary preset
method does not replace those channel counts.

These are **app-selected presets**, not independently negotiated rate/channel
fields and not a guarantee that every camera accepts them.

| Ordinary enum | AudioCodec engine enum | Rate Hz | Channels | Target bitrate | Encoded-unit duration verified here |
| --- | --- | --- | --- | --- | --- |
| 1, G.711 mu-law | 2 | 8000 | 1 | 64000 | 160 samples / 20 ms |
| 2, G.711 A-law | 1 | 8000 | 1 | 64000 | 160 samples / 20 ms |
| 7, AAC | 6 | 16000 | 1 | 32000 | 1024 samples / 64 ms |
| 19, Opus 8K | 9 | 8000 | 1 | 16000 | 160 samples / 20 ms |
| 20, Opus 16K | 9 | 16000 | 1 | 16000 | 320 samples / 20 ms |
| 21, Opus 48K | 9 | 48000 | 1 | 16000 | 960 samples / 20 ms |

Other Java presets exist: enum 0 selects engine 3 at 16 kHz / 16 kbps;
3 selects engine 7 at 16 kHz / 16 kbps; 4/5 select engine 5 at
16 kHz / 64 kbps; 6 selects engine 4 at 8 kHz / 16 kbps.
Their codec-unit durations and actual interoperability were not verified here.
Do not repair surprising presets by substituting textbook codec rates.

Unknown ordinary values fall into the Java mu-law default, including enum
values the native start parser can identify but this preset switch does not
handle. In particular, recognizing ordinary G.729 value 10 does **not**
establish a G.729 encoder selection in this Java path. Keep unknown values
opaque; do not copy that fallback into the SDK.

The separate `startV2()/getAudioCodecParam()` path consumes JSON
`encode/sample/tracks/bitrate/payload`. That is not evidence of ordinary
Talk JSON negotiation, nor is its `payload` the ordinary selector.

### Native evidence, independent of AudioRecord

- A32 JNI `AudioCodec_SetAudioParam` at `0x47084` retrieves named fields
  `nCodecType` (`0x470b2`), `nBitWidth` (`0x470ca`),
  `nSampleRate` (`0x470de`), `nChannel` (`0x470f2`),
  `nBitRate` (`0x47106`), and passes them to
  `AUDIOCOM_SetAudioParam` at `0x4718c`.
- A32 `CCodecG711::InitEncode` `0x4a500`, especially
  `0x4a562–0x4a596`, configures **8000 Hz, one channel, 64000 bitrate**
  and a **320-byte PCM input unit**. `HIK_G711ENC_Create`
  `0x68b9c–0x68bc8` explicitly rejects non-mono / non-8000 settings.
  `CCodecG711::EncodeAudioData` `0x4a640–0x4a66c` divides the PCM
  unit by two before encoding; `HIK_G711ENC_Encode`
  `0x68a80–0x68af0` dispatches to mu-law/A-law compression and returns
  that sample count as output bytes. Thus 320 PCM bytes become
  **160 G.711 bytes**, not 320. A64 corroborates the input size and
  bitrate at `0x64378–0x64394`; the constant pair loaded at
  `0x64370` is at `0x1b7a38` (8000, 1).
- A32 `CCodecAAC::InitEncode` `0x4b6e8` uses the codec settings'
  rate and bitrate, forces channel count 1 (`0x4b74e–0x4b760`),
  and takes its PCM unit size from `HIK_AACENC_GetInfoParam`
  `0x74d78`: **2048 bytes**. The encode wrapper divides this by two
  at `0x4b846`. A64 mirrors this at `0x65e14–0x65e58`, with
  `GetInfoParam` at `0xaf61c`. At the app's 16 kHz mono preset,
  1024 samples represent **64 ms**.
- A32 `CCodecOPUS::InitEncode` `0x4bf64` passes the codec rate
  and literal **20 ms** to `HIK_OPUSENC_GetInfoParam`
  (`0x4bfb6–0x4bfc4`), then configures **one channel** at
  `0x4bfde–0x4bfe8`. The size routine `0xce74c` accepts
  8000/16000/48000 Hz and 20/40 ms, computing
  `rate * duration_ms * 2 / 1000` PCM bytes. The wrapper selects 20,
  not every duration supported by that helper. A64 agrees:
  init `0x66ba8`, particularly `0x66c4c–0x66ca4`;
  size routine `0x1348a0`.

The durations above are codec content durations. They do not prove wall-clock
send spacing or one codec unit per TTS record. Java's recorder runs
preprocessing, then encoding, then emits only positive-length encoded output.
Native codec wrappers buffer input and can concatenate multiple completed
units into one callback. The recorder buffer lengths and its 1-ms sleep
are **not** wire-frame cadence evidence.

## Uplink payload and outer record

The recorder's `onRecordDataCallBack` invokes `VoiceTalk.sendVoiceData`.
It passes encoded output unchanged to `inputVoiceTalkData`, except for
explicit mute/button/tip behavior. Full-duplex uses selector `0x4100`;
half-duplex transitions can use `0x4200` and `0x4201`.
These are commands, **not RTP payload types**.

S32 `TTSCLN_InputAudioDataEx` `0x2a9886` admits only those three
selectors. `EZTTSClient::inputVoiceTalkData` `0x2932d0` forwards the
buffer and length without codec conversion.

S64 `CTalkClnSession::InputTalkAudioDataEx` `0x2261c0`:

- Plain application record: four big-endian u32 fields
  `(3, selector, 0, encoded_length)`, followed by an exact copy of
  encoded bytes. See `0x226208–0x226280` and `0x2262bc–0x2262d8`.
- Its separate ECDH-enabled branch chooses kind 7, transforms the encoded
  bytes through `TalkEncEcdhEncryData`, then uses the transformed length.
  This is a different body contract; do not feed it directly to a decoder.
- The serializer adds **no RTP, WAV, PCM or PS header** to the codec output.
  The third outer field is zero here, not an audio sample clock.

`SendAudioDataRountine` S64 `0x222114` drains already-framed queued
records. The TLS path passes the entire buffer and length to the selected
transport virtual writer at `0x2221f4–0x222204`. Empty queue sleeps
10 ms at `0x222210`; this is queue polling, not a 10-ms audio format.

### AAC is MPEG-4 AAC-LC ADTS after ordinary encoder construction

A32 `HIK_AAC_ENC_Open` `0x75500` sets MPEG ID=1 at
state+0x1b904, profile/object type=2 at state+0x1b908, and header
enable=1 at state+0x1b924 (`0x75536–0x75558`,
`0x75594–0x75596`).

`HIK_BS_WriteBitstream` `0x79994` checks header enable and calls
the local header writer at `0x794f8` via `0x79b3c/0x79b48`.
That writer emits 56 bits: sync 0xfff, ID, layer 0, protection_absent=1,
profile minus one, frequency index, channel configuration, frame length,
fullness 0x7ff and zero additional raw-data blocks.
That initial low-level state gives the mono 16-kHz header prefix
**ff f9 60**, but it is **not the completed ordinary encoder configuration**.
`HIK_AACENC_Create` immediately applies bitrate configuration through
`HIK_AAC_SetConfig`, which also sets MPEG ID=0, retains AAC-LC and enables
ADTS. The actual output prefix is **ff f1 60** (MPEG-4 AAC-LC), not MPEG-2:

- A32: create calls configuration at `0x7502c–0x7503e`;
  `HIK_AAC_SetConfig` writes zero to config+0 at `0x74e66–0x74e6e`;
  `HIK_AAC_ENC_SetConfig` copies it to state+0x1b904 at
  `0x75618–0x7561a`.
- A64: corresponding create call `0xaf720–0xaf740`, zero store
  `0xaf538`, and copy to state+0x1b918 at `0xaf830/0xaf850`.

The full native encode/decode test below observes MPEG ID **1 → 0**
during construction and parses actual ADTS frames. The earlier header-only
vectors correctly describe their injected initial state, not the finalized
encoder. Neither form is an RTP AAC AU-header payload.

G.711 output is the companded bytes. Opus is the output of
`HIK_OPUSENC_Encode` (A32 `0xce95c`, calling
`opus_encode_native` at `0xce99a`) without a TTS-added RTP header.
Actual Opus encode/decode and batching results appear below; arbitrary
concatenated Opus units are not a valid way to preserve all their samples.

## Downlink: a record is not always a callback

S64 `RecvAudioDataRountine` `0x22136c` parses the same 16-byte,
four-network-u32 outer header. In its TLS branch,
`0x221704–0x221738` decodes those words and
`0x221770–0x221780` bounds the body to **0x2c00 bytes** and selects
**kind 3** for audio. It reads the body through the transport reader
(`0x221784–0x22179c`).

The non-TLS branch admits kinds **3 or 7**
(`0x221aac–0x221ab4`). Kind 7 reaches ECDH decode only when the
session flag is enabled (`0x221c38–0x221490`). Decode failure drops
that frame. These branches are not equivalent: the TLS branch does not
route kind 7 through that ECDH branch. No live combination was tested.

After body receipt, the stored ordinary codec value selects delivery:

| Codec | Native behavior | Meaning for a receiver |
| --- | --- | --- |
| 19–21 | Queue each received/decrypted body with its length | Preserve record boundaries for Opus; never split into 320-byte chunks |
| All other values | Append body bytes to an accumulator | Outer-record boundaries are discarded; deliver only 320-byte chunks |

S64 codec split: `0x221810–0x221864` on the TLS path,
`0x221500–0x221614` after the non-TLS/decryption path.
S32 has the same split in `RecvAudioDataRountine` `0x2a20d8`.

Both callback workers implement the same policy:
S32 `DoAudioCallBackRountine` `0x2a2944`
(codec branch `0x2a29b4`, chunk threshold/copy
`0x2a2a24–0x2a2a66`, callback `0x2a2a94–0x2a2a9e`);
S64 `0x222454`
(codec branch `0x222500`, chunk threshold/copy
`0x222574–0x2225b4`, callback `0x2225c4–0x2225d8`).
Non-Opus tails shorter than 320 bytes remain buffered during normal
operation; these workers do not emit them just because a record ended.

Consequences:

- Two 160-byte G.711 bodies can become one 320-byte callback, representing
  **40 ms**, not 20 ms of PCM.
- AAC callbacks can split an ADTS frame or combine portions of adjacent
  frames. Use a streaming ADTS parser, not one decode call per callback.
- The 320-byte callback size is a delivery implementation detail, not a
  negotiated downlink codec frame size.
- Callback workers copy queued Opus lengths into a fixed stack buffer;
  do not reproduce unchecked native copying or use it to infer a safe
  maximum Opus packet size.

The callback bridge S32 `EZTTSClient::sTalkDataFunc` `0x293270`
and S64 `0x209910` reports stream data type **3**, unchanged bytes,
and auxiliary value -1. Java `EZVoiceTalk.onDataCallBack` routes
type 3 into `processRemoteVoiceData`; `VoiceTalk` feeds it into
`AudioEngine.inputData`. No native ordinary-Talk RTP depacketizer or
sample timestamps were found along this traced path. This does not
establish the contents of every possible device's encoded payload.

## Isolated native verification

Private evidence directory:
`.tmp/openclaw-spikes/ezviz-talk-cloud/` in the local workspace.

`compare_ordinary_media_native.py` executes only callback workers,
codec-size helpers and an AAC header helper. It uses synthetic session
memory and bytes with explicit libc/mutex/thread shims, stops the workers
at their first empty/insufficient-input sleep, and checks exact output
bytes. No native transport, crypto, app startup or codec processing runs.

Verified:

- **48 callback cases** across S32/S64, codecs 1/2/7/19/20/21, with
  input lengths [160], [160,160], [17,303,7], and [40,41,39].
  Non-Opus delivers floor(total/320) chunks with the exact remaining
  tail; Opus preserves the individual input lengths. Every output
  byte matches the corresponding synthetic input prefix.
- **26 size-helper cases** across A32/A64: AAC returns 2048 PCM bytes;
  Opus returns the formula above at supported rates/durations and
  rejects 44100 Hz / 10 ms controls.
- **4 AAC header cases**, total frame lengths 7/100/263/8191, preserve
  the 13-bit length and the expected AAC-LC / 16-kHz / mono fields.
  These are header-only vectors, not decodable AAC recordings.

Results: `ordinary-media-native-vectors.json`.
Disassemblies: `ordinary-media-arm64.txt`,
`ordinary-media-callback-armv7.txt`,
`ordinary-media-ezaudiosdk.txt`,
`ordinary-media-ezaudiosdk-arm64.txt`,
`ordinary-media-codec-contract.txt`, and
`ordinary-media-aac-bits.txt`.

Run locally with the retained libraries:

```sh
uv run --offline --no-project --with unicorn --with pyelftools \
  .tmp/openclaw-spikes/ezviz-talk-cloud/compare_ordinary_media_native.py
```

## Real codec execution and the Opus aggregation trap

A subsequent isolated run executed **actual codec instructions**, not mocked
encoder outputs. Private harnesses `real_audio_probe.py` and
`real_opus_aggregation.py` under the same evidence directory load only the
retained audio ELF into Unicorn, resolve its internal calls, shim bounded
memory/lock operations, reject unexpected external imports/syscalls, and use
fixed synthetic PCM. No AudioRecord, microphone, transport or device runs.

### G.711

Both A32/A64 `ulaw_compress` and `alaw_compress` encoded the complete
**65,536-value signed-16 PCM domain**, with byte-identical results between
builds. Both decoders expanded all **256 codewords** and matched independent
integer G.711 expansion formulas exactly.

- mu-law encoded SHA-256:
  `90c29de505fb68e766118303bd552a16005dcf810873698bee1d8f3b247ce28c`
- A-law encoded SHA-256:
  `38488f6fd710f4686360edc4d38639f96c491595ef93f8eb8d62d5e07ca6ce7b`

A64 compressor/expander entries: A-law `0xa6950/0xa69dc`,
mu-law `0xa6a50/0xa6b14`. The tests call these genuine routines over
the full domain; they do not imply that a single 65,536-sample Talk packet
is accepted. The app's ordinary encoder unit remains 160 samples.

### Opus: actual units, decode and wrapper batching

The native `HIK_OPUSENC_GetMemSize/Create/Encode` chain was executed
with mono, 16 kbps, 20-ms PCM at each of 8/16/48 kHz, using three sequential
units (silence, then two deterministic square-wave units).

A32 and A64 produced **identical packet bytes** for all nine units.
Each unit independently decoded to exactly 20 ms through both the native
`HIK_OPUSDEC_*` chain and host **libopus 1.5.2**. Native decoded PCM was
identical between ABIs at every rate. Host PCM was bit-identical at 8/16 kHz,
but differed for the non-silent 48-kHz units; do not claim universal
bit-exact decoder parity across codec versions.

| Rate | Three genuine packet lengths | Sum | App wrapper reports | Excess bytes |
| --- | --- | --- | --- | --- |
| 8000 | 7, 54, 63 | 124 | 189 | 65 |
| 16000 | 8, 53, 66 | 127 | 198 | 71 |
| 48000 | 3, 48, 50 | 101 | 150 | 49 |

For the multi-unit test, **actual `CCodecOPUS::EncodeAudioData`** was
fed all three PCM units at once with a correctly initialized real encoder.
An observation hook captured each real encoder return; those outputs
matched separate sequential encoding exactly.

The wrapper advances the output pointer by each actual packet length, but
at the end copies and reports **last packet length × unit count**, not the
sum. There is no length prefix and no Opus repacketizer in this path.

- A32: per-unit pointer advance `0x4c10c–0x4c11a`; final multiply,
  copy and result length `0x4c148–0x4c160`.
- A64: per-unit pointer advance `0x66e28–0x66e50`; final multiply,
  copy and result length `0x66e88–0x66ea8`.

The copied extra tail was zero in the tested 8/16-kHz cases and retained
synthetic prefill bytes at 48 kHz. This demonstrates an unsafe batching
assumption, **not** a valid padding/framing rule. Other inputs can differ.

Both the real native decoder and host libopus accepted each entire
three-unit aggregate as only **one 20-ms packet**, not 60 ms. At 8/16 kHz
the aggregate even changed the decoded first-unit PCM. A decoder returning
success is therefore not proof that all concatenated speech was preserved.
A64 decoder wrapper `0x66fd0–0x66fe4` calls
`HIK_OPUSDEC_Decode` once; the latter calls `opus_decode_native`
once at `0x135048`, with the supplied entire length.

**Implementation consequence:** maintain exactly one independently encoded
20-ms Opus unit per ordinary Talk media record unless a separately verified
framing contract says otherwise. Never concatenate raw Opus packets or use
the app wrapper's last-length multiplication as a protocol rule. This is an
offline boundary recommendation, not proof of a camera's accepted profile.

Evidence outputs: `real-audio-native-vectors.json` and
`real-opus-native-vectors.json`. The latter records 18 actual encoded
units, 18 independent plus 18 native unit decodes, and six actual
multi-unit wrapper/native-aggregate-decode cases across the two ABIs.

### AAC: actual native units and independent decoding

Private `real_aac_probe.py` reuses the same isolated ELF loader, executes
`HIK_AACENC_GetMemSize/Create/Encode` with **16000 Hz, mono, 32000 bps**,
and feeds six sequential 1024-sample signed-16 PCM units: silence, three
deterministic square-wave units, then two silence units. These are finite
synthetic inputs, not captured audio or a claim that encoder delay is zero.

Both retained ABIs succeed without substituting codec routines or adding
external dependencies. The only external shim reached by these AAC encoder
and decoder runs is `memset`; internal codec calls execute native
instructions. Each native call has an instruction/time limit, and unexpected
external calls or syscalls fail closed.

| Check | Result per ABI |
| --- | --- |
| Real encoded unit lengths | 13, 244, 259, 259, 263, 13 bytes |
| ADTS fields on every unit | MPEG ID 0, AAC-LC, frequency index 8 (16 kHz), channel configuration 1, no CRC, one raw-data block |
| Declared ADTS length | Exactly equals each returned encoded length |
| Native decoder | Six successes, exact input consumption, 1024 samples each |
| Independent FFmpeg 7.1.5 decoder | Six AAC-LC mono frames, 1024 samples each; no decoder errors |
| Total output | 6144 samples / 12288 signed-16 PCM bytes (384 ms) |
| Fresh replay | Identical result JSON on two complete runs |

**12 actual encoded units, 12 native decodes and 12 independent decodes**
were checked across A32/A64. Encoded bytes and native decoded PCM are
identical **between these two builds for these six inputs**. The independent
decoder is not bit-exact: the first silence unit matches, while the other
units differ at 95/116/202/180/93 sample positions, with maximum absolute
difference **one signed-16 PCM unit**. This establishes bounded valid-format,
sample-count and cross-ABI parity, not universal codec-version bit exactness
or lossless recovery of the source waveform.

Encoder entries: A32 `HIK_AACENC_Create` `0x74fbc`,
`HIK_AACENC_Encode` `0x74dd4`; A64 `0xaf644/0xaf750`.
The A64 decode entry `0xacdc0` searches ADTS and invokes
`HIKAACCODEC_UnpackADTSHeader` at `0xad058–0xad098`, then runs
the actual decode/IMDCT chain and reports output bytes at `0xad1b8–0xad1dc`.
Each native decoder consumed every supplied ADTS byte in this test.
Independent decoding consumes the same unmodified concatenated ADTS stream,
without resampling, channel conversion or inserted container headers.

Results and replay command:

```sh
uv run --offline --no-project --with unicorn --with pyelftools \
  .tmp/openclaw-spikes/ezviz-talk-cloud/real_aac_probe.py
```

The private `real-aac-native-vectors.json` retains build IDs, parsed headers,
encoded/decoded hashes, sample counts, MPEG-ID transition and decoder
differences. `media-aac-real-arm64.txt`, `media-aac-api-arm64.txt`,
`media-aac-open-config-arm64.txt`, `media-aac-set-config-arm64.txt`,
and `media-aac-create-config-armv7.txt` retain address-backed disassembly.
No proprietary library or captured media is added to this repository.

## Remaining implementation boundary

No public codec/receive path is enabled by these media findings. The separate
private [key-provenance helper](cloud-talk-key-provenance.md) now validates
scoped metadata selection; it does not turn these presets into supported
interoperability.

Bounded G.711, Opus and AAC encoder/decoder execution, including actual
Opus aggregation and independently decoded AAC-LC units, is verified above.
A production receiver that retains record identities before codec-specific
decoding is not enabled by this audit. The subsequent [lifecycle audit](cloud-talk-lifecycle.md)
covers the TLS virtual reader and partial-read behavior; this media audit
alone did not establish that contract.
An ordinary-start enum alone cannot validate a device's actual downlink
rate/channels or prove that a packet is well formed. Authenticated key
provenance, protected bidirectional startup, camera audibility and teardown
remain separate gates, not consequences of the synthetic results.
