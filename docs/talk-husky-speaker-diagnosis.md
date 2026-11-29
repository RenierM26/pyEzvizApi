# CV310 Husky speaker diagnosis

This is bounded development evidence from 2026-11-29, not general model support.
The current API and protection boundaries are in [Talk routes](talk-routes.md).
Private receipts, account/device identifiers and native binaries are not
included in the repository.

## Attended outcome

The tested camera was an EZVIZ CS-CV310-A0-1B2WFR. All three SDK attempts used
revision `65259ec5ba9080228958e2dc9414360439aa73c6`, the explicit local-direct
route on native command port 8000, one-based voice channel 1 and the same
pre-encoded synthetic clip. No microphone or incoming-media read was used.

| Attempt | Speaker setting | Listener report | Settings/cleanup |
| --- | --- | --- | --- |
| First SDK clip | Existing 10% | Nothing audible | No volume change; owned Talk connections closed |
| Second SDK clip | Explicitly approved temporary 30% | Nothing audible | Original 10% and complete original configuration restored |
| App reference | Operator selected 90% | Audible in the app; needed more than 50% | User report, not an SDK capture; subsequent SDK read confirmed 90% |
| Third SDK clip | Existing app-set 90% | Two clear tones | No SDK setting write; complete configuration unchanged; owned connections closed |

The final SDK attempt had fresh listener readiness with the app's Talk session
ended. It accepted START, wrote every frame, then closed all three owned Talk
connections. Completed writes were 64.28–65.50 ms apart; the final nominal unit
duration and a 0.6-second local tail wait preceded close. Socket count returned
to its baseline of five. A separate settings read verified that the whole
68-byte speaker configuration was unchanged at 90%. There was no automatic
retry, gain change, codec change, channel substitution or account switch.

These observations distinguish successful socket writes from human-confirmed
speaker output. They are consistent with insufficient speaker volume explaining
the earlier silence; they do not establish a universal threshold or a calibrated
acoustic level. Do not set 90% automatically. The app reference did not capture
its exact media, route or configuration operations, so it is not a bit-identical
SDK/app protocol comparison.

At this speaker-test checkpoint, incoming audio had not been tested. A later
separate receive-only call on `fdd0519` captured 160 AAC frames, decoded to
10.24 seconds of audio, and the operator confirmed the recording. See the
[current send/receive evidence](talk-routes.md#separately-attended-send-and-receive-checks).
Concurrent duplex and independently observed remote release remain unqualified.
Husky legacy relay still lacks the required device-envelope negotiation; the
successful LAN tests do not enable a clear relay fallback or resolve P2P/DTLS
identity binding.

## Exact synthetic input

The clip contains 37 MPEG-4 AAC-LC ADTS frames, 16 kHz mono at the prepared
32 kbps setting: 6,553 encoded bytes and 2.368 nominal seconds. Its SHA-256 is
`798373a33a7845249bf0a7f9b00868ccce787bf87f96be8481204d00d1135635`.
The source is generated 650 Hz and 950 Hz tones separated by silence, not a
microphone recording. Both failed attempts and the audible attempt used these
unchanged bytes through the public SDK. The SDK's parser checks the declared
format/frame boundaries, not whether a camera played them or their bitrate.

An offline control exercised `streaming.talk.open_talk()` with the older
92-byte synthetic login, authenticated codec/START replies and fake sockets.
It checked the original four-byte START tail, all 37 transmitted frame bodies
and closure of all sockets without receiving media. Separate controls refused
changed volume values and malformed configuration layouts before playback.
Those fake controls prove the prepared controller's behavior, not audibility.

## Native send and decoder comparison

The retained x86-64 libraries are pinned by SHA-256:

- `libHCVoiceTalk.so`:
  `e98a0fc4ea60827e3f38683a2f12e8ffaee77c10435eccf789d2323d1f1fc186`
- `libAudioIntercom.so`:
  `d40c56d31a99fd7721988a493d26b8bc4cf849f22c878339190343e0a3a7822a`

Bounded Unicorn execution used synthetic memory, not native host loading,
application startup or network access. Each call had a two-second/five-million
instruction limit. Unknown imports, reads of unresolved external data and
syscall/sysenter execution were refused. Original internal code and relocations
were used; external memory/byte-order, ring-buffer, signal and link-write
operations were explicitly emulated. Library/fixture hash checks preceded use.

1. `CAudioTalk::SendAudioData` at `0x17e02` and `DoSendData` at `0x2047c`
   emitted exactly `BE32(frame_length) + original_ADTS_frame` for all 37
   frames at the in-memory native link-write boundary. Capacity/pointer fields
   followed address-backed constructor defaults; codec 7 came from the
   observed negotiation. Concatenated framed bytes have SHA-256
   `413a0e6965764e2a283d12e20f654c649d01a83d8bd776d52ab46d78b534cad1`,
   also matched by the public SDK fake-socket check. This is framing parity,
   not native socket scheduling or physical delivery parity.
2. The retained AAC decoder's memory-size (`0x12d7b0`), creation (`0x12d7e0`)
   and decode (`0x12d390`) entries decoded all 37 exact input frames. Every
   call consumed the whole frame and produced 2,048 PCM bytes; output canaries
   remained intact. The only external call on this decoder path was `memset`.
   Total output was 37,888 samples. Tone/silence/tone window RMS values were
   1,415 / 0 / 1,414 in signed-16-bit units; RMS difference from independent
   FFmpeg decoding was 0.17 units. This is not bit-exact PCM equality.

The host SDK decoder is not the camera firmware decoder. Its successful
decoding alone did not qualify the speaker; the later listener report did.
No wire or codec workaround was justified by these offline checks.

## App preview is not Talk-route evidence

The retained Android 7.6.9.1104 ARM64 `libezstreamclient.so` has Build ID
`300ed56c35207ae5a7cdcfcf6a3fdeb16b252ee4`. Its ordinary Java Talk path runs
through `EZStreamClient.startVoiceTalk()` and JNI entry `0x19b6a0`, then
`ezstream_startVoiceTalk` at `0x1d9f50` delegates to
`EZStreamClientProxy::startVoiceTalk` at `0x1d48bc`. The URL builder at
`0x1d4fd4` constructs a `tts://` address; `EZVoiceTallk::startVoiceTalk` at
`0x20c764` creates an `EZTTSClient`. Separate direct/P2P and QoS entries exist.

The prior Husky preview observation selected the app's direct-inner client;
it contained no Talk action. Neither that preview nor these static ordinary
Talk entry points establish which route the operator's later audible app test
used. No new app hook, camera media capture or account switch was performed
for this offline comparison.
