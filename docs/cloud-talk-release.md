# Cloud Talk compatibility and release qualification

This is the release qualification target, **not a released API**. The
[experimental route API](talk-routes.md) now implements local-direct delegation
and explicit opt-in legacy relay; it marks P2P/DTLS incomplete. The weak legacy
exception below is not a secure or fully hardware-qualified profile; separately
attended send/receive checks do not replace the complete matrix.
See [current scope](cloud-talk.md), [media contracts](cloud-talk-media.md),
[protection](cloud-talk-protection.md) and [lifecycle](cloud-talk-lifecycle.md).

## A small user interface, separate protocol adapters

The intended supported interface should take an existing signed-in client,
an exact device/channel, a route preference and a finite call duration.
Callers should not need to construct relay URLs, choose crypto handles,
request a separate Talk token, interpret native codec integers or send STOP.
Keep one session object with context-manager cleanup and one receive owner.
Expose the selected route, actual audio format and cleanup result.

The explicit route interface now owns legacy negotiation/cleanup and encoded
units, but not independent real-time duplex or automatic selection. The
[offline preflight](cloud-talk-preflight.md) now supplies sanitized observations
for exact device/channel selection, online/offline/unknown state, ambiguous
metadata and advertised ordinary TLS candidates. It cannot report ready,
authenticate caller-supplied inventory, or authorize any connection. Missing
capability evidence remains unknown, not a device-wide unsupported claim.
Before promoting a generally supported session interface:

- Provide a read-only preflight that distinguishes unsupported, missing
  metadata, authentication required, offline, unqualified and ready. Do not
  collapse every failure into “device does not support Talk.” Capability
  evidence and hardware qualification are separate fields.
- Select by the exact channel's advertised capability and successful explicit
  negotiation, not a model-name whitelist or a listening port. Record model
  and firmware for regression evidence, not as substitutes for negotiation.
- Keep ordinary Talk, QoS and legacy V2 adapters separate; their codec enums,
  framing, keys and transport selection are not interchangeable.
- Never silently change the route after credentials or START were sent.
  A failed call needs explicit cleanup and a new negotiation. Do not replay
  queued speech automatically on reconnect.
- Do not replace requested cloud Talk with LAN Talk. LAN can be a separately
  requested option, with its trusted-local-network assumptions stated.
- Keep core account operations usable without optional audio dependencies.
  Discover missing encoders/decoders before a call is opened. Make PCM/WAV
  convenience conversion optional, using maintained codecs, not bundled
  proprietary Android libraries.
- Support explicit encoded units for advanced callers and a later simple PCM
  interface. PCM rate/layout/sample format must be explicit. Resampling,
  encoder delay, final padding, latency and half/full-duplex semantics must
  be tested rather than hidden.
- A two-way session must provide independent bounded send and receive
  progress; slow callbacks must not accumulate unlimited audio. Cancellation
  must wake the I/O owner and retain an inspectable cleanup outcome.

## What compatibility means here

Broad compatibility is a capability-driven architecture and a growing tested
matrix, **not permission to copy every insecure fallback**. The native
ordinary integrity defect and fixed-index QoS SRTP behavior cannot be repaired
unilaterally by changing SDK packet bytes: the remote endpoint must support
the replacement. Keep unsupported secure protection modes unavailable. The
operator-selected legacy exception permits only ordinary native ECDH behind
`allow_legacy_relay=True`, with no secure identity/integrity claim and no silent
fallback. It does not enable fixed-index QoS SRTP, legacy V2 or P2P/DTLS.

A verified TLS link authenticates the relay and protects the client-to-relay
hop. It is not automatically end-to-end camera authentication or proof about
the relay-to-camera hop. The release documentation must state the actual
trust model and qualify every hop it claims protected.

Selected-camera identity remains an explicit **secure-route/P2P blocker**, not
an implemented verifier. Legacy compatibility accepts its unbound peer key
without claiming to resolve that blocker. The [identity investigation](cloud-talk-peer-identity.md) requires
vendor-issued evidence: a vendor-authenticated device-to-leaf/SPKI mapping or
a vendor CA issuance contract with device/hub/channel semantics. Manual pin
enrollment and TOFU are excluded. Account KMS inputs, routing records and the
retained firmware's old CA do not supply that evidence. The firmware's opaque
application and missing loaders bound the next offline investigation; neither
structural checksums nor a public leaf alone establish vendor device identity.

Known app media presets cover G.711 mu-law/A-law, AAC-LC 16 kHz mono, and
Opus 8/16/48 kHz mono. They are not negotiated device guarantees.
Unknown codec values must produce an actionable unsupported-format result,
never silent G.711 fallback.

The private `_tts_media` assembler now handles G.711 160-byte units and
incremental MPEG-4 ADTS (including CRC-bearing headers), and preserves original
Opus record boundaries. It refuses incomplete final units instead of silently
padding or dropping data. It does not check AAC CRC, authenticate audio, decode
Opus packet syntax, encode PCM or pace live media. Encoder-produced PyAV
fixtures test byte preservation and compare independent decoding before/after
assembly; synthetic header tests alone are not decodability evidence.
Decoder output delay/rate and encoder padding remain codec-layer concerns.
The separate private [PCM encoder](cloud-talk-encoding.md) now supports only
finite, delay-free G.711 mu-law/A-law using optional PyAV. AAC/Opus are refused
rather than silently adding or losing priming/trailing samples. The private
[TLS adapter](cloud-talk-tls-io.md) and sequential loopback pipeline tests join
real encoding, verified TLS, framing, decoding and local cleanup; they do not
qualify media pacing, a camera or its inner-control profile. The separate
[bounded duplex exchange](cloud-talk-duplex.md) now progresses both directions
under one TLS owner; real-codec tests use independent inbound/outbound G.711
streams, not paired echo calls. This finite batch closes locally on exit and
does not itself integrate START/STOP or pacing. The separate
[finite paced lifecycle](cloud-talk-paced-lifecycle.md) now joins strict START,
explicit G.711 codec matching, independent TLS send/receive and final-duration
STOP under one consuming lease. Fixed-anchor scheduling refuses excessive
lateness rather than bursting, dropping or replaying units. Failures perform
local-close-only cleanup, even after an accepted START: remote state remains
uncertain. Synthetic TLS tests cover distinct units in both directions, replay
detection, codec mismatch and cancellation. Streaming
production/consumption, device/profile binding and hardware timing remain open.
These counts establish local bytes/records, not audibility or remote release.

## Required qualification matrix

Record one row per **route × device firmware × channel × codec × duplex
mode × network condition**, including deliberate unsupported cases.
Do not mark a whole model family supported from a single successful channel.

Every row needs:

1. SDK commit, dependency versions, OS/Python version, reference app build,
   device model/firmware and an anonymized channel identity.
2. Fresh account/device/resource selection, exact capability evidence and
   selected route. Keep raw tokens, keys, serials and audio out of public logs.
3. Authentication evidence and the protection scope of each network hop.
   Test wrong hostname, untrusted certificate, changed key/epoch, replay,
   malformed packets, expired credentials and refused redirects.
4. Explicit accepted START and actual codec/profile. Verify encoded packets
   with an independent decoder and preserve unit boundaries. A parsed codec
   label or native success integer is insufficient.
5. Outbound sample/packet counts and an attended audibility result for the
   synthetic test clip. A socket write alone is not speaker playback.
6. Inbound protected-media counts, decoding success and the agreed test
   stimulus. Save/listen to incoming audio only with explicit permission.
7. Stop request/write status, observed control response, local socket/worker
   cleanup and a separate remote-completion observation. Reopening alone is
   not proof that the prior call was released rather than replaced.
8. Bounded failure results: cancel while connecting, awaiting START, reading,
   writing and stopping; disconnect, EOF mid-header/body, stalled peer,
   repeated close, device busy, network loss and key/session changes.
9. Repeat-call leak checks, resident-memory bounds, pacing/backpressure and
   no background capture after cancellation. Test async cancellation with a
   single-slot executor if an async wrapper is offered.

Run offline tests on supported Python versions and common operating systems.
A passed Linux Python run is not Windows/macOS or all-Python qualification.
Full-suite coverage, lint, type checks, packaging and installed-wheel smoke
tests must run on the exact release commit; skipped GitHub checks are not passes.

## Attended hardware progression

Do not repeat inventory or touch cameras just because offline tests passed.

1. Choose a candidate whose firmware/capability differs meaningfully from
   the previously unqualified fleet, or establish a newly traced eligible
   route. Read-only discovery does not authorize audio capture.
2. Verify the selected protected transport without credentials/media leakage.
3. Run one finite control-only START/STOP experiment, with an independent
   remote-state observation where available. Stop on an ambiguous result.
4. Obtain fresh readiness at the selected camera, then send a short fixed
   synthetic clip once. Bound duration and volume; do not open the microphone
   or record the surroundings by default.
5. With explicit consent, verify the receive direction and both-way use.
6. Run the failure/repeated-call matrix before promoting that specific profile.

If no eligible protected route exists, secure qualification needs eligible
firmware/hardware or vendor protocol support—not a TLS-port override or disabled
verification. A separately authorized legacy compatibility experiment must be
labelled weak and unqualified; it cannot supply secure qualification evidence.
The opt-in alone does not authorize a device test or account switch.

## Release gate

Review readiness is not a package release or a production-support claim. The
explicitly experimental interface may be marked ready for code review while
these qualification gaps remain visible. Do not promote general cloud Talk
support until at least one complete profile passes the matrix. The legacy
interface has loopback end-to-end tests and separate attended BC1C send/receive
checks, not a passed hardware matrix. Add fully qualified profiles only after
their own evidence. Publish a clear
supported/experimental/unsupported matrix and preserve existing LAN behavior.
No package release, camera test or remote-completion claim follows merely
from implementing the explicit legacy compatibility route or private helpers.
