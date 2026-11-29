# P2P v3 selected-camera identity: offline native trace

Investigated SDK baseline `faab418`. This is a static, address-backed identity
trace, not a qualified transport or a live authentication result. No account,
credentials, camera, network connection, commit or publication was used.
Only this new document is owned by this investigation.

## Result

**The inspected device E2E path authenticates membership in a device CA trust
domain, not the identity of the selected camera.** No selected-camera leaf or
SPKI comparison was found between its handshake and exporter installation.
The native `device cert VERIFIED` log does not establish that comparison.

The concrete next integration point is a **proposed mode-2, pre-export peer-leaf gate**
in `CP2PV3Client::EstablishE2eDtlsClient`, before `0x2f985c`. Its TLS object
is still alive there; it is explicitly destroyed after installing AEAD.
No such identity verifier is implemented here. The selected policy requires
vendor-issued identity only, excluding manual pin enrollment and TOFU.
The missing prerequisite is a vendor-authenticated mapping from the selected
device to that leaf/key, or a demonstrated CA-signed device-identity field
and its vendor issuance semantics. Neither mapping is supplied by the traced
root-bundle API. This investigation does **not** invent a CN/SAN convention or
claim a deployable selected-camera verifier without that prerequisite.

See also [route options](cloud-talk-protection-options.md) and
[P2P AEAD](cloud-talk-p2p-aead.md). Real AEAD parity and required chain
verification remain necessary but do not close this identity gap.

The broader [account/API trace](cloud-talk-identity-account-trace.md) and
[native setup/proof follow-up](cloud-talk-identity-native-followup.md) recover
a serial-indexed KMS input, but trace its consumers to CBC setup-message
encryption, not a certificate/exporter binding. IP/port routing records,
unknown-peer ECDH derivation and success replies also do not close the gap.
Neither investigation recovered a deployable selected-camera verifier.
The [retained H9c firmware trace](cloud-talk-identity-firmware-trace.md) also
found no vendor identity contract: its application is opaque and the named
loader components are missing from the archive. Matching plaintext `ezapp` or
a base filesystem containing those loaders is the next offline artifact,
not a request for private device partitions or secrets.

## Evidence scope and reproducibility

All addresses below are ELF virtual addresses in retained ARM64
`ezviz-7.6.9.1104/native/libezstreamclient.so`, GNU Build ID
`300ed56c35207ae5a7cdcfcf6a3fdeb16b252ee4`.
The retained root is `../pyEzvizApi/discovery/apk/out/` relative to the SDK.
Java paths below start at that version's `native/jadx/sources/com/`.

Inspection reused the private `inspect_aarch64.py` and `xrefs.py` in
`../.tmp/openclaw-spikes/ezviz-talk-cloud/`. Dependencies were loaded with
`uv run --offline --no-project --with capstone --with pyelftools`.
`readelf -n` verified the build, `readelf -Ws | c++filt` identified functions,
and direct-call/PLT references were resolved against ELF relocations.
The APK asset was read in memory with Python `zipfile`; each PEM certificate
was independently inspected with `openssl x509` via standard input. No asset
or native dump was copied into the repository.

Absence findings are bounded to the named call paths and searched Java
packages (`com.ezplayer` and `com.ez`), not every firmware or SDK version.
No actual camera leaf was present in the identified inputs used here; root
certificate attributes must not be substituted for device-leaf attributes.

## 1. Device roots: a concrete global trust bundle, not a pin

`ezplayer/common/StreamClientManager.java:263–275` obtains
`CertificateManager.CertificateId.DEVICE_DTLS_ROOT` and calls
`CASClient.getInstance().setDeviceDtlsRootCert(certificate)`.
`ezplayer/common/cert/CertificateManager.java:612–617` registers, in order:

1. Cached `device_dtls_root.pem` under the player SDK path or app files path.
2. APK asset `device_dtls_root.pem`.
3. A remote source keyed by `device_dtls_root` and the same cache path.

An important distinction: `getCertificate` (`:463–485`) iterates these
sources and returns the first nonblank file/asset content. Its remote branch
sets the candidate to null; it does not itself synchronously download a root.
The separate synchronization service owns refresh. Do not describe startup
as automatically fetching a selected device's certificate.

The retained `ezviz-7.6.9.1104/com.ezviz.apk` actually contains
`assets/device_dtls_root.pem` (1612 bytes), SHA-256:

```text
a7329e3396f6f102793f2f350ccbde5162c7dbb81629e53442f70ac44be37563
```

It contains **two CA certificates**, not a device leaf:

| Certificate | Issuer | Constraints / validity |
| --- | --- | --- |
| `CN=EZVIZ Intermediate CA 01, O=EZVIZ` | `CN=EZVIZ Private Root CA V1, O=EZVIZ` | CA true, pathlen 0; 2026-09-08 through 2096-09-08 |
| `CN=EZVIZ Private Root CA V1, O=EZVIZ` | Same subject | CA true, pathlen 1; 2026-09-08 through 2116-09-08 |

Both have critical certificate-signing / CRL-signing key usage. The DER
SHA-256 fingerprints, in the same order, are:

```text
ca983d8f29eca31bb44dec26a0bbdd45e8cfa62265ff149df6356fa378b1635c
13558a3a6d1113210d2de904d0ba8292ce5df5ed2c820a8d2e7f1820ae090949
```

These are reproducibility identities of public CA assets, **not camera pins**.
No camera SAN, device serial or channel identity follows from their names.

`CGlobalInfo::SetDeviceDtlsRootCaPem` (`0x2a31cc`) adds a terminating NUL,
parses at `0x2a32f8`, rejects negative parse returns while keeping the old
value (`0x2a339c–0x2a33c4`), and stores the bundle globally at `+0x368`
under a mutex (`0x2a3338–0x2a3368`). Positive partial-parse results are logged
and accepted (`0x2a3308–0x2a3338`). This setter has no selected-device input
and performs no per-device pin check. `CDtlsClient::Init(2)` likewise rejects
negative parse returns (`0x320a10`), not every positive partial-parse result.

The root update schema is `ezplayer/http/PlayerHttpApi.java:37–39`:
`POST /v3/p2pbusiness/certificates/current/sync`, with a `sessionId` header.
`bean/CertSyncResp.java:11–23` supplies `certSha256`, size, version, changed,
download URL, minimum expiry, root count and URL expiry. It supplies no camera,
resource, channel or expected leaf/SPKI. A bundle digest checks bundle content;
it is not a selected-device fingerprint. The retained default decompilation
skips `CertificateSyncService.runSyncOnce` (`:294–299`), so its full update
integrity/rollback behavior is **not** certified by this document.

## 2. Device handshake and callback: where identity is not checked

The already-traced negotiated byte `CP2PV3Client +0x1520` has separate
entry/encryption and certificate-authentication bits. `EstablishE2eDtlsClient`
selects `Init(2)` only for the certificate-authenticated branch
(`0x2f93dc–0x2f9400`); do not accept merely having a root or offering `0x07`.

| Stage | Direct instruction evidence |
| --- | --- |
| Required chain verification | `Init(2)`: `authmode=2` at `0x320a1c–0x320a24`, CA chain at `0x320a28–0x320a34`; branches around custom callback registration at `0x320a3c` |
| Other callback mode | Only mode 1 reaches `mbedtls_ssl_conf_verify` at `0x320a5c`; its callback argument is null at `0x320a58`, not selected-camera context |
| Hostname deliberately absent | `CreateSession`: mode equals 2 at `0x321100–0x321108`; `x1=0` at `0x321110` before `mbedtls_ssl_set_hostname` at `0x321114` |
| TLS context location | `CreateSession` passes `this+0x630` to `mbedtls_ssl_setup` (`0x3210ac–0x3210c4`); `GetVerifyResult` adds the same offset (`0x321cbc`) |
| Completion | `StartHandshake` calls mbedTLS at `0x32140c`; zero return changes state to 2 at `0x321438–0x32143c`. `ContinueHandshake` calls it at `0x3216ec`. These are handshake-result transitions, not camera-field comparisons |
| Verification result usage | `EstablishE2eDtlsClient` calls `GetVerifyResult` at `0x2f972c`, moves the result into log argument `w5` at `0x2f9734`, then prints `device cert VERIFIED` at `0x2f9814`; the result is not compared to selected identity |
| Export and installation | Exporter call `0x2f9878`, AEAD init `0x2f98c0`, AEAD pointer stored at client `+0x1530` at `0x2f9978` |
| Leaf lifetime ends | Device DTLS pointer `+0x1528` cleared at `0x2f997c`; `Destroy`, destructor and delete at `0x2f998c`, `0x2f9994`, `0x2f999c` |

Required mbedTLS verification is still meaningful: relying on a successful
required-mode handshake is not equivalent to VERIFY_NONE. The gap is **which
valid device certificate**, not an assertion that the chain is unchecked.

A direct-call search for `mbedtls_ssl_get_peer_cert` found a call in
`ezviz_network::TlsClient::do_tls_handshake` at `0x5c0b88`, but none in this
`CDtlsClient`/`CP2PV3Client` E2E path. The full handshake/export call path above
also contains no leaf extraction, SPKI digest, certificate serial comparison
or selected-camera verification callback. A similarly named TLS implementation
elsewhere in the library is not evidence of device E2E identity validation.

`CDtlsClient::certVerifyCallback` (`0x320bc4`) is the **mode-1** callback. It
walks DNS SAN entries at certificate `+0x1c0` (`0x320c54` onward), falling back
to subject CN OID `55 04 03` (`0x320d70–0x320db4`), and checks a global domain
allowlist through `CheckCertificateDomainByFull` (`0x320ce4`, `0x320e20`).
These are the only concrete leaf name fields recovered in that callback, not
a device-leaf schema. Java `ez/stream/EZTLSVerifier.java:47–69,128–158`
derives a hostname from the presented certificate; it does not take an
expected selected-camera identity. Neither callback closes the mode-2 gap.

The export callback is also not an identity hook: `CDtlsClient::exportKeysCallback`
(`0x321370–0x3213d0`) copies the 48-byte secret, client/server randoms and PRF
selector into the object. It takes no camera identifier. The subsequent
64-byte exporter has label `EXPORTER-devp2p-p2p-aead` and an empty context
(`0x2f985c–0x2f9878`). The exporter is bound to its handshake, not automatically
to the application's selected camera.

## 3. Post-handshake identifiers are correlation, not a replacement pin

P2P setup/punch logic does compare UUIDs: `HandleP2PServerMsg` has mismatch
branches for notify, punch and setup, including `memcmp` at `0x305760` and
the setup UUID-mismatch log at `0x3057bc`. It also rejects mismatched setup
sequence numbers (`0x3052e0` log). These tie rendezvous transactions together;
no comparison connects a UUID to the verified leaf in the E2E function.

For stream startup, the request is command `0x0c02`
(`StartStream`, `0x2fa0f0–0x2fa0f4`). Business/channel/stream/session fields
are populated at `0x2fa0f8–0x2fa12c`, and additional selected request fields
are copied at `0x2fa130–0x2fa168`. When E2E is active, the native code
explicitly clears the stream ECDH public-key field (`0x2fa16c–0x2fa1f0`,
with the `skip ECDH` log at `0x2fa1c0`). Therefore an old stream ECDH public
key is not an implicit second selected-camera authentication mechanism here.

`HandleUDTCommandRsp` parses at `0x306118`, obtains the reply command and
sequence, converts the device error and copies result fields, then calls
`HandleMsgRspBySeq` at `0x30627c`. The KCP path calls `CDtlsAead::Open` at
`0x309d68`, delivers to `HandleKcpRecvData` (`0x309d2c`), parses at
`0x309fb0`, and calls `HandleCmdRsp` at `0x309fbc`; that handler also dispatches
by sequence (`0x30a170`). These inspected handlers do not compare a returned
certificate-bound device serial to the selected camera.

Thus AEAD-authenticated reply identifiers are statements by **the established
peer**. A peer returning the requested session/channel/UUID is not proof that
its CA-issued identity authorizes that camera. In particular, a matching
sequence, successful Talk response or camera-shaped serial echo cannot repair
missing leaf-to-camera binding. VTM/TTS/QoS keys described in
[key provenance](cloud-talk-key-provenance.md) have separate consumers; no
source-backed equivalence to this device DTLS leaf/SPKI was found.

## 4. Concrete next step and acceptance boundary

Do not start by changing `set_hostname(NULL)` to a guessed serial. Instead:

1. **Preserve the verified device leaf before it disappears.** The precise
   observation point is the successful, certificate-authenticated E2E branch
   immediately before `0x2f985c`. Here `x19` is the live `CDtlsClient`, and
   `x19+0x630` is its mbedTLS SSL context. Use the matching mbedTLS
   `mbedtls_ssl_get_peer_cert` accessor, not guessed struct offsets for the
   peer certificate. Inspect bounded public DER only: subject, issuer, SAN,
   certificate serial, extensions and SPKI. Do not collect exported secrets,
   app tokens, or private keys. No such capture was made in this offline task.
2. **Obtain vendor-authenticated expected identity.** Needed evidence is either
   the vendor CA's actual leaf-field-to-device-serial issuance contract,
   corroborated with selected-device leaf fixtures, or a vendor-authenticated
   per-device key/certificate enrollment record. The current root-sync response
   cannot supply it. A first-seen pin from this same unbound connection is not
   an independent answer, and certificate serial number is not necessarily
   camera serial.
3. **Place the gate before exporter/AEAD activation**, not in the unrelated
   mode-1 global callback and not after `Destroy`. Carry immutable selected
   physical device identity plus any authenticated parent/hub mapping and
   channel separately; a certificate for a physical endpoint need not certify
   each logical channel. Reject absent, ambiguous or mismatched binding without
   releasing Talk credentials/audio or falling back to unauthenticated E2E.
4. **Test the specific substitution case offline.** Supply two synthetic
   leaves under one trusted CA, with different expected device identities or
   enrolled keys. A chain-only implementation must pass both; the selected-peer
   gate must reject the other camera before the exporter is usable. Also test
   missing peer cert, unknown identity field, expired/untrusted leaf, mode-bit
   downgrade, reconnect and hub/channel mismatch. These tests are proposed,
   not executed by this documentation-only trace.

**Blocked prerequisite:** neither a vendor-authenticated selected-camera
leaf/key mapping nor a vendor CA issuance contract establishing the device-leaf
identity semantics was recovered from the inspected retained material. The
exact extraction/integration boundary is now located, but implementing a
purported identity check from only the CA bundle would conceal rather than
resolve that prerequisite. A retained public leaf alone can reveal candidate
fields but cannot establish the issuer's device-association guarantees. A
matching plaintext application/base filesystem or vendor identity contract
could continue this offline work; obtaining a new hardware fixture requires
separate authorization.

## 5. Keep service TLS separate

`StartPunch` initializes service DTLS clients at `0x2f8084`, waits at
`0x2f8090`, and separately invokes device E2E setup at `0x2f85f8` or
`0x2f8788`. Ordinary TTS TLS verifies the relay hostname; QoS/BAV DTLS and
P2P rendezvous service DTLS have their own service certificate policy.
None authenticates the onward camera merely because the service connection
succeeded. The proposed leaf gate belongs to the **device E2E handshake**, not
any relay/service handshake and not the account HTTPS root-download hop.

Validation for this document: offline source/ELF inspection, independent parsing
of both APK CA certificates, and whitespace/diff checks. No runtime native
handshake, device leaf validation, hardware transport or physical Talk result
is claimed.
