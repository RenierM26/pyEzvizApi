# Selected-camera identity: native setup and proof follow-up

## Result and scope

This bounded offline follow-up starts at SDK `b9ec096ca9a8d331d171883dbb1128bee15e59c4`.
All native addresses below are ELF virtual addresses in retained ARM64
`ezviz-7.6.9.1104/native/libezstreamclient.so`, Build ID
`300ed56c35207ae5a7cdcfcf6a3fdeb16b252ee4`. Java paths are relative to that
version's `native/jadx/sources/com/`. Only this new document was edited.
No network, account, camera, credentials, private captures or exported secrets
were used. This is static call/data-flow evidence, not execution of a handshake.

**No deployable selected-camera authentication scheme was recovered.** A new,
concrete candidate input exists beyond the global root and VTM service key:
the selected `DeviceParam` carries a P2P KMS secret. Its recovered consumers
are legacy P2P message encryption, not a verified binding of that selected
camera to the device DTLS certificate or exporter. The ordinary ECDH HMAC
also does not supply an independently known device-secret proof. The previously
identified [insertion point for a proposed pre-export identity gate](cloud-talk-peer-identity.md)
remains the correct integration boundary, with an unavailable external trust
prerequisite. No such verifier is implemented here.

Absence statements here apply to the named paths and retained Java packages;
they do not claim every firmware or every SDK protocol lacks another scheme.
The older build was not needed to establish these newer-build call paths.

## 1. A real device-associated KMS input, but no recovered DTLS binding

`ezplayer/common/InitParamCreator.java:242–270`, `judgeP2pV3`, obtains
`device.getP2pKms()` when the relevant P2P security/version capability is set.
It refuses a null KMS object or blank secret, copies its version into
`InitParam.usP2PKeyVer`, and copies the UTF-8 secret into
`InitParam.szP2PLinkKey`. The latter is a 32-byte array
(`ez/stream/InitParam.java:110–111`). This is a **device-associated input**,
not the same thing as a VTM public key or the account's P2P server key.

The same method separately obtains `AccountHandler.getP2PConfigInfo()` and
assigns `initParam.stP2PServerKey` (`:274–278`). Conflating these two secrets
would lose the selected-device scope. The retained `DeviceParam.java:206`
declares `getP2pKms()` abstract; that newer-build package inspection does not
establish its concrete account-API response, freshness, authorization or
device/hub mapping. The [account trace](cloud-talk-identity-account-trace.md)
separately recovers an older 7.4.1 serial-indexed KMS request chain. That request
provenance does not establish newer-build API parity, current entitlement,
hub mapping or secret exclusivity. No current KMS value was read.

Native continuation:

| Stage | Evidence |
| --- | --- |
| Selected play input | `CP2PV3Client::StartStream` (`0x2f9b90`) loads key version from `ST_P2PPLAY_INFO +0x6d0` and key bytes at `+0x6d2`, then calls `SetP2PLinkKey` at `0x2f9bf0` |
| Stored key | `SetP2PLinkKey` (`0x2fab7c`), nonzero-version branch `0x2fabf0–0x2fac24`, stores version at client `+0x258` and exactly 32 bytes in string `+0x260` under a mutex |
| Message attributes | `BuildMsg` (`0x2fdb54`) copies those to attribute `+0x230` / `+0x238` at `0x2fdb88–0x2fdb98` |
| Separate service key | `BuildMsg` selects client override `+0x279` or `CGlobalInfo::GetP2PServerKeyInfo` (`0x2fdbdc`), storing the service key at attribute `+0x308` and version bytes at `+0x320/+0x321` |
| Legacy link encryption | `CP2PTransfer::BuildSendMsg`, `0x323a64–0x323ac4`, copies the link-key string into its encryption-key buffer; `CV3Protocol::BuildMessage` invokes `Aes128CbcEncrypt_PKCS5` at `0x324e98` when its encryption flag is enabled |

These functions neither hash the device DTLS leaf nor MAC/sign the exporter.
There is no source-backed basis for calling `szP2PLinkKey` a certificate pin,
SPKI hash, DTLS PSK or exporter key.

The E2E path clears the stream ECDH public-key string at
`0x2fa1dc–0x2fa1f0`. Its now-empty length causes `0x2fa23c` to skip the
`AddSessionEncryptInfo` call at `0x2fa254`. This confirms the stream ECDH
layer is not an automatic second authentication gate in the E2E case.
It does **not** prove that every control-message CBC layer is disabled;
those command flags are a different mechanism.

## 2. Setup encryption/checksums are not signed selected-peer assertions

`BuildAndSendP2PSetupRequest` builds through `BuildMsg` at `0x2f9140` and
sends at `0x2f9178`. `BuildMsg` calls `CP2PTransfer::BuildSendMsg` at
`0x2fdc10`; the latter calls `CV3Protocol::BuildMessage` at `0x323b08`.
The recovered serialization path calls `ComposeMsgBody`, optionally AES-CBC
encrypts the body, appends headers, then calls `CheckCode_CRC8` at `0x3250d4`.
No signature-generation or HMAC operation occurs in that builder. CBC plus
CRC8 is not an authenticated signed mapping of camera identity to a TLS key.

The corresponding parser `CV3Protocol::ParseMessage` (`0x3281ac`):

- Calls `CheckCode_CRC8` at `0x328248` and rejects a checksum mismatch.
- Selects current/previous global service keys or the supplied link key;
  `GetLastP2PServerKeyInfo` is called at `0x3286d4`.
- Decrypts with `Aes128CbcDecrypt_PKCS5`, including the link-key branch at
  `0x32890c`, then parses attributes at `0x328938`.
- Contains an old-link-decryption failure path whose log explicitly says
  `use empty key decrypt` at `0x328854`; `0x328a20–0x328a30` assigns the
  replacement key string and retries decryption. This fallback must not be
  reinterpreted as a strict key-possession verifier. It was inspected, not
  exercised against a device.

`ParseRecvMsg` (`0x30396c`) provisions link/service key inputs, then calls
`CP2PTransfer::ParseRecvRspMsg` at `0x303a88`. That response converter calls
`ParseMessage` at `0x323e4c`, copies parsed fields and the negotiated E2E
byte (`0x323f94–0x323f98`), but adds no signature or leaf-key comparison.
`ParseP2PServerMsg` separately checks transaction sequence and error codes.

Outer service DTLS can protect a rendezvous exchange when correctly verified;
the statements above are about the inner message format, not a claim that all
setup traffic is plaintext. Even an authenticated rendezvous reply selecting
an address/UUID needs an explicit leaf/key/transcript association to establish
that the subsequent device DTLS endpoint is the selected camera. None was
recovered in these fields/consumers.

A misleadingly promising helper is especially small:
`CP2PV3Client::IsSecureLinkReady` (`0x30a9a8–0x30a9b4`) returns whether the
halfword at client `+0x14ee` is nonzero. It performs no leaf, KMS proof or
selected-camera comparison. Its name is not evidence of that property.

## 3. Verification-code / challenge-proof alternatives

A device-secret possession proof could in principle replace a leaf naming
contract, but it must prove possession of an **independently known** secret,
include freshness, and bind to this selected identity and this DTLS handshake
(or its key/exporter). A detached challenge that an impostor can relay to the
real camera does not bind the impostor's different DTLS key. Sending the
verification code and accepting `Result=success` is not such a proof.
A short human verification code also requires password-guessing analysis;
a naive offline-verifiable HMAC must not be invented as a safe substitute.

The native HMAC calls recovered by the direct-call scan are in the legacy
`EZVIZECDHCrypter` implementation, not the `CP2PV3Client` DTLS gate:

- `ezviz_ecdh_decECDHReqPackage` (`0x5ca9cc`) copies the peer's public key
  from the incoming request. A lookup compares that 91-byte key with cached
  peer keys at `0x5caacc`; a miss proceeds to `generateMasterKey` at
  `0x5caaf4`, rather than rejecting an unknown peer. This is a derivation
  cache, not an allowlist of enrolled camera keys.
- `generateMasterKey` (`0x5ca0b0`) parses local private material at
  `0x5ca12c`, parses the supplied peer public key at `0x5ca140`, and computes
  the ECDH secret at `0x5ca220`. The key is not selected by an independently
  authenticated camera identity in this function.
- The receive-request HMAC uses that derived 32-byte secret at `0x5cabb0`.
  Its message is eight bytes of CRC-text at `0x5cabc4`; the resulting
  32-byte tag is compared at `0x5cac40–0x5cac58`. A successful check proves
  knowledge of the newly negotiated ECDH secret, not possession of a
  separately enrolled selected-camera verification code.
- `ezviz_ecdh_EnableVerifyUseSessionKey` (`0x5ccda0`) only sets a session
  flag at `0x5cce34`; it does not take or verify a camera secret. In data
  records, the flag selects the stored session key instead of the ECDH
  master key. The request verifier above still uses the master key.

The independently documented [CRC-text integrity failures](cloud-talk-protection.md)
are an additional reason not to promote that compatibility protocol into a
secure possession-proof channel. These findings do not claim that a correctly
designed password/PSK protocol is impossible; no such firmware-compatible,
channel-bound protocol was recovered here.

The similarly named CAS `ParseVerifyAndTalkStartRsp` (`0x2cd910`) is not a
hidden proof verifier either: it reads `Result`, `Session`, `EncodingType`,
`OperationCode` and `Key` through XML accessors (`0x2cd9ac–0x2cdb5c`). It
performs no HMAC/signature/challenge comparison. Its name alone cannot imply
that the client has authenticated the selected camera.

## 4. Exact unavailable evidence and implementation boundary

The selected policy is vendor-issued identity only: manual pin enrollment and
trust-on-first-use (TOFU) are excluded. Neither acceptable vendor identity
contract below has been recovered from the inspected material:

1. A vendor CA issuance contract establishing the device-leaf identity
   field and its physical-device/parent/hub meaning, with public leaf fixtures
   independently associated to those devices. The application client is not
   evidence of the certificate issuer's enrollment checks.
2. A vendor-authenticated, fresh, selected-device record supplying an expected
   leaf/SPKI key (including authorized hub/channel mapping), with a traced
   consumer and negative substitution tests. Root-bundle sync and the
   device KMS encryption key are not that record.
A KMS-based proof remains an unestablished research possibility, not an
available implementation route. It would require an actual vendor protocol
with authenticated device-secret semantics, exact challenge/response and key
derivation, anti-replay and DTLS channel binding, plus synthetic successful
and wrong-device fixtures. Finding a secret input alone supplies none of these.

With input 1 or 2, the workable gate remains: require authenticated E2E mode;
validate the chain; retrieve the leaf while `CDtlsClient` is alive; enforce the
vendor-authenticated identity/key mapping; only then allow exporter installation
and Talk authorization/audio. A future implementation must reject unknown
mappings. A public leaf alone can reveal candidate fields but cannot establish
the issuer's device-association guarantees. No new wire format is proposed
here and no implementation is claimed from missing trust evidence.

## Validation

Rechecked the ELF Build ID with `readelf -n`; resolved native symbols and
PLT/direct calls with the retained `inspect_aarch64.py` and `xrefs.py` using
cached `uv run --offline --no-project --with capstone --with pyelftools`.
Inspected the key-selection and cache-miss branches as full instructions,
not merely log names. Searched the retained `com.ezplayer` / `com.ez.stream`
Java source for certificate mappings, challenges and KMS consumers. Checked
this document for trailing whitespace and diff errors. No native handshake,
secret proof, hardware result or production release qualification was run.
