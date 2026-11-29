# Selected-camera identity: bounded offline account/API trace

Investigated SDK HEAD `b9ec096`. This extends
[peer identity](cloud-talk-peer-identity.md) beyond `com.ezplayer`/`com.ez`,
and keeps the [VTM key provenance](cloud-talk-key-provenance.md) distinction.
Only this document was added. No network, account request, live device,
credential store, private capture, commit or push was used.

## Finding

**No caller → account API → response → peer-certificate verifier chain was
found that binds a selected physical camera to its device-DTLS leaf/SPKI.**
There is a concrete serial-indexed **KMS link-secret** chain, but its consumer
is `szP2PLinkKey`/`usP2PKeyVer`, not a certificate or SPKI comparator. It must
not be relabeled a device public-key enrollment record. The P2P server lists
are routing records. Neither the VTM service key nor the account P2P server
secret establishes the missing device-leaf binding.

This is a bounded negative result, not proof that EZVIZ has no such service.
The useful new evidence is the complete KMS and P2P routing chains below,
plus classification of misleading certificate/enrollment search hits.

## Scope and citation roots

All source line numbers below are retained JADX text, not DEX byte offsets:

- **O** = `../pyEzvizApi/discovery/apk/out/ezviz-7.4.1-main/jadx/sources/`
  (48,774 Java files; the older base tree also has 48,774).
- **N** = `../pyEzvizApi/discovery/apk/out/ezviz-7.6.9.1104/native/jadx/sources/`
  (1,221 files; this is not the full app source).
- **S** = the same newer version's `selected/sources/` (5,356 files).
- **J** = the same newer version's `jadx/sources/` (39,402 files).
- **APK** = that newer version's `com.ezviz.apk`.

Searches covered device/certificate/identity/SPKI/fingerprint/public-key
names, certificate issuance/download/enrollment names and Retrofit endpoint
annotations across these source trees. To avoid mistaking partial JADX output
for full APK coverage, all **30 APK DEX string tables** were also scanned
in memory for versioned endpoint literals containing `cert`, `key`, `p2p`,
`identity`, `enroll` or `attest`, and device/peer certificate identifier names.
The only device-root certificate endpoint candidate was the already known
`/v3/p2pbusiness/certificates/current/sync` in `classes23.dex`.
This string search cannot discover dynamically constructed/encrypted routes,
undocumented response fields, or code in downloaded modules/native firmware.

No proprietary asset, token, secret value or decompiled implementation is
included in this document. Model field names are schema, not captured values.

## 1. Serial-indexed KMS: real account provenance, wrong kind of key

The stronger candidate is not VTM; it is the `KMS` map:

1. **Caller / selected serial:**
   O `com/ezviz/devicemgr/data/datasource/impl/KmsInfoRemoteDataSource.java:23–30`
   constructs `DeviceFilterApi` from `DeviceManager.initParam.getDeviceRetrofit()`;
   its single-device method calls the list method and selects `.get(deviceSerial)`.
2. **Actual request:** the list method at `:39–48` calls
   `getResourceFilter(DeviceFilter.getFilterString(DeviceFilter.KMS),
   commaJoinedDeviceSerials)`. The endpoint is O
   `com/ezviz/devicemgr/http/api/DeviceFilterApi.java:49–51`:
   `GET v3/userdevices/v1/resources/compensate/{filter}` with `deviceSerials`.
   It is **not** a call to the nearby dedicated KMS endpoint.
3. **Response → persisted identity:** the caller iterates `DeviceListResp.KMS`,
   sets each `KmsInfo.deviceSerial` from its map key, persists through
   `KmsInfoRepository`, and returns the map (`:42–48`).
   O `com/ezviz/devicemgr/model/filter/KmsInfo.java:19–22,31–40` contains
   `deviceSerial`, `secretKey`, integer `version`. No leaf, certificate hash,
   public key, CA signature or SPKI is modeled there.
4. **Account transport:** O `com/ezviz/devicemgr/InitParam.java:32–40` builds
   from `getV3Retrofit()`; O
   `com/videogo/pre/model/device/EZDeviceInitParamImp.java:64–68` returns
   `RetrofitFactory.c()`; O `com/videogo/http/core/RetrofitFactory.java:77–78`
   chooses client type 1 and account-domain mode. O
   `com/videogo/http/core/client/EzvizHttpClient.java:23–28` installs the
   account interceptor; its sibling `EzvizHttpInterceptor.java:109–115`
   adds the session ID from `LocalInfo.C()` and account area on the shown GET
   path. This establishes authenticated-request code provenance, not a fresh
   authenticated response or current entitlement.
5. **Consumer:** O `com/ezviz/playerdata_ezviz/PlayDataInfo.java:2774–2794`
   reads the selected device's KMS object, converts `secretKey` to UTF-8 bytes,
   and supplies its version. O
   `com/videogo/midware/converter/PlayDataInfoToDeviceConverter.java:186–196`
   makes `PlayKmsInfo`. O `com/ezplayer/common/InitParamCreator.java:259–273`
   writes the version to `usP2PKeyVer` and the UTF-8 secret bytes to
   `szP2PLinkKey`. That is not DER parsing, SPKI hashing or leaf validation.

There are separate API declarations for `GET v3/userdevices/v1/devices/kms`:
O `DeviceFilterApi.java:41–43` returns `KmsInfoResp.kmsInfos` (the response
file is `com/ezviz/devicemgr/http/bean/filter/KmsInfoResp.java:8–9`), and O
`com/videogo/http/api/v3/DeviceApi.java:154–155` returns
`DeviceSecretKeyInfoResp.kmsInfos`. The latter model is O
`com/videogo/model/v3/device/DeviceSecretKeyInfo.java:15–18`, with serial,
secret and **string** version. An endpoint declaration must not replace the
actual compensate-filter caller above in an evidence chain.

**Unproven:** uniqueness/issuance of this secret, exclusive camera possession,
and a proof over the DTLS leaf or transcript. No such proof/consumer was
recovered here. Even a genuinely device-specific secret needs a demonstrated
cryptographic binding to the current peer handshake before it can repair this
certificate identity gap. Sending the secret to the peer or accepting an echo
is not that proof. No KMS values were acquired or inspected.

## 2. P2P metadata: selected-device routing, not peer identity

O `com/ezviz/playerapi_ezviz/present/device/DeviceDataRemoteEzviz.java:327–343`
calls `mPlayerDeviceApi.getP2pInfo(deviceSerial)`, reads `.p2pInfos`, copies
only IP and port, and saves the result to that selected device. API creation
is at `:79–80`, using the account Retrofit path already traced in key provenance.

The request is O
`com/ezviz/playerapi_ezviz/http/api/v3/PlayDeviceApi.java:93–95`:
`GET /v3/devices/p2pInfo?deviceSerial=…`.
Response: sibling `http/bean/device/P2pInfoResp.java:8–9`, a list of
`P2PServerInfo`. O `com/videogo/model/v3/device/P2PServerInfo.java:14–16`
contains only `ip` and `port`.

The downstream consumer O `com/ezplayer/common/InitParamCreator.java:188–202`
copies those two fields into `EZP2PServerInfo`; `:280–286` installs that list
alongside the separately obtained account P2P server key. No peer leaf/key
passes through this chain.

Other concrete routing declarations:

- O `com/videogo/http/api/v3/DeviceApi.java:172–176`:
  `GET v3/devices/v2/p2p` and `GET v3/userdevices/v1/devices/p2p`, both with
  `deviceSerials`, return `DeviceP2PInfoResp`. Its definition at O
  `com/videogo/pre/http/bean/v3/device/DeviceP2PInfoResp.java:9–10` is a map
  to lists of the same IP/port-only `P2PServerInfo`.
- O `com/ezviz/devicemgr/data/datasource/impl/P2pInfoRemoteDataSource.java:31–53`
  actually uses the compensate-filter endpoint with `DeviceFilter.P2P`, then
  persists response map keys as the device serial. The corresponding
  `com/ezviz/devicemgr/model/filter/P2pInfo.java:13–15` is also IP/port-only.

The account configuration endpoint S
`com/ezviz/playerapi_ezviz/http/api/v3/ConfigurationApi.java:15–16`,
`GET v3/p2pbusiness/configurations/p2p`, takes no selected device.
S `com/ezviz/playerapi_ezviz/model/config/P2PConfigInfoResp.java:7–10`
contains expiry, secret and ticket; O
`com/videogo/playerapi/model/config/P2PSecret.java:7–11` contains data,
expiry, salt index and version. O `InitParamCreator.java:280–283` installs
its converted value as `stP2PServerKey`, **separate from `szP2PLinkKey`**.
None of these schema names means device-certificate enrollment.

## 3. Rejected certificate / enrollment candidates

| Candidate | Concrete evidence | Classification |
| --- | --- | --- |
| `v3/users/publickey` | O `com/videogo/pre/http/api/v3/UserApi.java:139–140`; O `com/ezviz/util/UserPwdEncryptUtils.java:126–134,189–210` fetches/stores the public key and applies RSA/PKCS1 encryption to password plus time | Account password transport key, not camera key |
| Device `encryptkey` | O `PlayDeviceApi.java:65–67`; O `DeviceDataRemoteEzviz.java:282–285`; O `com/videogo/http/bean/v3/device/EncryptKeyResp.java:6–7` returns one string | No certificate/SPKI enrollment schema or peer-binding consumer recovered |
| `PUT /v3/devices/authenticate/{deviceSerial}` | O `com/videogo/http/api/v3/DeviceApi.java:119–121`; O `com/videogo/pre/data/device/impl/DeviceRemoteDataSource.java:52–53` | Check-code request returning `BaseRespV3`, not a downloaded device certificate |
| `getDeviceCertificateUrl` | O `com/tencent/rtmp/TXPlayerDrmBuilder.java:19–29`; newer S `com/tencent/rtmp/TXVodPlayer.java:629,642` consumes it alongside play/license URLs | Tencent player DRM provisioning, not EZVIZ selected-camera enrollment; no embedded provisioning credentials reproduced |
| `cert_fingerprint_sha256` | J `androidx/credentials/provider/utils/PrivilegedApp.java:41` | Android credential-provider privileged-app field, not a camera record |
| `DeviceIdentity` | O `com/facebook/react/bridge/JSCJavaScriptExecutorFactory.java:18` sets it from `mDeviceName` | JavaScript executor metadata, not a signed device identity |

APK asset checks, performed in memory:

- `assets/device_dtls_root.pem` remains the public CA bundle documented in
  peer identity; it is not a selected-device leaf mapping.
- `assets/ezvizops.v3.pem.der` is **PEM despite its suffix**, 1,368 bytes,
  SHA-256 `f7c669d9c70fabf3068430b11144e8d00fe908a232d15dfc26cc385d2bb697db`.
  OpenSSL PEM parsing shows subject and issuer CN `*.ezvizops.com`. This
  fixed service-named asset provides no selected-camera identity mapping;
  no trust/issuance claim is inferred merely from matching subject and issuer.
- `assets/bundle_android/Core/core.android.js` (2,032,346 bytes) and
  `assets/bundle_android/Pub/pub.android.js` (7,047,094 bytes) are text JS.
  Both have zero matches for device/certificate combined names, `spki`,
  public-key names and `p2pbusiness`. Pub's two `certificate` hits are
  `base64Certificate` and `certificateUrl` in a DRM props schema alongside
  `licenseServer`/`getLicense`; Core has none. This is a literal-string search,
  not complete JavaScript call-graph analysis.

## Implementation boundary

**No deployable selected-camera verifier follows from these account traces.**
Any future implementation must enforce selected-device identity before export;
no such verifier is implemented here. The native trace identifies an insertion
point, not a working gate. The selected policy requires vendor-issued identity;
manual pin enrollment and TOFU are excluded.
Do not compare the peer SPKI with VTM, the account P2P secret, or KMS bytes.
Do not guess a CN/SAN serial convention or enroll a first-seen peer.

A concrete implementable route still requires one of:

1. A vendor-defined authenticated device-to-leaf/SPKI enrollment record, with
   its request identity, freshness and rotation semantics; or
2. A demonstrated CA-signed leaf field and issuance contract binding the
   selected physical device (including parent/hub semantics).

A KMS-based alternative would additionally need source-backed proof of
per-device secret semantics **and** a peer proof cryptographically bound to
this handshake/leaf. This investigation supplies neither and does not propose
an invented wire exchange. The parallel [native follow-up](cloud-talk-identity-native-followup.md) traced
`szP2PLinkKey`/`usP2PKeyVer` to CBC message encryption and examined the candidate
proof verifiers. Those inspected consumer paths yielded no leaf/exporter binding. This bounded
negative result does not resolve the missing vendor trust prerequisite; do not
replace it with a guessed certificate-download URL. A public leaf alone may
reveal candidate fields, but cannot establish the issuer's device-association
guarantees.

Verification was source/asset inspection and document diff/whitespace checks;
no code or protocol was changed and no transport/authentication tests were run.
