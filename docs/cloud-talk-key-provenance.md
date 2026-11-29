# Ordinary Talk key provenance: offline reconstruction

This records **where the app obtains key material**, not proof that a current
account, relay or camera has authenticated any supplied key. It complements
[media](cloud-talk-media.md), [protection](cloud-talk-protection.md) and
[lifecycle](cloud-talk-lifecycle.md). All investigation and tests were offline.
No credentials, private keys, camera data or proprietary binaries are included.

## Key sources are different

| Material | App source | Scope |
| --- | --- | --- |
| Client public/private pair | Native `generateECDHKey`, persisted as `EcdhKeyInfo` in global MMKV | App-global, not generated per Talk relay/device |
| Ordinary Talk server public key + version | Selected **camera VTM** `publicKey` | Camera/resource metadata, passed through `InitParam.vtduServer*` |
| Ordinary Talk relay address/ports/TLS capability | Selected device TTS metadata, with app regional fallback | Device/relay selection, separate from the VTM key |
| QoS Talk key | `qosTalkInfo.publicKey` -> `QoSTalkParam` | Separate protocol; not the ordinary Talk key |

The presence of a `publicKey` property in a TTS model does **not** establish
that ordinary Talk uses it. The traced ordinary creator reads the camera's
VTM key. Do not use a neighboring resource key or copy the QoS key.

## Authenticated metadata chain

The retained 7.4.1 full Java sources provide the account/API chain:

1. `DeviceDataRemoteEzviz.getVTMInfo(deviceSerial, channelNo)` calls
   `PlayDeviceApi.getVTMInfo`; channel 0 becomes 1.
2. Retrofit annotation: **GET `v3/streaming/vtm/{deviceSerial}/{channelNo}`**.
   `VTMInfoResp.streamServerConfig` contains the `publicKey.key` and
   `publicKey.version` pair.
3. `DeviceDataRemoteEzviz` constructs that API with `zd.d` ->
   `RetrofitFactory.c()` -> client type 1 / account domain.
   `EzvizHttpClient` installs `EzvizHttpInterceptor`.
   Its GET path adds **sessionId from `LocalInfo.C()`** and account area;
   it uses the configured account HTTPS origin and normal OkHttp TLS defaults.
   HTTP 401 can trigger the existing account session-refresh path.
4. `vtmInfoToPlay` copies key and version together.
   `PlayDataInfoToCameraConverter.updateVtmInfoRemote` fetches using the
   selected play-device serial and stream channel, copies both into
   `PlayDeviceVTMInfo`, then updates that `IPlayDataInfo`.
5. `PlayDataInfo.updateVtmInfo` writes the pair to the selected
   `cameraInfo.cameraInfo.vtmInfo.publicKey`.
   `PlayDataInfo.getPublicKey` reads this same camera object;
   `PlayDataInfoToCameraConverter.getVtmInfo` exposes it to the stream library.

The inventory alternative is source-backed, not inferred from the SDK's
playback code:

- `com.ezviz.devicemgr.util.Utils.loadRespToResourceInfoExt` reads
  **`resp.VTM.get(resourceInfoExt.getResourceId())`**, assigns that
  resource ID to the VTM row and attaches it to the same resource.
- `Utils`'s persistence path also sets each VTM row's resource ID from
  the map key before inserting it.
- `CameraInfo.getVtmInfo/setVtmInfo` delegate to its `ResourceInfoExt`.
- `PlayDataInfo.getLocalIndex` reads the selected camera's
  `ResourceInfoExt.resourceInfo.localIndex`;
  `ResourceInfoMgr.getResourceInfo(deviceSerial, localIndex)` queries
  that pair. In `DeviceResourceInfoLocalDataSource.getResourceInfo`, the
  Realm query explicitly combines `equalTo("deviceSerial", deviceSerial)`
  with `equalTo("localIndex", localIndex)`. The selected resource's
  `resourceId`, **not device serial**, indexes VTM. Device TTS is separately indexed by device serial.

These are authenticated-request **code paths**, not an independently
authenticated current response. A JSON `meta.code=200`, plausible hostname,
matching resource ID or valid EC point does not establish provenance alone.
The trusted HTTP caller must retain the account/session epoch, request
identity and acquisition time. No such current live receipt was acquired here.

## Address-backed ordinary consumer

ELF addresses use the S64 build ID in [media](cloud-talk-media.md).
DEX offsets are byte offsets in 7.6.9.1104 `classes23.dex`, not ELF addresses.

The default JADX output skipped `InitParamCreator.createIntercom`. A second
offline decode with `--show-bad-code --comments-level debug` exposed it, but
produced a wrong Java null-check condition. The following claims therefore
use **DEX instructions**, not that misleading decompiled condition:

- `0x24aa72–0x24aa84`: selected `CameraParam.getVtmInfo().getPublicKey()`.
- `0x24ab38–0x24ab50`: require config nonnull, `getEcdh()==true`,
  public-key object nonnull.
- `0x24ab54–0x24ab7e`: Android Base64.DEFAULT decode of key, then
  `Utils.copyByteArray` into `InitParam.vtduServerPublicKey`.
- `0x24ab84–0x24ab8c`: the SAME public-key object's version goes into
  `vtduServerKeyVersion`.
- `0x24ab90–0x24aba6`: `supportEcdhV2("3", "6")` sets
  `iLinkEncryptV2`. Capability text is distinct from key presence.

Native field-name cache and values:

| Java field | JNI name/cache address | INIT_PARAM destination |
| --- | --- | --- |
| vtduServerPublicKey | `0x193a94–0x193aac`, cache +0x2b8 | +0x3e0 |
| vtduServerKeyVersion | `0x193ab8–0x193ad0`, cache +0x2c0 | +0x3dc |
| iLinkEncryptV2 | `0x193adc–0x193af4`, cache +0x2c8 | +0x12c |

`getInitParamValue` checks the byte array length equals **91**
(`0x197534–0x197538`), copies it at `0x197558–0x19757c`,
then reads version at `0x197594–0x1975b0` and V2 at
`0x1975b4–0x1975d0`.

`EZStreamClientProxy::startVoiceTalk` reads precisely those offsets at
`0x1d4d14–0x1d4d20`, passes the key pointer and fixed length 91 at
`0x1d4d44–0x1d4d4c`, through `EZVoiceTallk::startVoiceTalk`
(`0x20c764–0x20c80c`) into `EZTTSClient::startVoiceTalk`
(`0x209578`). The latter calls `TTSCLN_SetTalkEcdhEncry` at
`0x2096c4` with that key, version and V2 flag.

**The relay hostname is not part of this key-setting call.** The app assumes
the authenticated camera VTM key applies to the separately selected ordinary
Talk service; there is no recovered certificate-like signature binding the
VTM EC key to a particular TTS hostname.

## Client keypair lifecycle

`StreamClientManager.getEcdhKey` is corroborated by DEX
`0x252774–0x2527f2`:

- Load `MMKV_KEY_ECDH_KEY` from `GlobalHolder.globalInfos`.
- Reuse while `time + 7,776,000,000 >= now`: **90 days**, inclusive.
- Missing/older -> native `generateECDHKey`.
- Generation success -> copy public/private arrays and lengths into
  `EcdhKeyInfo`, timestamp defaults to current milliseconds, persist.
- Generation failure -> **return the previous object, even if stale**;
  return null when no old object exists.

`GlobalHolder.globalInfos` uses one fixed MMKV ID, unlike the account-keyed
user-parameter store. `StreamClientManager.onLogout` does not clear this
key entry; the conclusion is limited to this inspected logout method, not
all possible app data-reset actions.

Initialization calls `setClientECDHKey` only with enabled ECDH and a
nonnull pair. S64 JNI `0x1a605c` forwards both arrays and explicit lengths;
`ezplayer_setClientECDHKey` `0x2566a0` invokes
`ECDHCryption_SetPBKeyAndPRKey` at `0x256704` and
`CASClient_SetClientPublicAndPrivateKey` at `0x256724`.
This is global client identity, **not a per-camera server-key fetch**.
Real key derivation/primitive parity belongs to the protection audit.

## Absent, stale and mismatched material

Observed app behavior is not a recommended SDK policy:

- Missing ECDH config or camera key leaves default 91 zero bytes / version 0.
- `Utils.copyByteArray` copies `min(source.length, destination.length)`:
  short keys are zero-padded and long keys truncated by the Java buffer.
  JNI's 91-byte-array check alone is therefore **not DER/point validation**.
- `TTSCLN_SetTalkEcdhEncry` `0x22eb88–0x22eba0` rejects null
  session/key, zero length, or a version whose **low byte is zero**.
  Other oversized/signed versions can truncate; successful setup stores one
  byte at `0x223340`.
- `TalkSetEcdhEncry` returns -2 when master-key generation fails
  (`0x2232a0–0x2232ac`). Key-setup failure is only logged by the
  ordinary caller at `0x2096c8–0x2096dc`; startup continues.
  This is not a fail-closed authenticity guarantee.
- Ordinary `createIntercom` does not invoke the separate
  `checkVtmInfo` age-refresh helper. That helper is used by device
  playback creation; its backup-VTM refresh timing must not be promoted
  to a Talk server-key TTL.
- Intercom's inspected retry handles **30002** once, only with existing
  TTS info, by refreshing TTS routing; it does not explicitly refresh VTM
  key/version on a key mismatch. In the older full app provider this TTS
  refresh reads regional `ConfigurationRepository.getServerInfo`, not a
  new camera key. No automatic version-mismatch key-refresh policy was
  found on this ordinary path.
- Capability `supportEcdhV2("3","6")` checks token "3" normally; for
  non-CN child devices it requires token "6" on both child and parent.
  Do not treat any nonempty capability string as support.

## Bounded offline SDK implementation

New private `_tts_provisioning.py` implements the **stricter policy**, not
those unsafe app fallbacks. It never fetches, logs in, opens a socket or
enables any existing Talk probe.

`select_tts_key_snapshot` selects one exact device TTS row and one exact
serial/localIndex resource -> VTM row from the same successful observation.
It rejects duplicate resources/devices, missing keys, invalid/noncanonical
Base64, noncanonical/non-P256 DER, keys not exactly 91 bytes, and versions
outside 1..255. It uses neither TTS.publicKey, a neighboring camera, nor a
regional fallback.

An opaque account/session epoch and observation/deadline times are required
caller inputs. They are **not evidence of authentication**. No server key
TTL is invented. `require_same_tts_key_binding` fails on expired or
future-dated observations, account/session changes, channel/resource/device
changes, any relay endpoint/capability change, and key/version changes.
Refreshing metadata never silently extends an old snapshot's validity or
rotates an active protection context. Keys, identifiers and account epoch
are hidden from object representations; errors contain no response content.

Offline verification: **47 tests passed**, scoped Ruff check passed.
Tests use synthetic deterministic EC keys and metadata, including a
deliberately different TTS.publicKey and neighboring camera keys.

## Remaining boundary

The Java -> JNI -> ordinary consumer and authenticated endpoint provenance
are traced. Current account entitlement, a fresh authenticated observation,
key validity against a selected real relay, and real camera media exchange
were **not** independently established. Those cannot be proven by an
offline dictionary parser or by supplying one's own expected key.

This is not a declaration that every G1 deployment gate is closed.
It closes the source-provenance ambiguity and provides tested local
anti-misbinding policy without weakening the existing live gates.
