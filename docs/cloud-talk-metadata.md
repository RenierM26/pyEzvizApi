# Private trusted-account Talk metadata adapter

This is an **offline-tested implementation**, not a captured live account
receipt, proof of current entitlement, relay-key authentication, or permission
to run Talk. The [explicit legacy route](talk-routes.md) now consumes it;
existing CLI and TLS smoke-probe behavior are unchanged. Its `streaming_token`
method obtains one separate HTTPS token only for a still-current receipt,
checking the account before and after the request. It reuses the smoke probe's
bounded, non-redirecting token request, not its caller-supplied inventory path.

## Gaps identified before implementation

- `EzvizClient._http_request` uses the mutable shared requests session, permits
  ordinary requests redirects, and can login/retry on HTTP 401. Its general
  API helper does not attest which session produced a returned dictionary.
- `_api_get_pagelist` can reauthenticate for API errors and merge multiple
  observations. `_DEVICE_PAGE_FILTER` does not currently request TTS.
- `get_vtm_info` has the correct channel-specific route, but uses the general
  HTTP helper, returns only `streamServerConfig`, and supplies no independent
  acquisition/account receipt. Merging that key into old routing would not
  establish a single observed binding.
- The offline provisioning selector's caller-provided epoch/timestamps are
  consistency inputs, not authentication. A JSON success code is insufficient.
- The existing `_tts_smoke` helper has suitable *transport* hardening: a new
  requests session, no environment proxies/netrc, verified TLS, no redirects,
  bounded HTTP/body handling. Its caller-supplied inventory is not a trusted
  metadata acquisition path.
- The client uses an `RLock` (`client.py` constructor); `export_token`,
  login/refresh, logout and transport recreation acquire that same lock.
  Logout has no universal generation counter: HTTP 401 returns without
  clearing credentials, and successful logout recreates transport but can
  retain the exported token values.

The new private `streaming/cloud/_tts_metadata.py` therefore owns the request
instead of wrapping an arbitrary JSON loader or accepting a trust boolean.
No changes to those existing helpers were necessary.

## Source verification of request contract

Retained source root (relative to this checkout):
`../pyEzvizApi/discovery/apk/out/ezviz-7.4.1-main/jadx/sources/`.
The following are source observations, not mock-derived endpoint claims:

- `com/ezviz/devicemgr/http/api/DeviceApi.java:62–70` declares
  **GET `v3/userdevices/v1/resources/{deviceSerial}`**, string `filter`
  query, `eibLine: ezviz` header, and `DeviceListResp` response.
- `com/ezviz/devicemgr/model/filter/DeviceFilter.java:67–88` joins the
  requested enum names with commas; `:123,136` define VTM and TTS.
- `com/videogo/pre/model/device/EZDeviceInitParamImp.java:35–40` includes
  **both VTM and TTS** in its all-filters array.
- `com/ezviz/devicemgr/data/datasource/impl/DeviceResourceInfoRemoteDataSource.java:164–186`
  calls that exact resource endpoint with the all-filters string.
- `com/ezviz/devicemgr/http/bean/DeviceListResp.java:59–66` carries TTS,
  VTM, deviceInfos and resourceInfos.
- `com/ezviz/devicemgr/util/Utils.java:1065–1069` binds each TTS row to its
  map-key device serial. The selected resource/VTM association is traced in
  [key provenance](cloud-talk-key-provenance.md).

Thus `filter=TTS,VTM` is a narrow composition of source-backed filter
parameters on a source-backed exact-resource route. The observed app caller
requests the *larger all-filters list*, not literally only this pair.
Current server acceptance of the minimal pair, base rows and TTS availability
on every deployment remains **unverified without live qualification**.
A missing section, unavailable endpoint or deferred result fails closed:
there is no account-wide fallback, cache merge or separate VTM-key refresh.

## Acquisition and receipt rules

`TtsMetadataSource(client).fetch(serial, channel, max_age_ms=...)` requires an
already signed-in SDK client. Construction does not perform I/O; fetch does.
It performs one GET against that client's allowlisted regional account API:

- Account token/region/profile/installation identity is copied under the
  client's reentrant lock, which remains held across acquisition and selection.
- A fresh requests session uses verified HTTPS, `trust_env=False`,
  `allow_redirects=False`, explicit app profile/session headers and
  `eibLine: ezviz`. It does not inherit shared client adapters, cookies, auth,
  proxies or weakened TLS settings. The hostname cannot come from the response.
- Five-second overall budget includes lock wait, DNS and response reads through
  the existing budgeted HTTP worker; decoded successful body limit is 1 MiB.
  Every non-200 response, redirect history, JSON/schema/key error and transport
  failure is rejected without login/retry. Duplicate JSON object members are
  rejected recursively, including escaped aliases and identical duplicate values;
  no last-wins interpretation can issue a receipt. Unsupported DER algorithm or
  curve OIDs are normalized at this adapter boundary. Bodies and exception
  chains are not included in raised errors.
- Exactly one matching device row is required. All returned resource rows
  must belong to that device, with unique nonblank IDs and unique positive
  ASCII decimal localIndex values (integer or canonical string).
- The selected channel must resolve to one resource ID with a valid 91-byte
  P-256 DER public key and version 1..255 in its VTM row. TTS is indexed by
  serial. Foreign map rows, contradictory embedded identities, deferred TTS/VTM
  and an explicitly nonfinal page are rejected.
- **Neighbor VTM keys need not exist or be valid**: only the selected channel's
  key is parsed. However malformed neighbor resource identity rows still
  reject the whole scoped observation. This is intentionally conservative;
  devices mixing non-camera resource index formats are not qualified by this
  adapter yet. No compatibility claim should erase that boundary.
- Binding includes device, channel, resource, full relay tuple/capability,
  key/version, opaque account epoch, acquisition time and expiry. The public
  key comes from VTM, not the TTS publicKey property.
- An epoch is minted internally and changes when a keyed fingerprint of
  account/session/refresh token, region, profile or feature code changes, or
  when the SDK's HTTP session object is replaced. No token-derived digest is
  returned; the process-local fingerprint and account state stay private.
- Times are **process-local monotonic milliseconds**, not Unix timestamps.
  Required `max_age_ms` is application freshness policy, not a fabricated
  server key TTL. Acquisition starts before HTTP, so request latency consumes
  freshness. A slow response cannot issue an already-expired receipt.

`require_current(receipt)` checks the exact latest issued object, current
account epoch and freshness without HTTP. Clones/deserialized snapshots and
other source instances are not accepted as receipts. Every fetch attempt
revokes the prior receipt before deadline or account-lock acquisition, even if
it fails; a failed current check revokes its observed generation. A successful
refresh cannot extend an old receipt. Local trust state has a separate short-held
lock and monotonically increasing generation. `invalidate()` does not acquire the
account lock or check a request deadline: an exhausted deadline or contended/
failing account lock cannot prevent revocation. Acquisitions already in flight
or waiting for the account lock cannot publish after their generation is revoked.
A delayed failure cannot overwrite a newer generation's receipt. No local-state
lock is held over account-lock waits, HTTP, or key parsing.
Use `require_same_tts_key_binding(old, new, now_ms=...)` to decide whether a
new receipt matches an existing negotiation; changed key/version/route requires
a new negotiation, never silent rotation.

## Explicit limits and integration requirements

- This is a point-in-time account observation, **not a live account lease**.
  A caller must recheck immediately before consuming it; this module does not
  hold the account lock over subsequent media/control operations.
- Successful SDK logout/close-session transport recreation is detected.
  A remote revocation, logout returning 401 with unchanged local state, or
  a change-and-restoration of identical state entirely between checks cannot
  be inferred from the current client API. Call `source.invalidate()` before
  application logout/account replacement or on a known revocation, or discard
  the source. Fully automatic coverage requires a client-wide lifecycle
  generation/hook; that existing-file change is outside this adapter.
- Fresh HTTPS retrieval proves which account request supplied the data,
  **not** that the service's cached VTM key is current for a real relay.
  There is no recovered certificate-like binding between VTM key and TTS host.
- Broad vendor domains, custom CA/proxy environments and undocumented API
  origins are deliberately unsupported rather than inherited implicitly.
- No Talk token, camera connection, START/STOP, media, or protection context
  is created here. Existing hardware/release gates remain unchanged.

## Offline verification

Tests patch `requests.Session.send`, retaining real request preparation,
header/profile construction, the bounded HTTP worker, JSON parsing and snapshot
selection. All identities/keys are synthetic. They cover hardened wire options,
redirect/auth/status failure without retry, malformed and oversized bodies,
unsafe origins/path inputs, account changes before/during/after acquisition,
transport recreation/logout, lock ownership, expiry/clock rollback, failed
refresh invalidation, foreign/duplicate identities, selected-channel key
choice, and redacted object/error representations. Raw-body tests reject nested
and escaped duplicate members. Deterministic thread barriers exercise invalidation
during HTTP and after key selection while the account lock is held, and before
a queued fetch acquires it. Delayed failed fetches/current checks cannot revoke a
newer successful receipt. Expired inherited deadlines and failing account locks
cannot suppress invalidation.
Real DER mutations exercise both unsupported algorithm and curve OID failures.

Scoped pytest, Ruff and mypy checks are required for this module. These mocks
do not verify current server availability, TLS certificates on a live endpoint
or actual camera/relay compatibility.
