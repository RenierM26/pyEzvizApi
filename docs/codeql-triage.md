# CodeQL triage — 2026-11-08

Reviewed against merged library `7ffec8d` (PR #414). The 16 open alerts
are dispositioned individually, **not fixed by replacing camera wire algorithms**.
No query, path, severity, workflow or quality gate is disabled. GitHub alert
state is authoritative; inline `codeql`/`lgtm` comments do not close these alerts.

## Alert ledger

Numbers link to this repository's Security → Code scanning alerts.

| Alerts | Disposition | Evidence and reason |
| --- | --- | --- |
| [2880](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/2880) | False positive (exposure) | `fresh_local_sdk_receiver_port` briefly binds IPv4 wildcard **without listen/connect**, then closes. It must match the external SDK's bind scope. `tests/streaming/test_stream_selection.py::test_fresh_sdk_port_matches_wildcard_scope_without_listening` fails if listen/connect is attempted and verifies closure. This does not excuse any future listener. |
| [1502](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/1502), [1503](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/1503), [1504](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/1504), [1505](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/1505) | False positive (intentional ownership boundaries) | Native worker/cleanup catches preserve the primary failure, retain cleanup failures, publish completion and release ownership. Narrowing to `Exception` loses cancellation/process-control failures. `tests/streaming/test_native_stream.py` tests KeyboardInterrupt, SystemExit, GeneratorExit, CancelledError, a custom BaseException, primary+cleanup failures, interrupted reads and iterator construction. They are not general application-level blanket catches. |
| [425](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/425) | Won't fix — protocol limitation | AES-ECB unwraps the camera's 32-byte ECDH session key. Input/key lengths are checked; replacing ECB locally cannot interoperate. Synthetic handshake/session tests in `tests/streaming/local/test_local_stream_ecdh.py` verify this wire contract and authenticated decoding. |
| [428](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/428), [429](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/429), [430](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/430), [431](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/431), [432](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/432), [2879](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/2879) | Won't fix — protocol limitation | AES-ECB decodes the vendor's encrypted media blocks/prefixes, including IDMX AAC. Existing known-byte, chunk-boundary and malformed-input controls in `tests/streaming/media/` and stream conformance tests enforce the format. This is not an endorsement of ECB for new encryption or proof of media authenticity. |
| [422](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/422) | Won't fix — protocol limitation | Channel-99 shared-key derivation uses the vendor's exact MD5 chain. `tests/fixtures/longlink_native.json` and `tests/push/test_longlink*.py` compare synthetic native-reference outputs. A different hash/KDF cannot interoperate. TLS/HMAC do not make the derivation cryptographically modern. |
| [423](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/423) | Won't fix — protocol limitation | Legacy RTSP Digest MD5 (RFC 2069), not a stored-password hash. RTSP auth tests verify challenge/response and bounded socket ownership. A local KDF replacement would break authentication; this does not claim plaintext RTSP is confidential. |
| [424](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/424), [434](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/434) | Used in tests | Synthetic HCNetSDK password derivation and ECDH encryption fixture generation; no account password/key or production password storage. These deliberately reproduce the legacy camera protocol. |

## Scope and reconsideration

Nine runtime crypto findings are accepted interoperability constraints, not false
positives or repaired vulnerabilities. Two additional crypto findings are test
fixtures. Five findings concern deliberate non-exposure/exception boundaries.
Reopen the corresponding alert if a supported modern wire protocol becomes
available, these helpers become general-purpose crypto, the reservation begins
listening, or cleanup stops propagating/recording errors. New unrelated findings
remain actionable; do not dismiss future alerts by rule name alone.


## SD helper extraction (PR #419)

Alert [2882](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/2882)
is the relocated IDMX AAC decrypt call from accepted alert 2879, now in
`streaming/media/crypto.py::decrypt_aac_access_unit`. The body is AST-identical
apart from its name; no key, cipher, mode or transform changed. Apply the same
previously accepted **won't fix — vendor protocol limitation** disposition, not
a false-positive or security-fix claim. The new SD caller uses that same native
block format. Known-byte AAC controls and retained recording wheel decoding
verify interoperability; neither authenticates ciphertext nor modernizes ECB.

## International Channel-99 recovery (PR #517)

Alert [2991](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/2991)
reports the MD5 of the HTTPS session token used as input to Channel-99's
native shared-key derivation in `push/longlink/auth.py::authenticate`.
The calculation is unchanged from main and matches the wire operation
already dispositioned in alert
[158](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/158);
alert 422 covers the downstream derivation. The disposition is
**won't fix — vendor protocol constraint**, not a false positive or a
cryptographic fix. Substituting a different digest breaks the handshake.
The persisted session fingerprint still uses SHA-256.

Synthetic native vectors in `tests/fixtures/longlink_native.json` cover the
shared-key and authentication-frame format. The offline replays in
`tests/push/test_channel99_recovery.py` cover the handshake with rotated
credentials and reuse of the saved device ID. These tests establish protocol
compatibility, not modern cryptographic security. Reconsider if the vendor
supports a stronger protocol or this digest gains a use outside the legacy
handshake. No query or quality gate is disabled.

## Ordinary Talk (PR #498)

Alert [2935](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/2935)
reports the AES-256-ECB **encryption** of exactly 32 session-key bytes in
`streaming/cloud/_tts_protection.py::_encode_request`. This is the request-side
counterpart of the accepted native unwrap constraint in alert 425, not a new
cryptographic design. The disposition is **won't fix — vendor protocol
limitation**, not a false positive or a repaired vulnerability. Replacing the
mode locally breaks the native wire contract.

`tests/streaming/test_tts_protection.py::test_both_native_build_fingerprints`
compares complete synthetic envelopes against the recorded hashes from two
native builds in `tests/fixtures/stream/tts_protection_native_vectors.json`.
Separate loopback route tests verify that relay use requires the literal
`allow_legacy_relay=True` opt-in and refuses absent device-media negotiation.
These checks establish compatibility and admission behavior, not modern
confidentiality, full-ciphertext integrity or selected-camera authentication.
The legacy route's unbound peer key and CRC-text MAC limitations remain in
[Talk routes](talk-routes.md). The incomplete P2P/DTLS route is not enabled.
Reconsider this disposition if the vendor offers a supported stronger format,
this helper is reused for general-purpose encryption, or the opt-in gate changes.
No security query, path, severity or workflow is disabled.

Alert [2936](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/2936)
reports TLS 1.0/1.1 as allowed by `TtsTlsIO` despite its pre-handshake TLS 1.2
minimum. The disposition is **false positive — enforced TLS floor**. The alert
persists with an explicit conditional assignment, so changing the policy just
to satisfy analysis is not justified. The adapter retains stricter defaults,
requires certificate verification and enables hostname checking before wrapping
the socket; it accepts no caller-supplied context.

`tests/streaming/test_tts_tls_io.py::test_secure_context_policy` substitutes a
weak minimum, TLS 1.2 and TLS 1.3 and verifies the floor after a real handshake.
`test_legacy_only_tls_peer_is_rejected` uses deliberately weak, loopback-only
TLS 1.0/1.1 server contexts and synthetic certificates. Even with legacy ciphers
allowed on both test peers, each handshake fails with `UNSUPPORTED_PROTOCOL`,
the client socket closes, and its minimum is raised to TLS 1.2. These insecure
server settings are negative fixtures only, not production configuration.
Certificate and hostname failure cases are independently covered. Reopen this
alert if the floor or verification flags are removed, context ownership changes,
or legacy-only handshakes succeed. This is not a camera interoperability test
or a claim that an exploitable TLS downgrade was repaired.

The remaining findings are addressed in source rather than by blanket dismissal:
state-changing test operations and waits run outside assertions; protocol methods
use descriptive abstract contracts; the synthetic peer explains expected
disconnects and catches ordinary exceptions only.


## EZIoT device renewal

The opt-in C1C adapter in `selfhosted/_ecdh.py` follows the EZIoT wire
format (`ez_iot_os` revision `e2efc021`,
`eziot/core/link/{lbs_transport,ezdev_ecdh_support,ase_support}.c`). Its
low-iteration PBKDF2 label wrapper, MD5-derived master and fixed GCM nonce
are **legacy protocol limitations**, not modern password storage or secure
transport design. In particular, fixed-nonce reuse is not made safe by the
HMAC or fresh ECDH exchange. Changing these fields locally breaks firmware
compatibility. The module must not be reused for general-purpose encryption.

The adapter is disabled by default and requires registered-device opt-in;
it accepts renewal of an existing identity, not provisioning. Synthetic
`tests/selfhosted/test_ecdh.py` controls validate bad tags/points/proofs,
identity binding, stale keys, replay and preservation of classic behavior.
The separately authorized direct-HTTPS receiver requires TLS 1.2+ and a
pinned peer address, but that does not upgrade the LBS/DAS authentication
transport. Keep it on an isolated trusted LAN; no internet-security claim
or blanket CodeQL suppression is justified. Any new alert still needs
individual review against these boundaries.


Current PR findings [2996](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/2996)
(production derivation) and
[2997](https://github.com/RenierM26/pyEzvizApi/security/code-scanning/2997)
(synthetic peer) flag that MD5 use. They remain open for maintainer review;
this documentation is not a dismissal or acceptance of the production risk.
The test uses generated ephemeral secrets and deliberately implements the
firmware's derivation independently. Neither changing the hash nor hiding it
from analysis would be a valid compatibility fix.
