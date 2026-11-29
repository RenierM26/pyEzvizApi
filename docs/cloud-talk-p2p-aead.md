# Private P2P v3 AEAD packet subset

This is **offline packet research**, not an authenticated P2P handshake,
discovery client, media transport or supported cloud Talk API.
See [native route evidence](cloud-talk-protection-options.md) for the distinct
P2P path and unresolved device identity/trust-chain requirements.

`streaming/cloud/_p2p_aead.py` uses the maintained
`cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305` implementation.
It does not implement a cipher or derive ad-hoc shared secrets.

## Layout and local safety policy

The traced native DTLS exporter label is `EXPORTER-devp2p-p2p-aead`.
A 64-byte result supplies two directional 32-byte keys. Client transmit uses
the first half, receive the second; server role reverses them.

For each packet, the 12-byte big-endian salt/counter header (`!IQ`) is both
the AEAD nonce and additional authenticated data. Ciphertext and the complete
16-byte authentication tag follow. There is no unprotected inner-data fallback.

The helper implements a deliberately stricter subset:

- Start a send counter at zero only for a **fresh authenticated key epoch**.
  Never reuse exporter material and send salt in another sender instance.
  No process-global key-reuse registry or handshake enforcement is claimed.
- Accept 1–1600 plaintext bytes per packet, matching the traced Talk wrapper
  bound. Empty media and oversized/untyped input are refused.
- Require explicit send salt, fixed peer salt and finite per-direction packet
  budgets. Never reset replay state when salts change. This avoids the native
  eight-salt eviction behavior locally, but does not repair a peer's state.
- Keep a 64-counter receive window with one-time out-of-order acceptance.
  Authentication completes before replay state changes or plaintext is returned.
  Forged high counters cannot move the window. Reflected send packets use the
  wrong directional key and fail authentication.
- Serialize counters, authentication and replay commits under one lock.
  Refuse before sender wrap; do not silently rekey or reconnect.
- An unexpected crypto-backend failure closes the local epoch. Invalid tags
  reject only that packet without poisoning the receive window.
- Explicit close drops cipher references. It does not promise key-memory
  zeroization in Python, close a network session or acknowledge remote teardown.

The constructor rejects equal directional keys. Native acceptance of broader
inputs is not proof that those inputs are safe. The fixed-salt profile needs
real device qualification before integration; multiple native socket/salt
patterns may require a separately bounded, non-evicting design.

## Tests and remaining integration

Synthetic tests use independently constructed AEAD packets, exercise both
directions, mutate every header/body/tag byte in a small packet, check wrong
keys/reflection, duplicate/reordered/old counters, maximum counter jumps,
nine attempted salt transitions, packet limits, concurrent sender/receiver
calls and unexpected backend failures.

The build-pinned `audit-p2p-aead` executes the retained native constructor,
initialization, Seal/Open, ChaCha20 and Poly1305 without cipher-output shims.
Its fixture contains 16 vectors, 456 named negative/boundary observations and
six initialization checks; an independent rerun reproduces that JSON exactly.
Both maintained `cryptography` and PyCryptodome implementations match the wire
vectors. Helper tests compare directly with that fixture, including expected
stricter-policy refusals, and persist fresh-key-epoch rejection without
replay-state poisoning in both directions.

This establishes native packet parity for this pinned build, not endpoint
authenticity, DTLS-exporter acquisition or camera interoperability. See the
route evidence for the exact reproducible command and limitations.

Before use with a camera, implement verified DTLS/exporter acquisition and
exact selected-camera binding; prove fresh keys on reconnect; qualify peer salt
behavior, P2P rendezvous/NAT transport, inner Talk framing, codec negotiation,
cancellation and remote termination. Do not treat a manufacturer CA, arbitrary
exporter bytes or a successful decrypt as proof of the selected device.
No public API imports or enables this helper.
