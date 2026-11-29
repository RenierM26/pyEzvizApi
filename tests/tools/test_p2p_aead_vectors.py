"""Frozen synthetic native observations; CI needs neither APKs nor Unicorn.

These tests independently reproduce the real native audit's packet bytes with
two maintained libraries. They do not execute the native binary or a handshake.
"""

from __future__ import annotations

import json
from pathlib import Path
import struct

from Crypto.Cipher import ChaCha20_Poly1305
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
import pytest

FIXTURE = json.loads(
    (Path(__file__).parents[1] / "fixtures/stream/p2p_aead_native_vectors.json").read_text()
)
KEY = bytes.fromhex(FIXTURE["synthetic_exporter_hex"])
MAX_COUNTER = (1 << 64) - 1


@pytest.mark.parametrize("row", FIXTURE["rows"])
def test_native_ciphertext_and_full_tag_match_independent_libraries(row: dict) -> None:
    plain, wire = bytes.fromhex(row["plain_hex"]), bytes.fromhex(row["wire_hex"])
    key = KEY[32:] if row["role"] else KEY[:32]
    nonce = struct.pack(">IQ", row["salt"], row["counter"])
    assert wire[:12] == nonce
    assert len(wire) == len(plain) + 28
    assert wire[12:] == ChaCha20Poly1305(key).encrypt(nonce, plain, nonce)
    assert ChaCha20Poly1305(key).decrypt(nonce, wire[12:], nonce) == plain
    other = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    other.update(nonce)
    body, tag = other.encrypt_and_digest(plain)
    assert wire == nonce + body + tag
    assert row["next_counter"] == (row["counter"] + 1) & MAX_COUNTER


@pytest.mark.parametrize("base", FIXTURE["tamper_bases"])
def test_every_header_body_and_tag_byte_is_authenticated(base: dict) -> None:
    role = base["role"]
    wire = bytes.fromhex(base["wire_hex"])
    plain = bytes.fromhex(base["plain_hex"])
    key = KEY[32:] if role else KEY[:32]
    cipher = ChaCha20Poly1305(key)
    assert cipher.decrypt(wire[:12], wire[12:], wire[:12]) == plain
    for position in range(len(wire)):
        changed = bytearray(wire)
        changed[position] ^= 1
        with pytest.raises(InvalidTag):
            cipher.decrypt(bytes(changed[:12]), bytes(changed[12:]), bytes(changed[:12]))
        failed = next(
            c for c in FIXTURE["checks"] if c["case"] == f"direction-{role}-tamper-byte-{position}"
        )
        recovered = next(
            c
            for c in FIXTURE["checks"]
            if c["case"] == f"direction-{role}-valid-after-tamper-{position}"
        )
        assert failed["status"] == -4
        assert failed["failure_replay_state_unchanged"]
        assert recovered["status"] == 0
    for wrong_key in (KEY[:32] if role else KEY[32:], bytes(x ^ 0x80 for x in key)):
        with pytest.raises(InvalidTag):
            ChaCha20Poly1305(wrong_key).decrypt(wire[:12], wire[12:], wire[:12])


@pytest.mark.parametrize("role", [0, 1])
def test_native_replay_and_lifecycle_limitations_are_not_hidden(role: int) -> None:
    prefix = f"direction-{role}-"
    checks = [c for c in FIXTURE["checks"] if c["case"].startswith(prefix)]
    replay = [c["status"] for c in checks if "-replay-counter-" in c["case"]]
    assert replay == [0, -5, 0, -5, -5, 0, -5, 0, -5, 0, -5, 0]
    for suffix, status in {
        "salt-1-before-eviction": -5,
        "forged-ninth-salt": -4,
        "salt-1-after-forgery": -5,
        "salt-9-authenticated": 0,
        "salt-1-after-eviction": 0,
        "max-counter": 0,
        "wrapped-counter": -5,
        "old-record-fresh-same-key": 0,
        "old-record-new-key": -4,
        "new-record-new-key": 0,
        "wrong-key": -4,
        "wrong-direction": -4,
        "small-capacity": -3,
        "seal-small-capacity": -3,
        "truncated-tag": -4,
        "trailing-byte": -4,
    }.items():
        check = next(c for c in checks if c["case"] == prefix + suffix)
        assert check["status"] == status
    wrap = next(
        c for c in checks if c["case"] == prefix + "counter-wrap-reuses-nonce-and-ciphertext"
    )
    assert wrap["observed"] is True
    assert all(
        c["failure_replay_state_unchanged"]
        for c in checks
        if c.get("status", 0) < 0 and "seal-small-capacity" not in c["case"]
    )


def test_fixture_provenance_scope_and_shims() -> None:
    assert FIXTURE["build_ids"] == [
        "300ed56c35207ae5a7cdcfcf6a3fdeb16b252ee4",
        "b9b0bd9d70621334ef6e6ab356f217a1b8657ab8",
    ]
    assert bytes(range(64)) == KEY
    assert "no handshake or transport" in FIXTURE["scope"]
    assert FIXTURE["shims"] == ["DebugString", "getpid", "memcpy", "memset"]
    assert FIXTURE["native_functions_executed"] == sorted(
        [
            "mbedtls_chachapoly_init",
            "mbedtls_chachapoly_setkey",
            "mbedtls_chachapoly_encrypt_and_tag",
            "mbedtls_chachapoly_auth_decrypt",
            "mbedtls_chacha20_update",
            "mbedtls_poly1305_update",
        ]
    )
    assert len(FIXTURE["checks"]) == 456
    assert len(FIXTURE["rows"]) == 16
    assert len(FIXTURE["tamper_bases"]) == 2
    assert FIXTURE["uninitialized_and_short_key_checks"] == 6
