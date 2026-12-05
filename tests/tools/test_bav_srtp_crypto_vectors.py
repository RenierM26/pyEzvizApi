"""Frozen synthetic native observations, not execution of a proprietary binary.

The maintained-library oracle is recorded by the opt-in native audit. These
tests independently check its AES-CM/HMAC bytes and pin deliberate differences;
they do not introduce a fixed-index cipher into the SDK.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from Crypto.Cipher import AES
import pytest

FIXTURE = json.loads(
    (Path(__file__).parents[1] / "fixtures/stream/bav_srtp_native_crypto_vectors.json").read_text()
)
KEY = bytes.fromhex(FIXTURE["synthetic_key_hex"])


def derive(label: int, length: int) -> bytes:
    """RFC 3711, zero KDR; this fixture uses only 12-byte RTP headers."""
    seed = int.from_bytes(KEY[16:] + b"\0\0", "big") ^ (label << 64)
    # Expand the synthetic key with the AES-CM keystream, not ECB data encryption.
    aes = AES.new(KEY[:16], AES.MODE_CTR, nonce=b"", initial_value=seed)
    return aes.encrypt(bytes(length))


def encrypt(plain: bytes, index: int) -> bytes:
    ssrc = int.from_bytes(plain[8:12], "big")
    counter = (int.from_bytes(derive(2, 14), "big") << 16) ^ (ssrc << 64) ^ (index << 16)
    cipher = AES.new(derive(0, 16), AES.MODE_CTR, nonce=b"", initial_value=counter)
    body = plain[:12] + cipher.encrypt(plain[12:])
    return (
        body
        + hmac.new(derive(1, 20), body + (index >> 16).to_bytes(4, "big"), hashlib.sha1).digest()[
            :10
        ]
    )


@pytest.mark.parametrize("row", FIXTURE["rows"], ids=lambda row: f"seq-{row['seq']}")
def test_real_native_fixed_index_differs_from_standard_srtp(row: dict) -> None:
    plain = bytes.fromhex(row["plain_hex"])
    native = bytes.fromhex(row["native_protected_hex"])
    standard = bytes.fromhex(row["standard_protected_hex"])
    assert len(native) == len(standard) == len(plain) + 10
    assert native == encrypt(plain, 0)
    assert standard == encrypt(plain, row["seq"])
    assert (native == standard) == (row["seq"] == 0)
    # Authentication uses the same header/ciphertext and ROC=0 for these cases.
    # It cannot detect choosing the wrong sequence-derived decryption nonce.
    for packet in (native, standard):
        assert hmac.compare_digest(
            packet[-10:],
            hmac.new(derive(1, 20), packet[:-10] + b"\0" * 4, hashlib.sha1).digest()[:10],
        )


def test_fixture_records_rejection_boundaries_without_claiming_replay_safety() -> None:
    assert FIXTURE["build_id"] == "300ed56c35207ae5a7cdcfcf6a3fdeb16b252ee4"
    assert FIXTURE["native_duplicate"] == "accepted"
    assert FIXTURE["reference_duplicate"] == "rejected"
    assert [row["position"] for row in FIXTURE["tamper"]] == [1, 12, -1]
    assert all(row["native_status"] != 0 for row in FIXTURE["tamper"])
