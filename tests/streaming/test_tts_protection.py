"""Offline native crypto parity and deliberately stricter two-context model."""

from __future__ import annotations

# ruff: noqa: PLR2004 -- exact protocol byte assertions
import base64
import hashlib
import json
from pathlib import Path

from Crypto.Cipher import ChaCha20
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import TtsStartReply
from pyezvizapi.streaming.cloud._tts_protection import (
    MAX_BODY,
    OfflineTtsProtection,
    _decode_data,
    _decode_request,
    _encode_data,
    _encode_request,
    _mac,
    _metadata,
)
from pyezvizapi.streaming.local.ecdh import (
    _ezviz_local_sdk_ecdh_verification_input,
    derive_ezviz_local_sdk_ecdh_shared_secret,
)

CASES = json.loads(
    (Path(__file__).parents[1] / "fixtures/stream/tts_protection_native_vectors.json").read_text()
)["cases"]
CLIENT = ec.derive_private_key(7, ec.SECP256R1())
COMMAND = ec.derive_private_key(11, ec.SECP256R1())
DEVICE = ec.derive_private_key(19, ec.SECP256R1())
KEY = bytes(range(32))
DEVICE_KEY = bytes(range(32, 64))


def pub(key):
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def model():
    result = OfflineTtsProtection(CLIENT, pub(COMMAND), pub(DEVICE), 7, 9)
    result.start_request(b"synthetic start", session_key=KEY)
    return result


def embedded(**kwargs):
    return _encode_request(
        kwargs.get("peer", DEVICE),
        pub(CLIENT),
        kwargs.get("version", 9),
        kwargs.get("key", DEVICE_KEY),
        b"",
    )


def reply(body=None):
    if body is None:
        body = b"ecdh=" + base64.b64encode(embedded()) + b";audio_code_value=7;"
    return TtsStartReply(6, 1, 0, _encode_data(KEY, 1, body))


@pytest.mark.parametrize("case", CASES)
def test_both_native_build_fingerprints(case):
    plain = bytes(i % 251 for i in range(case["length"]))
    if case["kind"] == "request":
        wire = _encode_request(CLIENT, pub(COMMAND), 7, KEY, plain)
        key, decoded = _decode_request(COMMAND, pub(CLIENT), 7, wire)
        assert key == KEY and decoded == plain
    else:
        sequence = case["sequence"]
        # Wrap-to-zero is native behavior, deliberately rejected by the model.
        if sequence == 0:
            with pytest.raises(PyEzvizError):
                _encode_data(KEY, sequence, plain)
            # Native fingerprint still independently checked with nonce-zero crypto.
            header = b"$\x02\x00" + len(plain).to_bytes(2, "big") + b"\x00" * 6
            ciphertext = ChaCha20.new(key=KEY, nonce=b"\x00" * 12).encrypt(plain)
            wire = header + ciphertext + _mac(KEY, header, ciphertext)
        else:
            wire = _encode_data(KEY, sequence, plain)
            assert _decode_data(KEY, 0, wire) == (sequence, plain)
        if not case["verify_session"]:
            master = derive_ezviz_local_sdk_ecdh_shared_secret(CLIENT, pub(COMMAND))
            wire = wire[:-32] + _mac(master, wire[:11], wire[11:-32])
    assert hashlib.sha256(wire).hexdigest() == case["sha256"]


def test_two_context_transition_and_media_counter():
    state = model()
    assert not state.media_active
    assert state.accept_start(reply()) == b"audio_code_value=7;"
    assert state.media_active
    wire = state.encode_device_data(b"audio")
    assert int.from_bytes(wire[7:11], "big") == 2  # Never reuse request nonce 1.
    assert _decode_data(DEVICE_KEY, 1, wire) == (2, b"audio")
    assert state.decode_device_data(_encode_data(DEVICE_KEY, 2, b"response")) == b"response"
    assert "key" not in repr(state)
    state.close()
    assert not state.media_active


@pytest.mark.parametrize(
    "body",
    [
        b"audio_code_value=7;",
        b"ecdh=;",
        b"ecdh=!;",
        b"ecdh=AA==;",
        b"ecdh=" + b"A" * 341 + b";",
        b"ecdh=AA==;ecdh=AA==;",
        b"ecdh=AA==",
        b"ecdh=AA==;;",
        b"ecdh=AA==;x=1;x=2;",
        b"ecdh=AA==;x=\x00;",
        b"x_ecdh=AA==;",
        b"ecdh= AA==;",
    ],
)
def test_metadata_failure_poisoned(body):
    state = model()
    with pytest.raises(PyEzvizError):
        state.accept_start(reply(body))
    assert not state.media_active
    with pytest.raises(PyEzvizError):
        state.accept_start(reply())


@pytest.mark.parametrize(
    "kwargs",
    [
        {"peer": COMMAND},
        {"version": 8},
        {"key": KEY},
    ],
)
def test_pinned_identity_version_and_distinct_key(kwargs):
    state = model()
    body = b"ecdh=" + base64.b64encode(embedded(**kwargs)) + b";"
    with pytest.raises(PyEzvizError):
        state.accept_start(reply(body))
    assert not state.media_active


@pytest.mark.parametrize("mutation", ["trailer", "truncated", "extra", "marker", "extension"])
def test_strict_inner_rejection(mutation):
    wire = _encode_data(KEY, 2, b"synthetic")
    if mutation == "trailer":
        wire = wire[:-1] + bytes([wire[-1] ^ 1])
    elif mutation == "truncated":
        wire = wire[:-1]
    elif mutation == "extra":
        wire += b"x"
    elif mutation == "marker":
        wire = b"!" + wire[1:]
    else:
        wire = wire[:2] + b"\x01" + wire[3:]
    with pytest.raises(PyEzvizError):
        _decode_data(KEY, 0, wire)


@pytest.mark.parametrize("header", [(2, 1, 0), (6, 2, 0), (6, 4, 0), (6, 1, 1), (8, 1, 0)])
def test_outer_reply_rejection(header: tuple[int, int, int]) -> None:
    state = model()
    with pytest.raises(PyEzvizError):
        state.accept_start(TtsStartReply(*header, reply().body))
    assert not state.media_active


def test_replay_and_rekey_fail_closed():
    state = model()
    state.accept_start(reply())
    wire = _encode_data(DEVICE_KEY, 2, b"synthetic")
    state.decode_device_data(wire)
    with pytest.raises(PyEzvizError):
        state.decode_device_data(wire)
    assert not state.media_active
    with pytest.raises(PyEzvizError):
        state.start_request(b"restart")
    state = model()
    state.accept_start(reply())
    with pytest.raises(PyEzvizError):
        state.accept_start(reply())
    assert not state.media_active


def test_media_before_activation_fails_closed():
    state = model()
    with pytest.raises(PyEzvizError):
        state.encode_device_data(b"audio")
    with pytest.raises(PyEzvizError):
        state.accept_start(reply())


def test_wrong_session_key_and_counter_exhaustion():
    with pytest.raises(PyEzvizError):
        _decode_data(DEVICE_KEY, 0, _encode_data(KEY, 2, b"audio"))
    for sequence in (0, -1, 2**32, True):
        with pytest.raises(PyEzvizError):
            _encode_data(KEY, sequence, b"audio")


def test_size_boundaries():
    wire = _encode_data(KEY, 2, b"x" * MAX_BODY)
    assert _decode_data(KEY, 0, wire)[1] == b"x" * MAX_BODY
    for body in (b"", b"x" * (MAX_BODY + 1)):
        with pytest.raises(PyEzvizError):
            _encode_data(KEY, 2, body)


def test_native_mac_is_not_ciphertext_authentication():
    # Both original native decoders also accept this same corruption. Preserve
    # the negative evidence rather than pretend a wire-compatible MAC is secure.
    wire = _encode_data(KEY, 1, b"synthetic ordinary Talk audio" * 6)
    damaged = wire[:11] + bytes([wire[11] ^ 1]) + wire[12:]
    assert _ezviz_local_sdk_ecdh_verification_input(wire[:11], wire[11:-32]) == (
        _ezviz_local_sdk_ecdh_verification_input(damaged[:11], damaged[11:-32])
    )
    assert _decode_data(KEY, 0, damaged)[1] != _decode_data(KEY, 0, wire)[1]


def test_metadata_base64_padding_bits_and_setup_failure():
    state = model()
    encoded = base64.b64encode(embedded())
    assert encoded.endswith(b"==")
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    index = alphabet.index(encoded[-3])
    alternate = encoded[:-3] + bytes([alphabet[index + 1]]) + b"=="
    assert base64.b64decode(alternate) == base64.b64decode(encoded)
    with pytest.raises(PyEzvizError):
        state.accept_start(reply(b"ecdh=" + alternate + b";"))
    state = OfflineTtsProtection(CLIENT, pub(COMMAND), pub(DEVICE), 7, 9)
    with pytest.raises(PyEzvizError):
        state.start_request(b"start", session_key=b"short")
    with pytest.raises(PyEzvizError):
        state.start_request(b"start")
    assert not state.media_active


def test_unknown_metadata_and_secrets_not_echoed():
    assert _metadata(b"ecdh=AA==;opaque=has=equals;")[b"opaque"] == b"has=equals"
    with pytest.raises(PyEzvizError) as caught:
        _metadata(b"synthetic-secret-value")
    assert "synthetic-secret-value" not in str(caught.value)


@pytest.mark.parametrize("selector", [1, 4])
def test_exact_start_selector(selector):
    state = OfflineTtsProtection(CLIENT, pub(COMMAND), pub(DEVICE), 7, 9)
    state.start_request(b"start", session_key=KEY, selector=selector)
    state.accept_start(TtsStartReply(6, 1, 0, reply().body))
    assert state.media_active
    echoed = OfflineTtsProtection(CLIENT, pub(COMMAND), pub(DEVICE), 7, 9)
    echoed.start_request(b"start", session_key=KEY, selector=selector)
    with pytest.raises(PyEzvizError):
        echoed.accept_start(TtsStartReply(6, 4, 0, reply().body))
    assert not echoed.media_active


@pytest.mark.parametrize("terminated", [False, True])
def test_legacy_observed_colon_metadata_and_optional_final_separator(terminated):
    state = OfflineTtsProtection(CLIENT, pub(COMMAND), None, 7, 9, allow_unbound_device_key=True)
    state.start_request(b"synthetic start", session_key=KEY)
    body = (
        b"restult: ok;audio_code_type: AAC;audio_code_value=7;ecdh="
        + base64.b64encode(embedded())
        + (b";" if terminated else b"")
    )
    assert state.accept_start(reply(body)) == (
        b"restult=ok;audio_code_type=AAC;audio_code_value=7;"
    )
    assert state.media_active
    # The stricter offline policy did not implicitly opt into the live dialect.
    with pytest.raises(PyEzvizError):
        model().accept_start(reply(body))


@pytest.mark.parametrize(
    "body",
    [
        b"restult: ok;audio_code_type: AAC;audio_code_value=7;",
        b"audio_code_type: AAC;audio_code_type=AAC;ecdh=AA==",
        b"audio_code_value: 7;ecdh=AA==",
        b"restult: ok;restult=ok;ecdh=AA==",
        b"restult: ok;;ecdh=AA==",
        b"restult: ok;ecdh: AA==",
        b"restult: ok;ecdh=AA==;ecdh=AA==",
        b"unknown: value;ecdh=AA==",
        b"restult: ok;audio_code_type: AAC\x00;ecdh=AA==",
    ],
)
def test_legacy_metadata_never_bypasses_key_or_ambiguity_checks(body):
    # Use a valid device packet so bad base64 cannot mask a parser regression.
    body = body.replace(b"AA==", base64.b64encode(embedded()))
    state = OfflineTtsProtection(CLIENT, pub(COMMAND), None, 7, 9, allow_unbound_device_key=True)
    state.start_request(b"synthetic start", session_key=KEY)
    with pytest.raises(PyEzvizError):
        state.accept_start(reply(body))
    assert not state.media_active


@pytest.mark.parametrize(
    ("body", "missing"),
    [
        (b"audio_code_value=7;", True),
        (b"restult: ok;audio_code_type: AAC;audio_code_value=7;", True),
        (b"audio_code_value=7;ecdh=;", False),
        (b"audio_code_value=7;ecdh=invalid;", False),
        (b"audio_code_value=7;unknown: value;", False),
        (b"audio_code_value=7;audio_code_value=7;", False),
    ],
)
def test_missing_negotiation_diagnostic_is_fixed_and_survives_cleanup(body, missing):
    state = OfflineTtsProtection(CLIENT, pub(COMMAND), None, 7, 9, allow_unbound_device_key=True)
    assert not state.device_negotiation_missing
    state.start_request(b"synthetic start", session_key=KEY)
    with pytest.raises(PyEzvizError):
        state.accept_start(reply(body))
    state.close()
    assert state.device_negotiation_missing is missing
    assert not state.media_active
    assert state._private_key is None and state._command is None and state._device is None  # noqa: SLF001 - verify key-reference cleanup
    with pytest.raises(PyEzvizError):
        state.encode_device_data(b"never sent")


def test_missing_negotiation_diagnostic_does_not_change_strict_peer_policy():
    state = model()
    with pytest.raises(PyEzvizError):
        state.accept_start(reply(b"audio_code_value=7;"))
    assert not state.device_negotiation_missing
    assert not state.media_active


def test_inner_handshake_failure_never_activates():
    bad = embedded()[:-1] + bytes([embedded()[-1] ^ 1])
    state = model()
    with pytest.raises(PyEzvizError):
        state.accept_start(reply(b"ecdh=" + base64.b64encode(bad) + b";"))
    assert not state.media_active


def test_out_of_order_device_data_poisoned():
    state = model()
    state.accept_start(reply())
    state.decode_device_data(_encode_data(DEVICE_KEY, 4, b"four"))
    with pytest.raises(PyEzvizError):
        state.decode_device_data(_encode_data(DEVICE_KEY, 3, b"three"))
    assert not state.media_active
