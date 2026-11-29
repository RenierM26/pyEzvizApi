"""Cross-component OFFLINE synthetic chain, never a security/live qualification.

Explicit device pins here are test inputs, not inferred from inventory or an
inbound request. Native-compatible MAC validation is not ciphertext integrity.
"""

from __future__ import annotations

import base64
from dataclasses import replace
from io import BytesIO
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import TtsStartReply
from pyezvizapi.streaming.cloud._tts_codec import parse_tts_audio_code
from pyezvizapi.streaming.cloud._tts_demux import TtsRecordDemux
from pyezvizapi.streaming.cloud._tts_protection import (
    OfflineTtsProtection,
    _encode_data,
    _encode_request,
)
from pyezvizapi.streaming.cloud._tts_provisioning import (
    require_same_tts_key_binding,
    select_tts_key_snapshot,
)

CLIENT, COMMAND, DEVICE = [ec.derive_private_key(scalar, ec.SECP256R1()) for scalar in (7, 11, 13)]
COMMAND_KEY, DEVICE_KEY = bytes(range(32)), bytes(range(32, 64))
AUDIO = b"synthetic-encoded-audio"


def public(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def snapshot():
    return select_tts_key_snapshot(
        {
            "meta": {"code": 200},
            "deviceInfos": [{"deviceSerial": "SYNTHETIC"}],
            "resourceInfos": [
                {"deviceSerial": "SYNTHETIC", "localIndex": 1, "resourceId": "resource-one"},
            ],
            "TTS": {"SYNTHETIC": {"domain": "relay.ezvizlife.com", "port": 9000}},
            "VTM": {
                "resource-one": {
                    "publicKey": {
                        "version": 7,
                        "key": base64.b64encode(public(COMMAND)).decode(),
                    },
                },
            },
        },
        serial="SYNTHETIC",
        channel=1,
        account_epoch="synthetic-epoch",
        received_at_ms=100,
        valid_until_ms=200,
    )


def activate() -> OfflineTtsProtection:
    selected = snapshot()
    require_same_tts_key_binding(selected, snapshot(), now_ms=150)
    model = OfflineTtsProtection(
        CLIENT,
        selected.public_key_der,
        public(DEVICE),
        selected.version,
        9,
    )
    model.start_request(b"synthetic-start", session_key=COMMAND_KEY, selector=1)
    embedded = _encode_request(DEVICE, public(CLIENT), 9, DEVICE_KEY, b"")
    metadata = b"audio_code_value=1;ecdh=" + base64.b64encode(embedded) + b";"
    plain = model.accept_start(TtsStartReply(6, 1, 0, _encode_data(COMMAND_KEY, 2, metadata)))
    # Explicit post-unwrapping normalization for this synthetic selector-1 reply.
    assert parse_tts_audio_code(TtsStartReply(2, 1, 0, plain)).value == 1
    return model


@pytest.mark.parametrize("fragment", [1, 7, 4096])
def test_scoped_activation_then_exact_opaque_record_delivery(fragment: int) -> None:
    model = activate()
    wire = _encode_data(DEVICE_KEY, 2, AUDIO)
    frame = struct.pack("!IIII", 7, 0x4100, 0, len(wire)) + wire
    source = BytesIO(frame)
    owner = TtsRecordDemux(
        lambda size: source.read(min(size, fragment)),
        mode="device_ecdh_envelopes",
        max_records=2,
        max_wire_bytes=len(frame) + 16,
    )
    try:
        record = owner.read_next()
        assert record is not None and record.event == "device_envelope"
        assert record.body == wire and not hasattr(record, "authenticated")
        assert model.decode_device_data(record.body) == AUDIO
        assert owner.read_next() is None
    finally:
        model.close()
    assert not model.media_active


def test_scope_change_prevents_synthetic_activation() -> None:
    selected = snapshot()
    with pytest.raises(PyEzvizError):
        require_same_tts_key_binding(
            selected,
            replace(selected, account_epoch="other-epoch"),
            now_ms=150,
        )


def test_downgrade_failure_does_not_leave_offline_key_owner_active() -> None:
    model = activate()
    source = BytesIO(struct.pack("!IIII", 3, 0x4100, 0, 4) + b"test")
    owner = TtsRecordDemux(
        source.read,
        mode="device_ecdh_envelopes",
        max_records=2,
        max_wire_bytes=100,
    )
    try:
        with pytest.raises(PyEzvizError, match="downgraded"):
            owner.read_next()
    finally:
        # This ownership cleanup is deliberately explicit; demux is not the
        # cryptographic-session owner and cannot close someone else's state.
        model.close()
    assert source.tell() == 16
    assert not model.media_active
    with pytest.raises(PyEzvizError, match="closed"):
        owner.read_next()
