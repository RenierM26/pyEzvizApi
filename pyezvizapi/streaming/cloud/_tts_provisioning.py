"""Offline ordinary Talk key selection, not an authenticated fetch or transport.

The caller must supply one successful, authenticated inventory response and an
opaque account/session epoch (NOT a session token). Shape validation cannot
authenticate JSON. The opt-in relay uses the trusted metadata source to supply
that observation; this selector performs no network I/O or peer authentication.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping
from dataclasses import dataclass, field
import hmac

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import TtsRelay, device_tts_relay

_PUBLIC_KEY_SIZE = 91
_MAX_KEY_VERSION = 255


def _invalid() -> PyEzvizError:
    # Never include tokens, device ids, response bodies or key bytes.
    return PyEzvizError("Invalid or stale offline ordinary Talk key binding")


@dataclass(frozen=True)
class TtsKeySnapshot:
    """One scoped metadata observation; freshness limits are caller policy."""

    account_epoch: str = field(repr=False)
    relay: TtsRelay = field(repr=False)
    channel: int
    resource_id: str = field(repr=False)
    public_key_der: bytes = field(repr=False)
    version: int
    received_at_ms: int
    valid_until_ms: int


def _public_key(entry: Mapping[str, object]) -> tuple[int, bytes]:
    public_key = entry.get("publicKey")
    if not isinstance(public_key, dict):
        raise _invalid()
    version, encoded = public_key.get("version"), public_key.get("key")
    if (
        type(version) is not int
        or not 1 <= version <= _MAX_KEY_VERSION
        or not isinstance(encoded, str)
        or len(encoded) != 4 * ((_PUBLIC_KEY_SIZE + 2) // 3)
    ):
        raise _invalid()
    try:
        decoded = base64.b64decode(encoded, validate=True)
        key = serialization.load_der_public_key(decoded)
    except (ValueError, TypeError, binascii.Error) as err:
        raise _invalid() from err
    if (
        len(decoded) != _PUBLIC_KEY_SIZE
        or base64.b64encode(decoded).decode("ascii") != encoded
        or not isinstance(key, ec.EllipticCurvePublicKey)
        or not isinstance(key.curve, ec.SECP256R1)
        or key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        != decoded
    ):
        raise _invalid()
    return version, decoded


def select_tts_key_snapshot(
    inventory: Mapping[str, object],
    *,
    serial: str,
    channel: int,
    account_epoch: str,
    received_at_ms: int,
    valid_until_ms: int,
) -> TtsKeySnapshot:
    """Select camera VTM key and device TTS relay from the SAME observation.

    Channel must be explicit; no first-camera, adjacent VTM, TTS.publicKey or
    regional fallback is used. Expiry is an explicit SDK policy deadline, not
    an invented server key TTL. An absent key is an error, never plaintext.
    """

    if (
        not isinstance(account_epoch, str)
        or not account_epoch
        or type(channel) is not int
        or channel < 1
        or type(received_at_ms) is not int
        or type(valid_until_ms) is not int
        or not 0 <= received_at_ms < valid_until_ms
    ):
        raise _invalid()
    relay = device_tts_relay(inventory, serial)
    resources, vtms = inventory.get("resourceInfos"), inventory.get("VTM")
    if relay is None or not isinstance(resources, list) or not isinstance(vtms, dict):
        raise _invalid()
    matches = [
        row
        for row in resources
        if isinstance(row, dict)
        and row.get("deviceSerial") == serial
        and type(row.get("localIndex")) in (int, str)
        and str(row["localIndex"]) == str(channel)
    ]
    if len(matches) != 1:
        raise _invalid()
    resource_id = matches[0].get("resourceId")
    if not isinstance(resource_id, str) or not resource_id:
        raise _invalid()
    entry = vtms.get(resource_id)
    if not isinstance(entry, dict):
        raise _invalid()
    version, der = _public_key(entry)
    return TtsKeySnapshot(
        account_epoch,
        relay,
        channel,
        resource_id,
        der,
        version,
        received_at_ms,
        valid_until_ms,
    )


def require_same_tts_key_binding(
    selected: TtsKeySnapshot,
    current: TtsKeySnapshot,
    *,
    now_ms: int,
) -> None:
    """Reject expiry or any changed account/device/channel/relay/key binding.

    This is a local consistency check, not remote peer authentication. A new
    observation with changed material requires an explicit new negotiation;
    this helper never refreshes, rotates, falls back or connects by itself.
    """

    if type(now_ms) is not int or any(
        not snapshot.received_at_ms <= now_ms < snapshot.valid_until_ms
        for snapshot in (selected, current)
    ):
        raise _invalid()
    if (
        selected.account_epoch != current.account_epoch
        or selected.relay != current.relay
        or selected.channel != current.channel
        or selected.resource_id != current.resource_id
        or selected.version != current.version
        or not hmac.compare_digest(selected.public_key_der, current.public_key_der)
    ):
        raise _invalid()
