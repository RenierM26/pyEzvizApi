"""Synthetic selection/binding policy; this is not a real cloud receipt."""

from __future__ import annotations

import base64
from copy import deepcopy
from dataclasses import replace
from typing import TypedDict, Unpack

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts_provisioning import (
    require_same_tts_key_binding,
    select_tts_key_snapshot,
)


def _key(scalar: int) -> bytes:
    return (
        ec.derive_private_key(scalar, ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )


def _inventory() -> dict:
    return {
        "meta": {"code": 200},
        "deviceInfos": [
            {"deviceSerial": "SYNTHETIC-A", "supportExt": {"964": "3"}},
            {"deviceSerial": "SYNTHETIC-B", "supportExt": {"964": "3"}},
        ],
        "resourceInfos": [
            {"deviceSerial": "SYNTHETIC-A", "localIndex": 1, "resourceId": "camera-a"},
            {"deviceSerial": "SYNTHETIC-A", "localIndex": "2", "resourceId": "camera-a2"},
            {"deviceSerial": "SYNTHETIC-B", "localIndex": 1, "resourceId": "camera-b"},
        ],
        "TTS": {
            "SYNTHETIC-A": {
                "domain": "relay-a.ezvizlife.com",
                "port": 9000,
                "tlsPort": 9443,
                "publicKey": {"version": 9, "key": base64.b64encode(_key(9)).decode()},
            },
            "SYNTHETIC-B": {"domain": "relay-b.ezvizlife.com", "port": 9001},
        },
        "VTM": {
            resource_id: {
                "publicKey": {"version": scalar, "key": base64.b64encode(_key(scalar)).decode()},
            }
            for resource_id, scalar in (("camera-a", 1), ("camera-a2", 2), ("camera-b", 3))
        },
    }


class _SelectionArguments(TypedDict, total=False):
    serial: str
    channel: int
    account_epoch: str
    received_at_ms: int
    valid_until_ms: int


def _select(inventory: dict | None = None, **changes: Unpack[_SelectionArguments]):
    args: _SelectionArguments = {
        "serial": "SYNTHETIC-A",
        "channel": 1,
        "account_epoch": "synthetic-login-epoch",
        "received_at_ms": 1000,
        "valid_until_ms": 2000,
    }
    args.update(changes)
    return select_tts_key_snapshot(_inventory() if inventory is None else inventory, **args)


def test_camera_vtm_key_not_tts_key_or_neighbor() -> None:
    selected = _select()
    assert selected.public_key_der == _key(1)
    assert selected.version == 1
    assert selected.relay.hostname == "relay-a.ezvizlife.com"
    assert _select(channel=2).public_key_der == _key(2)
    assert _select(serial="SYNTHETIC-B").public_key_der == _key(3)
    require_same_tts_key_binding(selected, _select(received_at_ms=1100), now_ms=1100)


@pytest.mark.parametrize("version", [None, 0, 256, -1, True, "1", 1.0])
def test_rejects_absent_or_truncated_version(version) -> None:
    inventory = _inventory()
    inventory["VTM"]["camera-a"]["publicKey"]["version"] = version
    with pytest.raises(PyEzvizError):
        _select(inventory)


@pytest.mark.parametrize(
    "encoded",
    [
        None,
        "",
        "not-base64",
        "A" * 124,
        base64.b64encode(_key(1)[:-1]).decode(),
        base64.b64encode(_key(1) + b"\0").decode(),
        base64.b64encode(_key(1)).decode() + "\n",
    ],
)
def test_rejects_missing_malformed_padded_or_truncated_key(encoded) -> None:
    inventory = _inventory()
    inventory["VTM"]["camera-a"]["publicKey"]["key"] = encoded
    with pytest.raises(PyEzvizError):
        _select(inventory)


@pytest.mark.parametrize("missing", ["VTM", "TTS", "resourceInfos", "deviceInfos", "meta"])
def test_missing_metadata_never_uses_another_surface(missing: str) -> None:
    inventory = _inventory()
    del inventory[missing]
    with pytest.raises(PyEzvizError):
        _select(inventory)


@pytest.mark.parametrize("field", ["resourceInfos", "deviceInfos"])
def test_duplicate_selected_rows_are_ambiguous(field: str) -> None:
    inventory = _inventory()
    inventory[field].append(deepcopy(inventory[field][0]))
    with pytest.raises(PyEzvizError):
        _select(inventory)


def test_no_first_camera_or_neighbor_key_fallback() -> None:
    inventory = _inventory()
    del inventory["VTM"]["camera-a"]
    with pytest.raises(PyEzvizError):
        _select(inventory)
    inventory = _inventory()
    inventory["VTM"]["camera-a"].pop("publicKey")
    with pytest.raises(PyEzvizError):
        _select(inventory)
    with pytest.raises(PyEzvizError):
        _select(channel=3)


@pytest.mark.parametrize(
    "changes",
    [
        {"channel": 0},
        {"channel": True},
        {"channel": "1"},
        {"account_epoch": ""},
        {"received_at_ms": -1},
        {"received_at_ms": 2000},
        {"valid_until_ms": 999},
    ],
)
def test_invalid_observation_scope(changes: dict) -> None:
    with pytest.raises(PyEzvizError):
        _select(**changes)


@pytest.mark.parametrize("now_ms", [999, 2000, 2001, True, 1000.0])
def test_expiry_and_clock_rollback_fail_closed(now_ms) -> None:
    selected = _select()
    with pytest.raises(PyEzvizError):
        require_same_tts_key_binding(selected, selected, now_ms=now_ms)


@pytest.mark.parametrize(
    "field, value",
    [
        ("account_epoch", "different-login"),
        ("channel", 2),
        ("resource_id", "camera-b"),
        ("version", 2),
        ("public_key_der", _key(2)),
    ],
)
def test_changed_scope_key_or_version_requires_new_negotiation(field, value) -> None:
    selected = _select()
    with pytest.raises(PyEzvizError):
        require_same_tts_key_binding(selected, replace(selected, **{field: value}), now_ms=1500)


@pytest.mark.parametrize(
    "field, value",
    [
        ("hostname", "other.ezvizlife.com"),
        ("ordinary_port", 9001),
        ("tls_port", 9444),
        ("tls_mode_3", False),
        ("serial", "SYNTHETIC-B"),
    ],
)
def test_relay_change_invalidates_even_if_key_did_not_change(field, value) -> None:
    selected = _select()
    current = replace(selected, relay=replace(selected.relay, **{field: value}))
    with pytest.raises(PyEzvizError):
        require_same_tts_key_binding(selected, current, now_ms=1500)


def test_refresh_does_not_extend_old_snapshot_implicitly() -> None:
    selected = _select()
    current = _select(received_at_ms=1900, valid_until_ms=2900)
    with pytest.raises(PyEzvizError):
        require_same_tts_key_binding(selected, current, now_ms=2000)


def test_representation_and_errors_do_not_disclose_input() -> None:
    selected = _select()
    for secret in ("SYNTHETIC-A", "synthetic-login-epoch", "camera-a", "relay-a"):
        assert secret not in repr(selected)
    inventory = _inventory()
    inventory["VTM"]["camera-a"]["publicKey"]["key"] = "SENSITIVE-INPUT"
    with pytest.raises(PyEzvizError) as exc:
        _select(inventory)
    assert "SENSITIVE-INPUT" not in str(exc.value)
