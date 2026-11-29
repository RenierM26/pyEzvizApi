"""Pure synthetic preflight evidence, never a live release qualification."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import FrozenInstanceError, asdict, replace
import json
from pathlib import Path
import subprocess
import sys

import pytest

from pyezvizapi.devices.snapshot import DeviceState
from pyezvizapi.streaming.cloud._tts_preflight import (
    TtsMetadataState as Metadata,
    TtsRouteAvailability as Route,
    inspect_tts_preflight,
)


def _inventory() -> dict:
    return {
        "meta": {"code": 200},
        "deviceInfos": [
            {"deviceSerial": "EXACT", "status": 1, "supportExt": {"964": "3"}},
            {"deviceSerial": "NEIGHBOR", "status": 2, "supportExt": {"964": "6"}},
        ],
        "resourceInfos": [
            {"deviceSerial": "EXACT", "localIndex": 1, "resourceId": "private-resource"},
            {"deviceSerial": "EXACT", "localIndex": "2", "resourceId": "private-other"},
            {"deviceSerial": "NEIGHBOR", "localIndex": 1, "resourceId": "neighbor-resource"},
        ],
        "TTS": {
            "EXACT": {"domain": "private-relay.ezvizlife.com", "tlsPort": "443"},
            "NEIGHBOR": {"domain": "neighbor.ezvizlife.com", "tlsPort": 443},
        },
        "token": "PRIVATE-TOKEN",
        "message": "PRIVATE-RAW-TEXT",
    }


def _inspect(inventory: dict | None = None, **selectors):
    return inspect_tts_preflight(
        _inventory() if inventory is None else inventory,
        serial=selectors.get("serial", "EXACT"),
        channel=selectors.get("channel", 1),
    )


@pytest.mark.parametrize("json_support", [False, True])
def test_native_snapshot_is_an_observation_not_permission(json_support: bool) -> None:
    inventory = _inventory()
    if json_support:
        inventory["deviceInfos"][0]["supportExt"] = '{"964":"1,3,6"}'
    before = deepcopy(inventory)
    report = _inspect(inventory)
    assert report.inventory_metadata == report.device_metadata == Metadata.PRESENT
    assert report.channel_metadata == report.capability_metadata == Metadata.PRESENT
    assert report.endpoint_metadata == Metadata.PRESENT
    assert report.observed_online is True
    assert report.ordinary_tls_advertised is True
    assert report.route_availability == Route.ADVERTISED_CANDIDATE
    assert report.live_release_status == "unqualified"
    assert report.connection_authorized is False
    assert report.channel_talk_support == "not_established"
    for gate in (
        "authentication",
        "freshness",
        "key_binding",
        "protected_transport",
        "negotiation",
        "codec",
        "duplex",
        "cleanup",
        "peer_authentication",
        "media_protection",
    ):
        assert getattr(report, gate) == "unverified"
    assert report.audio_dependencies == "not_checked"
    assert inventory == before


def test_exact_channel_and_serial_never_borrow_neighbor() -> None:
    assert _inspect(channel=2).channel_metadata == Metadata.PRESENT
    assert _inspect(channel=3).channel_metadata == Metadata.MISSING
    assert _inspect(serial="exact").device_metadata == Metadata.MISSING
    assert _inspect(serial="NEIGHBOR").ordinary_tls_advertised is False
    inventory = _inventory()
    del inventory["TTS"]["EXACT"]
    assert _inspect(inventory).endpoint_metadata == Metadata.MISSING
    assert _inspect(inventory).route_availability == Route.UNKNOWN


@pytest.mark.parametrize(
    "support, state, advertised",
    [
        (None, Metadata.MISSING, None),
        ({}, Metadata.MISSING, None),
        ('{"287":"1"}', Metadata.MISSING, None),
        ({"964": "6"}, Metadata.PRESENT, False),
        ({"964": "0"}, Metadata.PRESENT, False),
        ({"support_tls_media": "3"}, Metadata.PRESENT, True),
        ({"964": "3,6", "support_tls_media": "6,3"}, Metadata.PRESENT, True),
        ({"964": False}, Metadata.INVALID, None),
        ({"964": "6, 3"}, Metadata.INVALID, None),
        ({"964": ""}, Metadata.INVALID, None),
        ("{", Metadata.INVALID, None),
        ("[]", Metadata.INVALID, None),
        (" " * 65537 + '{"964":"3"}', Metadata.INVALID, None),
        ({"964": "3", "support_tls_media": "6"}, Metadata.AMBIGUOUS, None),
        ('{"964":"6","964":"3"}', Metadata.AMBIGUOUS, None),
        (r'{"964":"3","\u003964":"3"}', Metadata.AMBIGUOUS, None),
        ('{"support_tls_media":"3","support_tls_media":"3"}', Metadata.AMBIGUOUS, None),
        ('{"964":"3","nested":{"x":1,"x":2}}', Metadata.AMBIGUOUS, None),
    ],
)
def test_capability_missing_invalid_ambiguous_and_explicit_false(
    support, state, advertised
) -> None:
    inventory = _inventory()
    inventory["deviceInfos"][0]["supportExt"] = support
    report = _inspect(inventory)
    assert report.capability_metadata == state
    assert report.ordinary_tls_advertised is advertised
    expected = {None: Route.UNKNOWN, False: Route.NOT_ADVERTISED, True: Route.ADVERTISED_CANDIDATE}
    assert report.route_availability == expected[advertised]


@pytest.mark.parametrize(
    "status", [1, "1", 2, "2", 0, "0", -1, None, True, False, 1.0, "online", " 1"]
)
def test_online_is_device_state_semantics_not_truthiness(status: object) -> None:
    inventory = _inventory()
    inventory["deviceInfos"][0]["status"] = status
    state = DeviceState("EXACT", "camera", {"status": status})
    assert _inspect(inventory).observed_online is state.online
    assert _inspect(inventory).live_release_status == "unqualified"


@pytest.mark.parametrize(
    "section, field", [("deviceInfos", "device_metadata"), ("resourceInfos", "channel_metadata")]
)
def test_duplicate_selected_rows_are_ambiguous_even_if_equal(section, field) -> None:
    inventory = _inventory()
    inventory[section].append(deepcopy(inventory[section][0]))
    report = _inspect(inventory)
    assert getattr(report, field) == Metadata.AMBIGUOUS
    assert report.route_availability == Route.UNKNOWN


def test_duplicate_selected_resource_on_another_channel_or_device_is_ambiguous() -> None:
    for index in (1, 2):
        inventory = _inventory()
        inventory["resourceInfos"][index]["resourceId"] = "private-resource"
        assert _inspect(inventory).channel_metadata == Metadata.AMBIGUOUS
        assert _inspect(inventory).route_availability == Route.UNKNOWN


@pytest.mark.parametrize("index", [True, 1.0, "01", " 1", "+1", None])
def test_invalid_or_aliased_channel_identity_is_not_ignored(index: object) -> None:
    inventory = _inventory()
    inventory["resourceInfos"].append(
        {"deviceSerial": "EXACT", "localIndex": index, "resourceId": "bad"}
    )
    assert _inspect(inventory).channel_metadata == Metadata.INVALID
    assert _inspect(inventory).route_availability == Route.UNKNOWN


@pytest.mark.parametrize(
    "field, value, expected",
    [
        ("deviceSerial", "NEIGHBOR", Metadata.AMBIGUOUS),
        ("domain", None, Metadata.MISSING),
        ("domain", "192.0.2.1", Metadata.INVALID),
        ("domain", "https://private-relay.ezvizlife.com", Metadata.INVALID),
        ("tlsPort", None, Metadata.MISSING),
        ("tlsPort", 0, Metadata.INVALID),
        ("tlsPort", True, Metadata.INVALID),
    ],
)
def test_invalid_endpoint_never_uses_plain_port_ip_or_lan(field, value, expected) -> None:
    inventory = _inventory()
    inventory["TTS"]["EXACT"].update({field: value, "port": 8664, "externalIp": "192.0.2.1"})
    inventory["CONNECTION"] = {"EXACT": {"localIp": "192.168.1.2"}}
    report = _inspect(inventory)
    assert report.endpoint_metadata == expected
    assert report.route_availability == Route.UNKNOWN
    assert report.route == "ordinary_cloud_tls"


@pytest.mark.parametrize(
    "section, field",
    [
        ("meta", "inventory_metadata"),
        ("deviceInfos", "device_metadata"),
        ("resourceInfos", "channel_metadata"),
        ("TTS", "endpoint_metadata"),
    ],
)
def test_missing_and_invalid_metadata_are_distinct(section, field) -> None:
    inventory = _inventory()
    del inventory[section]
    assert getattr(_inspect(inventory), field) == Metadata.MISSING
    inventory[section] = False
    assert getattr(_inspect(inventory), field) == Metadata.INVALID


def test_unsuccessful_inventory_does_not_assert_authentication_or_hardware() -> None:
    inventory = _inventory()
    inventory["meta"]["code"] = 401
    report = _inspect(inventory)
    assert report.inventory_metadata == Metadata.NOT_SUCCESSFUL
    assert report.observed_online is None
    assert report.authentication == "unverified"
    assert report.ordinary_tls_advertised is None


@pytest.mark.parametrize(
    "selectors",
    [
        {"channel": True},
        {"channel": "1"},
        {"channel": 0},
        {"channel": -1},
        {"serial": ""},
        {"serial": "private/secret"},
    ],
)
def test_invalid_selector_errors_are_sanitized(selectors: dict) -> None:
    with pytest.raises(ValueError, match=r"^Invalid ordinary Talk preflight selector$"):
        _inspect(**selectors)


def test_report_is_frozen_detached_sanitized_and_not_promotable() -> None:
    inventory = _inventory()
    report = _inspect(inventory)
    inventory["deviceInfos"][0]["status"] = 2
    inventory.clear()
    assert report.observed_online is True
    with pytest.raises(FrozenInstanceError):
        report.observed_online = False
    # Python 3.13 uses TypeError where 3.12 uses ValueError for init=False.
    with pytest.raises((ValueError, TypeError)):
        replace(report, connection_authorized=True)
    with pytest.raises((ValueError, TypeError)):
        replace(report, live_release_status="ready")
    for secret in (
        "EXACT",
        "NEIGHBOR",
        "private-resource",
        "private-relay",
        "PRIVATE-TOKEN",
        "PRIVATE-RAW-TEXT",
    ):
        assert secret not in repr(report)
        assert secret not in json.dumps(asdict(report))


def test_import_and_report_do_not_load_audio_crypto_or_network() -> None:
    root = Path(__file__).resolve().parents[2]
    code = """
import sys
from pyezvizapi.streaming.cloud._tts_preflight import inspect_tts_preflight
inspect_tts_preflight({}, serial="EXACT", channel=1)
assert not {"av", "cryptography", "Crypto", "requests", "socket"}.intersection(sys.modules)
"""
    subprocess.run([sys.executable, "-c", code], cwd=root, check=True, capture_output=True)


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_nonstandard_json_never_becomes_a_candidate(constant: str) -> None:
    inventory = _inventory()
    inventory["deviceInfos"][0]["supportExt"] = '{"964":"3","other":' + constant + "}"
    report = _inspect(inventory)
    assert report.capability_metadata == Metadata.INVALID
    assert report.ordinary_tls_advertised is None
    assert report.route_availability == "unknown"
