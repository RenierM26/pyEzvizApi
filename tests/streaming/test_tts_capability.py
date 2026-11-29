"""Fail-closed observations; no capability JSON authorizes a live call."""

from __future__ import annotations

from copy import deepcopy
import json

import pytest

from pyezvizapi.streaming.cloud._tts import device_tts_relay, ordinary_tts_tls_capability


@pytest.mark.parametrize(
    "support, expected",
    [
        ({"964": "3"}, True),
        ({"support_tls_media": "1,3,6"}, True),
        ({"964": "3,1", "support_tls_media": "1,3"}, True),
        ({"964": "3,3"}, True),
        ({"964": "6"}, False),
        ({"964": "13,6"}, False),
        ({"964": "0", "support_tls_media": "0"}, False),
        ({}, None),
        ({"964": None, "support_tls_media": "3"}, None),
        ({"964": "3", "support_tls_media": "6"}, None),
        ({"964": "1,3", "support_tls_media": "3,6"}, None),
        ({"964": 3}, None),
        ({"964": True}, None),
        ({"964": ["3"]}, None),
        ({"964": ""}, None),
        ({"964": "6, 3"}, None),
        ({"964": "3,"}, None),
        ({"964": "03"}, None),
        ({"964": "+3"}, None),
        ({"964": "3\n"}, None),
        ({"964": "\uff13"}, None),
        ({"964": "3," + "1" * 1024}, None),
    ],
)
def test_dictionary_and_json_observations(support: dict, expected: bool | None) -> None:
    original = deepcopy(support)
    assert ordinary_tts_tls_capability(support) is expected
    assert ordinary_tts_tls_capability(json.dumps(support)) is expected
    assert support == original


@pytest.mark.parametrize(
    "support",
    [
        '{"964":"6","964":"3"}',
        '{"964":"3","964":"6"}',
        r'{"964":"6","\u003964":"3"}',
        '{"support_tls_media":"6","support_tls_media":"3"}',
        '{"964":"3","other":{"x":1,"x":2}}',
        '{"964":"3","other":[{"x":1,"x":2}]}',
        '{"964":"3","other":NaN}',
        '{"964":"3","other":Infinity}',
        '{"964":"3","other":-Infinity}',
        '{"964":"3","other":[NaN]}',
        "{",
        "[]",
        "null",
        "true",
        "[" * 2000 + "]" * 2000,
        " " * 65537,
        None,
        [],
        3,
    ],
)
def test_missing_malformed_or_duplicate_is_unknown(support: object) -> None:
    assert ordinary_tts_tls_capability(support) is None


@pytest.mark.parametrize(
    "support",
    [
        '{"964":"6","964":"3"}',
        {"964": "3", "support_tls_media": "6"},
        {"964": "3", "support_tls_media": None},
    ],
)
def test_ambiguous_metadata_cannot_enable_existing_relay_selector(support: object) -> None:
    inventory = {
        "meta": {"code": 200},
        "deviceInfos": [{"deviceSerial": "SYNTHETIC", "supportExt": support}],
        "TTS": {"SYNTHETIC": {"domain": "relay.ezvizlife.com", "tlsPort": 443}},
    }
    relay = device_tts_relay(inventory, "SYNTHETIC")
    assert relay is not None
    assert relay.tls_candidate is None and relay.tls_mode_3 is False
