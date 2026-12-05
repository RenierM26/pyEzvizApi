"""Match sanitized Android 7.6.9.1104 settings receipts, not live hardware."""

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from pyezvizapi import EzvizApiError
from pyezvizapi.devices.cateye import Cp2Setting, set_cp2_setting
from pyezvizapi.devices.intercom import set_intercom_chime

_RECEIPTS = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "intercom_android_settings_7_6_9.json").read_text(
        encoding="utf-8"
    )
)


def _apply(client, key, value):
    if key == "ChimeMusic":
        data = {
            "serial": "TEST",
            "device_category": "DBScreen",
            "optionals": {
                "ChimeMusic": {"volume": 4, "doorbell": 0, "doorbell_enable": 1, "unrelated": 42}
            },
        }
        return set_intercom_chime(
            client, "TEST", "volume", json.loads(value)["volume"], data, channel=0
        )
    if key == "DND":
        return client.do_not_disturb("TEST", value, channelno=1)
    data = {
        "serial": "TEST",
        "device_category": "CatEye",
        "device_sub_category": "CP2",
        "optionals": {
            "device_screen_lightness": 1,
            "device_screen_overtime": 10,
            "device_wifi_mode": 0,
        },
    }
    return set_cp2_setting(client, "TEST", Cp2Setting(key), value, data)


@pytest.mark.parametrize("row", [r for r in _RECEIPTS if "key" in r])
def test_prepared_sdk_write_matches_android_receipt(device_requests, row):
    client, sent, replies = device_requests
    replies.append({"meta": {"code": 200}})
    assert _apply(client, row["key"], row["value"])
    (request,) = sent
    url = urlsplit(request.url)
    assert (request.method, url.path) == (row["method"], row["path"])
    assert row["body"] is None  # The app sent its fields in the query.
    expected = {key: [value] for key, value in row["query"].items()}
    if row["key"] == "ChimeMusic":
        assert request.body is None
        fields = parse_qs(url.query, strict_parsing=True)
        (actual_chime,) = fields.pop("value")
        (app_chime,) = expected.pop("value")
        assert json.loads(actual_chime) == json.loads(app_chime)
    else:
        assert not url.query
        assert request.headers["Content-Type"] == "application/x-www-form-urlencoded"
        fields = parse_qs(request.body, strict_parsing=True)
    assert fields == expected


@pytest.mark.parametrize("row", [r for r in _RECEIPTS if "refusal" in r])
def test_sdk_rejects_the_same_mixed_acknowledgement_as_android(device_requests, row):
    client, sent, replies = device_requests
    replies.append({"meta": {"code": row["code"]}, "resultCode": row["legacy"]})
    key, value = {"kv": ("device_wifi_mode", 0), "dnd": ("DND", 1)}[row["refusal"]]
    assert row["accepted"] is False
    with pytest.raises(EzvizApiError) as caught:
        _apply(client, key, value)
    assert caught.value.code == row["code"]
    assert len(sent) == 1
