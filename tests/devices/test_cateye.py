"""CP2 control contracts: observed settings and fake HTTP only."""

from copy import deepcopy
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from pyezvizapi import EzvizApiError
from pyezvizapi.devices.cateye import Cp2Setting, reported_cp2_setting, set_cp2_setting
from pyezvizapi.exceptions import PyEzvizError


def cp2_data():
    return {
        "deviceInfos": {
            "deviceSerial": "VIEWER",
            "deviceCategory": "CatEye",
            "deviceSubCategory": "CP2",
        },
        "STATUS": {
            "optionals": json.dumps(
                {
                    "device_screen_lightness": "1",
                    "device_screen_overtime": 10,
                    "device_wifi_mode": "0",
                }
            )
        },
    }


@pytest.mark.parametrize(
    ("setting", "initial", "value", "channel", "key"),
    [
        (Cp2Setting.SCREEN_BRIGHTNESS, 1, 15, 1, "device_screen_lightness"),
        (Cp2Setting.SCREEN_TIMEOUT, 10, 30, 1, "device_screen_overtime"),
        (Cp2Setting.WIFI_SLEEP_MODE, 0, 1, 0, "device_wifi_mode"),
        (Cp2Setting.WIFI_SLEEP_MODE, 0, 0, 0, "device_wifi_mode"),
    ],
)
def test_cp2_exact_write_route_no_extra_reads(
    device_requests, setting, initial, value, channel, key
):
    client, sent, replies = device_requests
    data = cp2_data()
    before = deepcopy(data)
    assert reported_cp2_setting(data, setting) == initial
    assert not sent
    replies.append({"meta": {"code": 200}})
    assert set_cp2_setting(client, "VIEWER", setting, value, data)
    (request,) = sent
    url = urlsplit(request.url)
    assert (request.method, url.path, url.query) == (
        "PUT",
        f"/v3/devconfig/v1/keyValue/VIEWER/{channel}/op",
        "",
    )
    assert parse_qs(request.body) == {"key": [key], "value": [str(value)]}
    assert data == before  # An acknowledged write is not observed state.


@pytest.mark.parametrize(
    ("setting", "bad"),
    [
        (Cp2Setting.SCREEN_BRIGHTNESS, 0),
        (Cp2Setting.SCREEN_BRIGHTNESS, 16),
        (Cp2Setting.SCREEN_TIMEOUT, 11),
        (Cp2Setting.SCREEN_TIMEOUT, 35),
        (Cp2Setting.WIFI_SLEEP_MODE, 2),
        (Cp2Setting.WIFI_SLEEP_MODE, True),
        (Cp2Setting.WIFI_SLEEP_MODE, 0.0),
        (Cp2Setting.WIFI_SLEEP_MODE, "0"),
    ],
)
def test_cp2_refuses_invalid_edits_without_io(device_requests, setting, bad):
    client, sent, _ = device_requests
    with pytest.raises(PyEzvizError, match="Invalid value"):
        set_cp2_setting(client, "VIEWER", setting, bad, cp2_data())
    assert not sent


@pytest.mark.parametrize("current", [True, None, 0.5, "unknown", -1, 2])
def test_cp2_absent_or_malformed_observation_is_not_off(device_requests, current):
    client, sent, _ = device_requests
    data = cp2_data()
    data["STATUS"]["optionals"] = {"device_wifi_mode": current} if current is not None else {}
    assert reported_cp2_setting(data, Cp2Setting.WIFI_SLEEP_MODE) is None
    with pytest.raises(PyEzvizError):
        set_cp2_setting(client, "VIEWER", Cp2Setting.WIFI_SLEEP_MODE, 1, data)
    assert not sent


@pytest.mark.parametrize(
    ("category", "model"), [("IPC", "CP2"), ("CatEye", "CP20"), ("BDoorBell", "HP7")]
)
def test_cp2_catchall_values_do_not_enable_other_models(device_requests, category, model):
    client, sent, _ = device_requests
    data = cp2_data()
    data["deviceInfos"].update(deviceCategory=category, deviceSubCategory=model)
    assert reported_cp2_setting(data, Cp2Setting.SCREEN_BRIGHTNESS) is None
    with pytest.raises(PyEzvizError):
        set_cp2_setting(client, "VIEWER", Cp2Setting.SCREEN_BRIGHTNESS, 1, data)
    assert not sent


@pytest.mark.parametrize("legacy", [{}, {"resultCode": 0}])
def test_cp2_rejects_wrong_serial_and_propagates_cloud_rejection(device_requests, legacy):
    client, sent, replies = device_requests
    data = cp2_data()
    data["deviceInfos"].pop("deviceSubCategory")
    data["deviceInfos"]["deviceType"] = "CS-CP2-TEST"
    with pytest.raises(PyEzvizError, match="serial"):
        set_cp2_setting(client, "OTHER", Cp2Setting.SCREEN_TIMEOUT, 15, data)
    assert not sent
    replies.append({"meta": {"code": 2009}, **legacy})
    with pytest.raises(EzvizApiError) as caught:
        set_cp2_setting(client, "VIEWER", Cp2Setting.SCREEN_TIMEOUT, 15, data)
    assert caught.value.code == 2009
    assert len(sent) == 1


@pytest.mark.parametrize("identity", [{}, {"serial": "OTHER"}])
def test_unattributed_or_mismatched_snapshot_cannot_route_cp2_write(device_requests, identity):
    client, sent, _ = device_requests
    data = {
        "device_category": "CatEye",
        "device_sub_category": "CP2",
        "optionals": {"device_screen_overtime": 15},
        **identity,
    }
    assert reported_cp2_setting(data, Cp2Setting.SCREEN_TIMEOUT) == 15
    with pytest.raises(PyEzvizError, match="serial"):
        set_cp2_setting(client, "VIEWER", Cp2Setting.SCREEN_TIMEOUT, 20, data)
    assert not sent


def test_snapshot_style_cp2_read_and_write(device_requests):
    client, sent, replies = device_requests
    data = {
        "serial": "VIEWER",
        "device_category": "CatEye",
        "device_sub_category": "CP2",
        "optionals": {"device_screen_lightness": 5},
    }
    replies.append({"meta": {"code": 200}})
    assert set_cp2_setting(client, "VIEWER", Cp2Setting.SCREEN_BRIGHTNESS, 9, data)
    assert len(sent) == 1 and reported_cp2_setting(data, Cp2Setting.SCREEN_BRIGHTNESS) == 5


@pytest.mark.parametrize(
    ("projected", "raw"),
    [
        ({"device_sub_category": "DP2"}, {}),
        ({}, {"deviceSubCategory": "DP2", "deviceType": "CS-CP2-TEST"}),
        ({}, {"deviceType": "CS-DP2-TEST"}),
        ({}, {"deviceType": "DP2"}),
        ({}, {"deviceType": "CS-CP2-"}),
        ({}, {"deviceSubCategory": ["CP2"]}),
        ({"device_category": "CatEye"}, {"deviceCategory": "IPC"}),
        ({"deviceSerial": "OTHER"}, {}),
    ],
)
def test_conflicting_cp2_identity_never_authorizes_a_write(device_requests, projected, raw):
    client, sent, _ = device_requests
    data = cp2_data()
    data.update(projected)
    data["deviceInfos"].update(raw)
    with pytest.raises(PyEzvizError):
        set_cp2_setting(client, "VIEWER", Cp2Setting.SCREEN_TIMEOUT, 20, data)
    assert not sent


def test_cp2_recognizes_record_style_category_aliases(device_requests):
    client, sent, replies = device_requests
    data = cp2_data()
    info = data["deviceInfos"]
    info["deviceType"] = "CS-CP2-R100-6E2WB-GR"
    info["device_category"] = info.pop("deviceCategory")
    info["device_sub_category"] = info.pop("deviceSubCategory")
    assert reported_cp2_setting(data, Cp2Setting.SCREEN_BRIGHTNESS) == 1
    replies.append({"meta": {"code": 200}})
    assert set_cp2_setting(client, "VIEWER", Cp2Setting.SCREEN_BRIGHTNESS, 8, data)
    assert len(sent) == 1
