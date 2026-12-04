"""Offline requests for the Android parking slider; no device or account required."""

import json
from urllib.parse import urlsplit

import pytest
import requests

from pyezvizapi.devices.camera import EzvizCamera
from pyezvizapi.exceptions import HTTPError, PyEzvizError

_SERIAL = "CAM123"
_APP = "app_car_detect$:$EXAMPLE"
_OK = {"meta": {"code": 200}}
_PAGE = "/v3/userdevices/v1/resources/pagelist"
_DETAIL = f"/v3/intelligent-app/devicedetail/{_SERIAL}/opaque%3A123"
_PARKING = f"/v3/iot-feature/feature/{_SERIAL}/Video/1/Parking/ParkingRuleParams"
_KEY = "PV(productId=MODEL, version=V2)"
_RESOURCE = {
    "deviceSerial": _SERIAL,
    "localIndex": 1,
    "resourceIdentifier": "Video",
    "resourceId": "opaque:123",
}
_ABILITY = {"appId": _APP, "abilityList": [{"abilityKey": "support_car_long_stay_time"}]}
_NATIVE = {"id": _APP, "loadStatus": 1}
_ON = {"ruleID": 10, "sensitivityLevel": 1, "enabled": True, "timeThreshold": 60}
_OFF = {**_ON, "enabled": False, "timeThreshold": 5}

_INVALID_CHANGES: list[dict[str, object]] = [
    {"ruleID": 9},
    {"ruleID": "10"},
    {"ruleID": 10.0},
    {"sensitivityLevel": 2},
    {"sensitivityLevel": True},
    {"sensitivityLevel": 1.0},
    {"enabled": 1},
    {"enabled": "false"},
    {"timeThreshold": 0},
    {"timeThreshold": 5},
    {"timeThreshold": "60"},
    {"timeThreshold": 60.0},
    {"timeThreshold": 61},
    {"timeThreshold": 960},
    {"enabled": False, "timeThreshold": 60},
]


def _page(*, flags=None, subcategory="Test", access="rw", route="Video", index="1"):
    profile = {
        "resources": [
            {
                "identifier": route,
                "localIndex": [index],
                "domains": [
                    {
                        "identifier": "Parking",
                        "props": [{"identifier": "ParkingRuleParams", "access": access}],
                    }
                ],
            }
        ]
    }
    return {
        **_OK,
        "page": {"hasNext": False},
        "deviceInfos": [
            {
                "deviceSerial": _SERIAL,
                "deviceType": "MODEL",
                "version": "V2",
                "deviceCategory": "IPC",
                "deviceSubCategory": subcategory,
                "supportExt": json.dumps({"682": 1} if flags is None else flags),
            }
        ],
        "resourceInfos": [_RESOURCE, {**_RESOURCE, "deviceSerial": "OTHER", "resourceId": "wrong"}],
        "PRODUCTS_INFO": {_KEY: {"profile": json.dumps(profile)}},
        # This projection must not stand in for the unfiltered current property.
        "FEATURE_INFO": {
            _SERIAL: {"1": {"Video": {"Parking": {"ParkingRuleParams": {"ruleInfo": [_OFF]}}}}}
        },
    }


def _detail(**overrides):
    return {**_OK, "data": {"abilityConfigs": [_ABILITY], "nativeList": [_NATIVE], **overrides}}


def _current(*rows):
    return {**_OK, "data": {"ruleInfo": list(rows)}}


def _actions(sent):
    return [(request.method, urlsplit(request.url).path) for request in sent]


@pytest.mark.parametrize("minutes", range(16))
def test_vehicle_slider_wire_and_readback(device_requests, minutes):
    client, sent, replies = device_requests
    camera = EzvizCamera(client, _SERIAL, {})
    # All 16 payloads match the app callback. Off stores 5 seconds, not a one-minute setting.
    expected = {**_ON, "timeThreshold": minutes * 60} if minutes else _OFF
    replies.extend(
        [_page(), _detail(), _current(_OFF if minutes else _ON), _OK, _current(expected)]
    )
    camera.set_vehicle_lingering_duration(minutes * 60, app_id=_APP)
    result = camera.get_vehicle_lingering_duration()
    assert result == minutes * 60
    assert _actions(sent) == [
        ("GET", _PAGE),
        ("GET", _DETAIL),
        ("GET", _PARKING),
        ("PUT", _PARKING),
        ("GET", _PARKING),
    ]
    assert not sent[2].body and not urlsplit(sent[2].url).query
    write = sent[3]
    assert not urlsplit(write.url).query
    assert write.headers["Content-Type"] == "application/json"
    assert json.loads(write.body) == {"value": {"ruleInfo": [expected]}}


def test_legacy_el3_editor_uses_exact_native_app_and_firmware_property(device_requests):
    client, sent, replies = device_requests
    app_id = "app_car_detect"
    replies.extend(
        [
            _page(flags={}, subcategory="EL3"),
            _detail(abilityConfigs=[], nativeList=[{"id": app_id, "loadStatus": "1"}]),
            _current(_ON),
            _OK,
        ]
    )
    EzvizCamera(client, _SERIAL, {}).set_vehicle_lingering_duration(0, app_id=app_id)
    assert _actions(sent) == [
        ("GET", _PAGE),
        ("GET", _DETAIL),
        ("GET", _PARKING),
        ("PUT", _PARKING),
    ]
    assert json.loads(sent[-1].body) == {"value": {"ruleInfo": [_OFF]}}


@pytest.mark.parametrize(("row", "seconds"), [(_OFF, 0), (_ON, 60)])
def test_vehicle_set_skips_matching_state(device_requests, row, seconds):
    client, sent, replies = device_requests
    replies.extend([_page(), _detail(), _current(row)])
    EzvizCamera(client, _SERIAL, {}).set_vehicle_lingering_duration(seconds, app_id=_APP)
    assert _actions(sent) == [("GET", _PAGE), ("GET", _DETAIL), ("GET", _PARKING)]


@pytest.mark.parametrize(
    "data",
    [
        None,
        {},
        {"ruleInfo": None},
        {"ruleInfo": []},
        {"ruleInfo": [_ON], "revision": 3},
        # Siblings in either order, even disabled ones; never replay them as a full-list PUT.
        {"ruleInfo": [{"ruleID": 9, "enabled": False}, _ON]},
        {"ruleInfo": [_ON, {"ruleID": 11, "region": [2, 3]}]},
        {"ruleInfo": [_ON, _OFF]},
        {"ruleInfo": [None, _ON]},
        {"ruleInfo": [None]},
        {"ruleInfo": [{"enabled": False, "timeThreshold": 0}]},  # Common pagelist placeholder.
        {"ruleInfo": [{**_ON, "region": []}]},
        *({"ruleInfo": [{k: v for k, v in _ON.items() if k != key}]} for key in _ON),
        *({"ruleInfo": [{**_ON, **patch}]} for patch in _INVALID_CHANGES),
    ],
)
def test_vehicle_refuses_lossy_or_unidentified_rule_sets(device_requests, data):
    client, sent, replies = device_requests
    replies.extend([_page(), _detail(), {**_OK, "data": data}])
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, _SERIAL, {}).set_vehicle_lingering_duration(120, app_id=_APP)
    assert _actions(sent) == [("GET", _PAGE), ("GET", _DETAIL), ("GET", _PARKING)]


@pytest.mark.parametrize(
    ("seconds", "app_id"),
    [
        (-60, _APP),
        (1, _APP),
        (5, _APP),
        (59, _APP),
        (61, _APP),
        (960, _APP),
        (True, _APP),
        (60.0, _APP),
        ("60", _APP),
        (60, ""),
        (60, " " + _APP),
        (0, None),
    ],
)
def test_vehicle_rejects_invalid_selection_before_network(device_requests, seconds, app_id):
    client, sent, _ = device_requests
    with pytest.raises(ValueError):
        EzvizCamera(client, _SERIAL, {}).set_vehicle_lingering_duration(seconds, app_id=app_id)
    assert not sent


@pytest.mark.parametrize(
    ("page", "app_id"),
    [
        (_page(flags={"682": True}, subcategory="EL3"), "app_car_detect"),
        (_page(flags={"682": "unknown"}, subcategory="EL3"), "app_car_detect"),
        (_page(flags={"682": 0}), "app_car_detect"),
        (_page(flags={}, subcategory="EL3"), _APP),
        (_page(index="0"), _APP),
        (_page(route="Video_1"), _APP),
        (_page(access="r"), _APP),
        ({**_page(), "PRODUCTS_INFO": {}}, _APP),
        ({**_page(), "resourceInfos": [{**_RESOURCE, "deviceSerial": "OTHER"}]}, _APP),
        ({**_page(), "resourceInfos": [_RESOURCE, {**_RESOURCE, "resourceId": "other"}]}, _APP),
        ({**_page(), "resourceInfos": [{**_RESOURCE, "resourceIdentifier": "Video_1"}]}, _APP),
    ],
)
def test_vehicle_requires_fresh_matching_editor_profile_and_resource(device_requests, page, app_id):
    client, sent, replies = device_requests
    replies.append(page)
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, _SERIAL, _page()).set_vehicle_lingering_duration(60, app_id=app_id)
    assert _actions(sent) == [("GET", _PAGE)]


@pytest.mark.parametrize(
    "detail",
    [
        _detail(nativeList=[], loadedList=[_NATIVE]),
        _detail(nativeList=[{**_NATIVE, "id": "app_car_detect"}]),
        _detail(nativeList=[_NATIVE, _NATIVE]),
        *(_detail(nativeList=[{**_NATIVE, "loadStatus": status}]) for status in [0, 2, True, None]),
        _detail(abilityConfigs=[]),
        _detail(abilityConfigs=[{**_ABILITY, "appId": "app_car_detect"}]),
        _detail(abilityConfigs=[{**_ABILITY, "abilityList": []}]),
        _detail(abilityConfigs=[_ABILITY, _ABILITY]),
    ],
)
def test_vehicle_verifies_selected_active_app_and_does_not_fall_back(device_requests, detail):
    client, sent, replies = device_requests
    # On an EL3 in decoupled mode, a missing ability must not invoke the legacy editor.
    replies.extend([_page(subcategory="EL3"), detail])
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, _SERIAL, {}).set_vehicle_lingering_duration(60, app_id=_APP)
    assert _actions(sent) == [("GET", _PAGE), ("GET", _DETAIL)]


def test_decoupled_el3_never_falls_back_to_legacy_eligibility(device_requests):
    client, sent, replies = device_requests
    app_id = "app_car_detect"
    replies.extend(
        [
            _page(subcategory="EL3"),
            _detail(abilityConfigs=[], nativeList=[{"id": app_id, "loadStatus": 1}]),
        ]
    )
    with pytest.raises(PyEzvizError, match="support_car_long_stay_time"):
        EzvizCamera(client, _SERIAL, {}).set_vehicle_lingering_duration(120, app_id=app_id)
    assert _actions(sent) == [("GET", _PAGE), ("GET", _DETAIL)]


def test_each_edit_reads_the_rules_again(device_requests):
    client, sent, replies = device_requests
    camera = EzvizCamera(client, _SERIAL, {})
    replies.extend([_page(), _detail(), _current(_OFF), _OK])
    camera.set_vehicle_lingering_duration(60, app_id=_APP)

    # Another editor added a rule since the first successful call.
    replies.extend([_page(), _detail(), _current(_ON, {"ruleID": 11})])
    with pytest.raises(PyEzvizError, match="exactly one rule"):
        camera.set_vehicle_lingering_duration(0, app_id=_APP)
    assert _actions(sent)[3:] == [
        ("PUT", _PARKING),
        ("GET", _PAGE),
        ("GET", _DETAIL),
        ("GET", _PARKING),
    ]


@pytest.mark.parametrize("method", ["GET", "PUT"])
@pytest.mark.parametrize("status", [200, 307, 401])
def test_vehicle_property_rejection_never_redirects_replays_or_falls_back(
    device_requests, monkeypatch, method, status
):
    client, sent, replies = device_requests
    replies.extend([_page(), _detail()])
    if method == "PUT":
        replies.append(_current(_OFF))
    before = len(replies)
    normal_send = requests.Session.send

    def send(session, request, **kwargs):
        if replies:
            return normal_send(session, request, **kwargs)
        assert len(sent) == before, "Unexpected replay"
        assert (request.method, urlsplit(request.url).path) == (method, _PARKING)
        assert kwargs["allow_redirects"] is False
        sent.append(request)
        response = requests.Response()
        response.status_code = status
        response.headers["Location"] = "https://other.invalid/"
        # Even with a misleading JSON/legacy success a redirect or a rejected meta is not success.
        response._content = json.dumps(  # noqa: SLF001 - offline response
            {
                "meta": {"code": 403 if status == 200 else 200},
                "resultCode": 0,
                "data": {"ruleInfo": [_OFF]},
            }
        ).encode()
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    with pytest.raises((PyEzvizError, HTTPError)):
        EzvizCamera(client, _SERIAL, {}).set_vehicle_lingering_duration(60, app_id=_APP)
    assert len(sent) == before + 1


@pytest.mark.parametrize("enable", [0, 1, 2, None, "0", False])
def test_decoupled_vehicle_editor_time_lapse_guard(device_requests, enable):
    client, sent, replies = device_requests
    page = _page()
    product = page["PRODUCTS_INFO"][_KEY]
    profile = json.loads(product["profile"])
    profile["resources"][0]["domains"].append(
        {
            "identifier": "BatCustomSpecial",
            "props": [{"identifier": "TimeLapseMode", "access": "r"}],
        }
    )
    product["profile"] = json.dumps(profile)
    replies.extend([page, _detail(), {**_OK, "data": {"enable": enable}}])
    camera = EzvizCamera(client, _SERIAL, {})
    if type(enable) is int and enable == 0:
        replies.extend([_current(_OFF), _OK])
        camera.set_vehicle_lingering_duration(60, app_id=_APP)
        assert _actions(sent)[-2:] == [("GET", _PARKING), ("PUT", _PARKING)]
    else:
        with pytest.raises(PyEzvizError):
            camera.set_vehicle_lingering_duration(60, app_id=_APP)
        assert len(sent) == 3
    assert _actions(sent)[2] == (
        "GET",
        f"/v3/iot-feature/feature/{_SERIAL}/Video/1/BatCustomSpecial/TimeLapseMode",
    )
