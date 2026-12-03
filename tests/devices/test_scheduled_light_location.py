"""Offline Android map-picker wire contract; all coordinates and devices are synthetic."""

import json
from urllib.parse import urlsplit

import pytest
import requests

from pyezvizapi.devices.camera import EzvizCamera
from pyezvizapi.exceptions import HTTPError, PyEzvizError

_OK = {"meta": {"code": 200}}
_PAGE = "/v3/userdevices/v1/resources/pagelist"
_LOCATION = "/v3/iot-feature/feature/CAM123/Video/1/InfoMgr/DeviceLongitudeLatitude"
_KEY = "PV(productId=MODEL, version=V2)"


def _point(lat=(0, 0, 0), lon=(0, 0, 0), ns="S", ew="E"):
    keys = ("degree", "minute", "sec")
    return {
        "Latitude": dict(zip(keys, lat, strict=True)),
        "Longitude": dict(zip(keys, lon, strict=True)),
        "latitudeType": ns,
        "longitudeType": ew,
    }


def _page(
    *, access="rw", support="1", index="1", resource="Video", domain="InfoMgr", section="props"
):
    profile = {
        "resources": [
            {
                "identifier": resource,
                "localIndex": [index],
                "domains": [
                    {
                        "identifier": domain,
                        section: [{"identifier": "DeviceLongitudeLatitude", "access": access}],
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
                "deviceSerial": "CAM123",
                "deviceType": "MODEL",
                "version": "V2",
                "supportExt": {"384": support},
            }
        ],
        "PRODUCTS_INFO": {_KEY: {"profile": profile}},
        # Presence here does not qualify the location as a scheduled-light setting.
        "FEATURE_INFO": {
            "CAM123": {"1": {"Video": {"InfoMgr": {"DeviceLongitudeLatitude": _point()}}}}
        },
    }


def _actions(sent):
    return [(req.method, urlsplit(req.url).path) for req in sent]


@pytest.mark.parametrize(
    ("lat", "lon", "expected"),
    [
        # Android's map callback preserves fractional seconds in both hemispheres.
        (12.50390625, -34.75390625, _point((12, 30, 14.0625), (34, 45, 14.0625), "N", "W")),
        (-12.50390625, 34.75390625, _point((12, 30, 14.0625), (34, 45, 14.0625), "S", "E")),
        # Unlike the app, keep the direction and unsigned magnitudes at exact minutes.
        (12.5, 34.75, _point((12, 30, 0), (34, 45, 0), "N", "E")),
        (-12.5, -34.75, _point((12, 30, 0), (34, 45, 0), "S", "W")),
        (-90, 180, _point((90, 0, 0), (180, 0, 0), "S", "E")),
        (90, -180, _point((90, 0, 0), (180, 0, 0), "N", "W")),
        (0, -0.25, _point((0, 0, 0), (0, 15, 0), "S", "W")),
        (-0.125, 0, _point((0, 7, 30), (0, 0, 0), "S", "E")),
    ],
)
def test_location_wire_and_readback(device_requests, lat, lon, expected):
    client, sent, replies = device_requests
    page = _page(index=1)
    page["deviceInfos"][0]["supportExt"] = '{"384":1}'
    product = page["PRODUCTS_INFO"][_KEY]
    product["profile"] = json.dumps(product["profile"])
    camera = EzvizCamera(client, "CAM123", {})
    replies.extend(
        [page, {**_OK, "data": _point(ns="", ew="")}, _OK, page, {**_OK, "data": expected}]
    )
    camera.set_scheduled_light_location(latitude=lat, longitude=lon)
    result = camera.get_scheduled_light_location()
    assert result == (lat, lon)
    assert _actions(sent) == [
        ("GET", _PAGE),
        ("GET", _LOCATION),
        ("PUT", _LOCATION),
        ("GET", _PAGE),
        ("GET", _LOCATION),
    ]
    req = sent[2]
    assert not urlsplit(req.url).query
    assert req.headers["Content-Type"] == "application/json"
    assert json.loads(req.body) == {"value": expected}
    assert not sent[1].body and not sent[-1].body


def test_clear_sends_only_android_off_sentinel(device_requests):
    client, sent, replies = device_requests
    replies.extend([_page(), {**_OK, "data": _point((0, 0, 0.25))}, _OK])
    EzvizCamera(client, "CAM123", {}).clear_scheduled_light_location()
    assert _actions(sent) == [("GET", _PAGE), ("GET", _LOCATION), ("PUT", _LOCATION)]
    assert json.loads(sent[-1].body) == {"value": _point()}


@pytest.mark.parametrize("stored", [_point(), _point(ns="", ew=""), _point(ns="N", ew="W")])
def test_clear_skips_already_disabled_and_getter_returns_none(device_requests, stored):
    client, sent, replies = device_requests
    camera = EzvizCamera(client, "CAM123", {})
    replies.extend([_page(), {**_OK, "data": stored}] * 2)
    camera.clear_scheduled_light_location()
    result = camera.get_scheduled_light_location()
    assert result is None
    assert _actions(sent) == [("GET", _PAGE), ("GET", _LOCATION)] * 2


def test_set_does_not_resend_unchanged_coordinates(device_requests):
    client, sent, replies = device_requests
    replies.extend([_page(), {**_OK, "data": _point((12, 30, 0), (34, 45, 0), "N", "W")}])
    EzvizCamera(client, "CAM123", {}).set_scheduled_light_location(latitude=12.5, longitude=-34.75)
    assert _actions(sent) == [("GET", _PAGE), ("GET", _LOCATION)]


@pytest.mark.parametrize(
    ("lat", "lon"),
    [
        (0, 0),
        (0.0, -0.0),
        (True, 1),
        (1, False),
        ("1", 2),
        (None, 2),
        (91, 0),
        (-90.1, 0),
        (0, 181),
        (0, -180.1),
        (float("nan"), 1),
        (1, float("inf")),
        (10**400, 0),
    ],
)
def test_invalid_coordinates_never_send_a_request(device_requests, lat, lon):
    client, sent, _ = device_requests
    with pytest.raises(ValueError):
        EzvizCamera(client, "CAM123", {}).set_scheduled_light_location(latitude=lat, longitude=lon)
    assert not sent


@pytest.mark.parametrize(
    "kwargs",
    [
        {"support": 0},
        {"support": True},
        {"access": "r"},
        {"access": None},
        {"resource": "global"},
        {"index": 0},
        {"index": 2},
        {"index": True},
        {"domain": "LightControl"},
        {"section": "actions"},
        {"section": "events"},
    ],
)
def test_write_requires_matching_writable_property_on_video_one(device_requests, kwargs):
    client, sent, replies = device_requests
    replies.append(_page(**kwargs))
    # A cached supported device or FEATURE_INFO row must never override the fresh profile.
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, "CAM123", {"supportExt": {"384": 1}}).clear_scheduled_light_location()
    assert _actions(sent) == [("GET", _PAGE)]


def test_read_only_profile_allows_get_but_not_set(device_requests):
    client, sent, replies = device_requests
    camera = EzvizCamera(client, "CAM123", {})
    replies.extend([_page(access="r"), {**_OK, "data": _point((0, 30, 0))}, _page(access="r")])
    result = camera.get_scheduled_light_location()
    assert result == (-0.5, 0.0)
    with pytest.raises(PyEzvizError, match="access"):
        camera.set_scheduled_light_location(latitude=1, longitude=2)
    assert _actions(sent) == [("GET", _PAGE), ("GET", _LOCATION), ("GET", _PAGE)]


@pytest.mark.parametrize(
    "problem",
    [
        "other camera",
        "other firmware",
        "missing version",
        "duplicate device",
        "duplicate resource",
        "duplicate property",
        "invalid profile",
    ],
)
def test_write_requires_unique_current_device_and_profile(device_requests, problem):
    client, sent, replies = device_requests
    page = _page()
    device = page["deviceInfos"][0]
    product = page["PRODUCTS_INFO"][_KEY]
    resources = product["profile"]["resources"]
    if problem == "other camera":
        device["deviceSerial"] = "OTHER"
    elif problem == "other firmware":
        device["version"] = "V3"
    elif problem == "missing version":
        del device["version"]
    elif problem == "duplicate device":
        page["deviceInfos"].append(device)
    elif problem == "duplicate resource":
        resources.append(resources[0])
    elif problem == "duplicate property":
        props = resources[0]["domains"][0]["props"]
        props.append(props[0])
    else:
        product["profile"] = "not JSON"
    replies.append(page)
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, "CAM123", {}).set_scheduled_light_location(latitude=1, longitude=2)
    assert _actions(sent) == [("GET", _PAGE)]


@pytest.mark.parametrize(
    "data",
    [
        None,
        {},
        {"Latitude": {}},
        {**_point(), "altitude": 1},
        {**_point(), "Latitude": {**_point()["Latitude"], "extra": 0}},
        _point((False, 0, 0)),
        _point((1, 60, 0)),
        _point((0, 0, 60)),
        _point((0, 0, -1)),
        _point((0, 0, 5e-324)),  # A nonzero wire value must not underflow to the off sentinel.
        _point(lon=(180, 0, 0.1)),
        _point(lat=(90, 1, 0)),
        _point(lat=(-12, -30, 0)),
        _point(ns="X"),
        _point(lon=(1, 0, 0), ew=""),
        _point(lat=(1, 0, 0), ns="E"),
    ],
)
def test_invalid_or_unrecognized_state_is_not_off_or_replaced(device_requests, data):
    client, sent, replies = device_requests
    replies.extend([_page(), {**_OK, "data": data}])
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, "CAM123", {}).clear_scheduled_light_location()
    assert _actions(sent) == [("GET", _PAGE), ("GET", _LOCATION)]


@pytest.mark.parametrize(
    ("method", "status"),
    [("GET", 200), ("GET", 302), ("GET", 401), ("PUT", 200), ("PUT", 307), ("PUT", 401)],
)
def test_rejection_does_not_fall_back_redirect_or_replay(
    device_requests, monkeypatch, method, status
):
    client, sent, replies = device_requests
    replies.append(_page())
    if method == "PUT":
        replies.append({**_OK, "data": _point()})
    normal_send = requests.Session.send

    def send(session, request, **kwargs):
        if replies:
            return normal_send(session, request, **kwargs)
        assert (request.method, urlsplit(request.url).path) == (method, _LOCATION)
        assert kwargs["allow_redirects"] is False
        sent.append(request)
        response = requests.Response()
        response.status_code = status
        response.headers["Location"] = "https://other.invalid/"
        response._content = b'{"meta":{"code":403},"resultCode":0}'  # noqa: SLF001 - offline response
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    monkeypatch.setattr(client, "login", lambda: pytest.fail("unexpected re-login"))
    with pytest.raises((PyEzvizError, HTTPError)):
        EzvizCamera(client, "CAM123", {}).set_scheduled_light_location(latitude=1, longitude=2)
    expected = [("GET", _PAGE), ("GET", _LOCATION)]
    if method == "PUT":
        expected.append(("PUT", _LOCATION))
    assert _actions(sent) == expected
