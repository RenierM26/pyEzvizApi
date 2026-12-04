"""Android editor guards on live resource data, using synthetic offline responses."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from pyezvizapi.devices.camera import EzvizCamera
from pyezvizapi.exceptions import PyEzvizError
from tests.devices.android_editor_fixtures import editor_page, human_editor_replies, profile_domain

_OK = {"meta": {"code": 200}}
_SERIAL = "CAM123"
_CAR = "app_car_detect$:$MSY72"
_LINK = "/FillLight/MixFillLightEnabled/prop"
_EXPOSURE = "ImageSupplementLightEventIntelligenceModeParams"


def _light_value(app_id):
    return {**_OK, "data": {"configLists": [{"appId": app_id, "path": _LINK, "payload": "false"}]}}


def test_c8pf_cooldown_read_uses_current_category(device_requests):
    client, sent, replies = device_requests
    camera = EzvizCamera(client, _SERIAL, {})
    replies.extend([editor_page(subcategory="C8PF"), {**_OK, "value": "300"}])
    value = camera.get_device_message_interval(channel=0)
    assert value == 300
    assert parse_qs(urlsplit(sent[-1].url).query)["channelNo"] == ["2"]


@pytest.mark.parametrize("write", [False, True])
def test_cooldown_no_missing_device_fallback(device_requests, monkeypatch, write):
    client, sent, _ = device_requests
    monkeypatch.setattr(client, "get_device_infos", lambda _: {})
    camera = EzvizCamera(client, _SERIAL, {})
    with pytest.raises(PyEzvizError):
        if write:
            camera.set_device_message_interval(5, channel=0)
        else:
            camera.get_device_message_interval(channel=0)
    assert not sent


@pytest.mark.parametrize(
    ("base", "token"),
    [("app_human_detect", "1"), ("app_car_detect", "2"), ("app_video_change", "3")],
)
@pytest.mark.parametrize("managed", [True, False])
def test_event_light_uses_editor_row_and_loaded_app_when_managed(
    device_requests, base, token, managed
):
    client, sent, replies = device_requests
    app_id = base + "$:$MSY72"
    replies.append(editor_page({"702": token, "508": int(managed)}))
    if managed:
        replies.append({**_OK, "data": {"loadedList": [{"id": base}], "nativeList": []}})
    replies.extend([_light_value(app_id), _OK])
    EzvizCamera(client, _SERIAL, {}).set_event_light_enabled(app_id, True)
    assert len(sent) == (4 if managed else 3)
    if managed:
        assert urlsplit(sent[1].url).path.endswith("/CAM123/opaque%3A1")
    assert urlsplit(sent[-1].url).path.endswith("/Video/1/IntelligentAPP/ModifyAppFunctionCfgs")
    assert json.loads(sent[-1].body) == {
        "value": {"configLists": [{"appId": app_id, "path": _LINK, "payload": "true"}]}
    }


@pytest.mark.parametrize(
    ("flags", "loaded"),
    [
        ({"702": "1"}, None),
        ({"702": "2", "508": "unknown"}, None),
        ({"702": "2", "508": 1}, []),
        ({"702": "2", "508": 1}, [{"id": "app_human_detect"}]),
        ({"702": "2", "508": 1}, [{"id": "app_car_detect"}] * 2),
    ],
)
def test_event_light_rejects_unavailable_linkage_before_query(device_requests, flags, loaded):
    client, sent, replies = device_requests
    replies.append(editor_page(flags))
    if loaded is not None:
        replies.append(
            {**_OK, "data": {"loadedList": loaded, "nativeList": [{"id": _CAR, "loadStatus": 1}]}}
        )
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, _SERIAL, {}).set_event_light_enabled(_CAR, True)
    assert all(r.method == "GET" for r in sent)
    assert len(sent) == (1 if loaded is None else 2)


@pytest.mark.parametrize("app_id", ["app_car_detect", "app_car_detect$:$different", "arbitrary"])
def test_event_light_rejects_untraced_id_before_network(device_requests, app_id):
    client, sent, _ = device_requests
    with pytest.raises(ValueError):
        EzvizCamera(client, _SERIAL, {}).set_event_light_enabled(app_id, True)
    assert not sent


@pytest.mark.parametrize("state", [{"enabled": True}, {"enabled": 0}, {}])
def test_manual_brightness_refuses_active_or_unreadable_auto_exposure(device_requests, state):
    client, sent, replies = device_requests
    replies.extend(
        [
            editor_page(domains=[profile_domain("SupplementLightMgr", _EXPOSURE)]),
            {**_OK, "data": state},
        ]
    )
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, _SERIAL, {}).set_spotlight_brightness(77, channel=0)
    assert len(sent) == 2 and all(r.method == "GET" for r in sent)
    assert urlsplit(sent[-1].url).path.endswith("/Video/1/SupplementLightMgr/" + _EXPOSURE)


def test_manual_brightness_checks_exposure_then_preserves_channel_config(device_requests):
    client, sent, replies = device_requests
    config = {"graphicType": 1, "luminance": 50, "field": 9}
    replies.extend(
        [
            editor_page(domains=[profile_domain("SupplementLightMgr", _EXPOSURE, "r")]),
            {**_OK, "data": {"enabled": False}},
            {**_OK, "valueInfo": config},
            _OK,
        ]
    )
    EzvizCamera(client, _SERIAL, {}).set_spotlight_brightness(77, channel=0)
    assert [r.method for r in sent] == ["GET", "GET", "GET", "PUT"]
    assert urlsplit(sent[-1].url).path.endswith("/CAM123/0/op")
    assert json.loads(parse_qs(urlsplit(sent[-1].url).query)["value"][0]) == {
        **config,
        "luminance": 77,
    }


@pytest.mark.parametrize("where", ["new fields", "unsupported mode"])
def test_exposure_write_does_not_reset_unrecognized_settings(device_requests, where):
    client, sent, replies = device_requests
    fields = {"new": 1} if where == "new fields" else {"brightnessAdjustmentMode": "manual"}
    replies.extend(
        [
            editor_page(domains=[profile_domain("SupplementLightMgr", _EXPOSURE)]),
            {**_OK, "data": {"enabled": True, **fields}},
        ]
    )
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, _SERIAL, {}).set_spotlight_auto_exposure_enabled(False)
    assert len(sent) == 2 and all(r.method == "GET" for r in sent)


def test_human_lingering_refuses_to_discard_extra_property_fields(device_requests):
    client, sent, replies = device_requests
    replies.extend([*human_editor_replies(), {**_OK, "data": {"staytime": 5, "future": True}}])
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, _SERIAL, {}).set_human_lingering_duration(7)
    assert [r.method for r in sent] == ["GET"] * 3


@pytest.mark.parametrize("control", ["noise", "type", "brightness", "notify", "linger"])
@pytest.mark.parametrize("status", [200, 307, 401])
def test_guarded_setting_writes_are_one_shot(device_requests, monkeypatch, control, status):
    client, sent, replies = device_requests
    camera = EzvizCamera(client, _SERIAL, {})
    if control == "brightness":
        replies.append(editor_page())
    if control != "linger":
        monkeypatch.setattr(
            client,
            "get_device_infos",
            lambda _: {"supportExt": {"548": "1,2", "549": "0,2", "509": 1, "444": "6"}},
        )
        replies.append(
            {**_OK, "valueInfo": {"type": 0, "db": 75, "graphicType": 1, "luminance": 25, "pir": 0}}
        )
    else:
        replies.extend([*human_editor_replies(), {**_OK, "data": {"staytime": 5}}])
    calls = {
        "noise": lambda: camera.set_loud_noise_sensitivity("high", channel=0),
        "type": lambda: camera.set_sound_detection_type(1, channel=0),
        "brightness": lambda: camera.set_spotlight_brightness(60, channel=0),
        "notify": lambda: camera.set_message_notification_type("pir", True, channel=0),
        "linger": lambda: camera.set_human_lingering_duration(15),
    }
    normal_send = requests.Session.send

    def send(session, request, **kwargs):
        if request.method == "GET":
            return normal_send(session, request, **kwargs)
        assert request.method == "PUT" and kwargs["allow_redirects"] is False
        sent.append(request)
        response = requests.Response()
        response.status_code = status
        response.headers["Location"] = "https://other.invalid/"
        response._content = json.dumps(  # noqa: SLF001 - synthetic HTTP response
            {"meta": {"code": 403 if status == 200 else 200}, "resultCode": 0}
        ).encode()
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    monkeypatch.setattr(client, "login", lambda: pytest.fail("unexpected re-login"))
    with pytest.raises(PyEzvizError):
        calls[control]()
    assert [r.method for r in sent].count("PUT") == 1


@pytest.mark.parametrize(
    "flags,subcategory,domains",
    [
        ({"274": 5}, "EB3", []),
        ({"274": 2, "646": 1}, "EB3", []),
        ({"274": 2, "688": "3,4"}, "EB3", []),
        ({"688": "1"}, "HP3", []),
        ({"688": "1"}, "EP3x", []),
        ({"688": "1"}, None, []),
        ({"688": "7"}, "EB3", [profile_domain("FillLight", "BrightnessCfg")]),
        ({"274": 2}, "EB3", [profile_domain("SupplementLightMgr", _EXPOSURE, "w")]),
        (
            {"274": 2},
            "EB3",
            [
                {
                    "identifier": "SupplementLightMgr",
                    "props": [],
                    "actions": [{"identifier": _EXPOSURE}],
                }
            ],
        ),
    ],
)
def test_brightness_requires_matching_single_slider(device_requests, flags, subcategory, domains):
    client, sent, replies = device_requests
    replies.append(editor_page(flags, domains, subcategory=subcategory))
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, _SERIAL, {}).set_spotlight_brightness(70, channel=0)
    assert [r.method for r in sent] == ["GET"]


@pytest.mark.parametrize("category,allows", [("BatteryCamera", False), ("IPC", True)])
def test_brightness_mode_five_lock_is_battery_specific(device_requests, category, allows):
    client, sent, replies = device_requests
    config = {"graphicType": 5, "luminance": 50}
    replies.extend([editor_page({"688": "1,7"}, category=category), {**_OK, "valueInfo": config}])
    camera = EzvizCamera(client, _SERIAL, {})
    if allows:
        replies.append(_OK)
        camera.set_spotlight_brightness(75, channel=0)
        assert json.loads(parse_qs(urlsplit(sent[-1].url).query)["value"][0]) == {
            **config,
            "luminance": 75,
        }
    else:
        with pytest.raises(PyEzvizError):
            camera.set_spotlight_brightness(75, channel=0)
    assert [r.method for r in sent] == (["GET", "GET", "PUT"] if allows else ["GET", "GET"])


@pytest.mark.parametrize(
    "domains",
    [
        [],
        [profile_domain("SupplementLightMgr", _EXPOSURE, "r")],
        [profile_domain("SupplementLightMgr", _EXPOSURE)] * 2,
    ],
)
def test_exposure_requires_unique_writable_profile(device_requests, domains):
    client, sent, replies = device_requests
    replies.append(editor_page(domains=domains))
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, _SERIAL, {}).set_spotlight_auto_exposure_enabled(True)
    assert [r.method for r in sent] == ["GET"]


@pytest.mark.parametrize(
    "control,flags",
    [
        ("noise", {"548": "2", "549": "0"}),
        ("noise", {"548": "2", "549": "1,0"}),
        ("type", {"548": "-1,1,4"}),
    ],
)
def test_sound_editor_does_not_enable_hidden_selections(
    device_requests, monkeypatch, control, flags
):
    client, sent, _ = device_requests
    monkeypatch.setattr(client, "get_device_infos", lambda _: {"supportExt": flags})
    camera = EzvizCamera(client, _SERIAL, {})
    with pytest.raises(PyEzvizError):
        if control == "noise":
            camera.set_loud_noise_sensitivity("low", channel=0)
        else:
            camera.set_sound_detection_type(3, channel=0)
    assert not sent


def test_failed_light_plan_read_cannot_supply_a_replacement(device_requests, monkeypatch):
    client, sent, replies = device_requests
    monkeypatch.setattr(client, "get_device_infos", lambda _: {"supportExt": {"384": 1}})
    replies.append(
        {
            "meta": {"code": 403},
            "resultCode": 0,
            "timingPlanInfos": [{"enable": 1, "timingPlanInfos": []}],
        }
    )
    with pytest.raises(PyEzvizError, match="read scheduled light plan"):
        EzvizCamera(client, _SERIAL, {}).add_scheduled_light_window(
            weekdays=[0], start_time="08:00", end_time="09:00"
        )
    assert [r.method for r in sent] == ["GET"]


@pytest.mark.parametrize("enable", [0, 1, 2, None, "0", False])
def test_human_lingering_checks_live_time_lapse_before_property(device_requests, enable):
    client, sent, replies = device_requests
    replies.extend([*human_editor_replies(time_lapse=True), {**_OK, "data": {"enable": enable}}])
    camera = EzvizCamera(client, _SERIAL, {})
    if type(enable) is int and enable == 0:
        replies.extend([{**_OK, "data": {"staytime": 5}}, _OK])
        camera.set_human_lingering_duration(20)
        assert json.loads(sent[-1].body) == {"value": {"staytime": 20}}
    else:
        with pytest.raises(PyEzvizError):
            camera.set_human_lingering_duration(20)
        assert [r.method for r in sent] == ["GET"] * 3
    assert urlsplit(sent[2].url).path.endswith("/Video/1/BatCustomSpecial/TimeLapseMode")


@pytest.mark.parametrize("bad", ["inactive", "other", "no ability", "duplicate"])
def test_human_lingering_requires_active_capable_app(device_requests, bad):
    client, sent, replies = device_requests
    page, detail = human_editor_replies()
    data = detail["data"]
    if bad == "inactive":
        data["nativeList"][0]["loadStatus"] = 0
    elif bad == "other":
        data["nativeList"][0]["id"] = "app_other"
    elif bad == "no ability":
        data["abilityConfigs"][0]["abilityList"] = []
    else:
        data["abilityConfigs"] *= 2
    replies.extend([page, detail])
    with pytest.raises(PyEzvizError):
        EzvizCamera(client, _SERIAL, {}).set_human_lingering_duration(5)
    assert [r.method for r in sent] == ["GET"] * 2


def test_el3_human_lingering_uses_active_legacy_app(device_requests):
    client, sent, replies = device_requests
    replies.extend(
        [
            editor_page(
                {},
                [
                    profile_domain("HumanDetection", "LongStayTime"),
                    profile_domain("BatCustomSpecial", "TimeLapseMode"),
                ],
                category="IPC",
                subcategory="EL3",
            ),
            {**_OK, "data": {"nativeList": [{"id": "app_human_detect", "loadStatus": "1"}]}},
            {**_OK, "data": {"staytime": 15}},
            _OK,
        ]
    )
    EzvizCamera(client, _SERIAL, {}).set_human_lingering_duration(0)
    assert [r.method for r in sent] == ["GET", "GET", "GET", "PUT"]
    assert all("TimeLapseMode" not in r.url for r in sent)


def test_rejected_time_lapse_read_does_not_qualify_lingering(device_requests):
    client, sent, replies = device_requests
    replies.extend(
        [
            *human_editor_replies(time_lapse=True),
            {"meta": {"code": 403}, "resultCode": 0, "data": {"enable": 0}},
        ]
    )
    with pytest.raises(PyEzvizError, match="check time-lapse"):
        EzvizCamera(client, _SERIAL, {}).set_human_lingering_duration(15)
    assert [r.method for r in sent] == ["GET"] * 3
