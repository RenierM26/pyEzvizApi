"""Offline contracts for both Android scene-6 wireless chime pickers."""

from copy import deepcopy
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from pyezvizapi.devices import chime_rules as rules
from pyezvizapi.exceptions import PyEzvizError

_OK = {"meta": {"code": 200}}
_FAIL = {"meta": {"code": 2003}}
_API = "/v3/inter/connection/v1/rule"
_DOORBELL = "BELL00001-2"
_CHIME = "CHIM00001"
_RELAY = "CHIM00002"
_CAMERA = {
    "deviceInfos": {
        "deviceSerial": _DOORBELL,
        "name": "Porch",
        "supportExt": {"550": "1", "734": 1, "735": "1"},
    }
}


def _scene(rule_id=11, *, event="call", target=_CHIME, serial=_DOORBELL):
    domain, identifier = ("CallSignalMgr", "VoiceTalkEvent") if event == "call" else ("PIR", "PIR")
    return {
        "sceneType": 6,
        "ruleId": rule_id,
        "ruleEnable": int(event == "call"),
        "ruleName": f"{event} scene",
        "weekdays": '["1","5"]',
        "startTime": "09:00",
        "endTime": "20:00",
        "autoRulePageOnAndIfs": [
            {
                "deviceSerial": serial,
                "eventData": 1,
                "localIndex": "1",
                "resourceName": "Porch",
                "resourceType": "Video",
                "domainIdentifier": domain,
                "identifier": identifier,
                "eventSubTypeEnum": "DEVICE_EVENT_V3",
            }
        ],
        "autoRulePageThens": [
            {
                "deviceSerial": target,
                "identifier": "PlaySpecificSound",
                "domainIdentifier": "SoundSetting",
                "actionType": "V3_OPERATE",
                "localIndex": "0",
                "actionParams": {"playSoundType": event, "index": 3, "extension": "keep"},
            }
        ],
    }


def _target(serial=_CHIME, **overrides):
    return {
        "deviceSerial": serial,
        "resourceName": "Hall",
        "localIndex": "2",
        "online": False,
        "groupId": "8",
        "showIcon": "synthetic-icon",
        **overrides,
    }


def _assert_paths(sent, *paths):
    assert [(r.method, urlsplit(r.url).path) for r in sent] == [
        (method, _API + path) for method, path in paths
    ]


def test_scene_list_filters_by_exact_trigger_and_action_contract(device_requests):
    client, sent, replies = device_requests
    press = _scene()
    alarm = _scene(12, event="alarm")
    action = alarm["autoRulePageThens"][0]
    action["actionParams"] = json.dumps(action["actionParams"])
    old = _scene(13)
    old["autoRulePageThens"][0].update(identifier="RingSound", domainIdentifier="inter_connection")
    extra = _scene(14)
    extra["autoRulePageOnAndIfs"].append({"identifier": "OtherCondition"})
    wrong = _scene(15, serial="OTHERBELL")
    missing = _scene(16)
    missing["autoRulePageThens"][0]["actionParams"] = ""
    replies.append({**_OK, "autoRules": [press, old, extra, alarm, wrong, missing]})

    assert rules.list_wireless_chime_rules(client, _DOORBELL) == (
        rules.WirelessChimeRule(11, _CHIME, rules.WirelessChimeEvent.CALL, True, 3),
        rules.WirelessChimeRule(12, _CHIME, rules.WirelessChimeEvent.ALARM, False, 3),
    )
    _assert_paths(sent, ("GET", "/manager/device/scenes"))
    assert parse_qs(urlsplit(sent[0].url).query) == {
        "deviceSerial": [_DOORBELL],
        "sceneType": ["6"],
    }
    assert sent[0].body is None


def test_pickers_are_inferred_from_the_snapshot_not_talk_support():
    assert rules.wireless_chime_pickers(_CAMERA) == (
        rules.WirelessChimePicker.WIRELESS,
        rules.WirelessChimePicker.LINKAGE,
    )
    assert rules.wireless_chime_pickers({"supportExt": {"550": True, "735": 0}}) == ()
    assert (
        rules.wireless_chime_pickers({"deviceCategory": "DBChime", "supportExt": {"550": "1"}})
        == ()
    )


def test_cloud_discovery_excludes_self_existing_and_unaddressable_rows(device_requests):
    client, sent, replies = device_requests
    replies.append({**_OK, "autoRules": [_scene(target="EXISTING")]})
    replies.append(
        {
            **_OK,
            "onAndIfDeviceVos": [
                _target("BELL00001"),
                _target("EXISTING"),
                _target(),
                {"deviceSerial": "MISSINGINDEX", "online": True},
                {},
                {"deviceSerial": "NONAME", "localIndex": "0"},
            ],
        }
    )
    assert rules.list_wireless_chime_targets(client, _DOORBELL, _CAMERA) == (
        rules.WirelessChimeTarget(_CHIME, "Hall", False),
        rules.WirelessChimeTarget("NONAME", "NONAME", None),
    )
    _assert_paths(
        sent, ("GET", "/manager/device/scenes"), ("GET", "/configuration/then/device/list")
    )
    assert parse_qs(urlsplit(sent[1].url).query) == {
        "type": ["then"],
        "refDeviceSerial": ["BELL00001"],
        "deviceCategory": ["DBChime"],
    }


def test_cloud_picker_creates_exactly_a_call_and_motion_pair(device_requests):
    client, sent, replies = device_requests
    replies.extend([_OK, {**_OK, "onAndIfDeviceVos": [_target()]}, {**_OK, "sceneIds": [11, 12]}])
    rules.link_wireless_chime(client, _DOORBELL, _CHIME, _CAMERA)
    _assert_paths(
        sent,
        ("GET", "/manager/device/scenes"),
        ("GET", "/configuration/then/device/list"),
        ("POST", "/manager/batch/create/rule"),
    )
    post = sent[-1]
    assert post.headers["featureCode"] == client.feature_code
    assert post.headers["Content-Type"] == "application/json"
    assert not urlsplit(post.url).query
    call, alarm = json.loads(post.body)
    for scene, domain, identifier, event, enabled in (
        (call, "CallSignalMgr", "VoiceTalkEvent", "call", 1),
        (alarm, "PIR", "PIR", "alarm", 0),
    ):
        assert {**scene["ruleBaseInfoQo"], "ruleName": "<localized>"} == {
            "homePageDisplaySwitch": 0,
            "backgroundUrl": "",
            "familyId": 0,
            "jobId": 0,
            "weekdays": '["1","2","3","4","5","6","7"]',
            "ruleName": "<localized>",
            "startTime": "00:00",
            "displaySwitch": 1,
            "endTime": "n00:00",
            "sceneType": 6,
            "ruleId": 0,
            "enableSwitch": enabled,
        }
        assert scene["ifInfoQos"] == []
        assert scene["onInfoQo"] == {
            "identifier": identifier,
            "domainIdentifier": domain,
            "eventSubType": "DEVICE_EVENT_V3",
            "dataType": "integer",
            "onlineStatus": 1,
            "eventSource": _DOORBELL,
            "eventType": "DEVICE_EVENT",
            "judgeMethod": "equals",
            "eventData": 1,
            "eventDesc": "",
            "localIndex": "1",
            "blnExist": 1,
            "resourceType": "Video",
            "resourceName": "Porch",
            "exist": 1,
        }
        assert scene["thenInfoQos"] == [
            {
                "identifier": "PlaySpecificSound",
                "domainIdentifier": "SoundSetting",
                "actionType": "V3_OPERATE",
                "targetCategory": "DEVICE_ACTION",
                "actionTarget": _CHIME,
                "localIndex": "2",
                "deviceType": "",
                "actionParams": {"playSoundType": event, "index": 0},
                "dataType": "integer",
                "groupId": "8",
                "onlineStatus": 1,
                "resourceName": "Hall",
                "actionParamsDesc": "",
                "resourceCategory": "global",
                "exist": 1,
                "groupName": "",
                "delay": "",
                "online": False,
                "id": 1,
                "showIcon": "synthetic-icon",
            }
        ]


def _inventory():
    def info(serial, **overrides):
        return {
            "deviceSerial": serial,
            "name": "Hall",
            "deviceType": "CS-CHIME",
            "deviceCategory": "DBChime",
            "supportExt": '{"735":1}',
            "status": 1,
            **overrides,
        }

    return {
        **_OK,
        "deviceInfos": [
            info(_CHIME),
            info(_RELAY),
            info("OFFLINE", status=0),
            info("SHARED"),
            info("NOOWNER"),
            info("OTHER", deviceCategory="IPC"),
            info("UNSUPPORTED", supportExt={}),
            info("EXISTING"),
        ],
        "resourceInfos": [
            {"deviceSerial": serial, "shareType": share}
            for serial, share in (
                (_CHIME, 0),
                (_RELAY, 1),
                ("OFFLINE", 0),
                ("SHARED", 2),
                ("OTHER", 0),
                ("UNSUPPORTED", 0),
                ("EXISTING", 0),
            )
        ],
        "CLOUD": {},
        "page": {"hasNext": False},
    }


def test_inventory_picker_excludes_the_relay_and_nonowned_or_ineligible_resources(device_requests):
    client, sent, replies = device_requests
    scenes = {**_OK, "autoRules": [_scene(target="EXISTING")]}
    relay = {**_OK, "data": {"deviceList": [{"serialNum": _RELAY}]}}
    replies.extend([scenes, relay, _inventory(), scenes, relay, _inventory(), _OK])
    picker = rules.WirelessChimePicker.LINKAGE
    assert rules.list_wireless_chime_targets(client, _DOORBELL, _CAMERA, picker=picker) == (
        rules.WirelessChimeTarget(_CHIME, "Hall", True),
    )
    rules.link_wireless_chime(client, _DOORBELL, _CHIME, _CAMERA, picker=picker)

    assert [(r.method, urlsplit(r.url).path) for r in sent] == [
        ("GET", f"{_API}/manager/device/scenes"),
        ("GET", f"/v3/iot-feature/feature/{_DOORBELL}/Video/1/EZLink/LocalDeviceAssociation"),
        ("GET", "/v3/userdevices/v1/resources/pagelist"),
    ] * 2 + [("POST", f"{_API}/manager/batch/create/rule")]
    actions = [scene["thenInfoQos"][0] for scene in json.loads(sent[-1].body)]
    assert [(act["actionTarget"], act["localIndex"], act["deviceType"]) for act in actions] == [
        (_CHIME, "0", "CS-CHIME"),
        (_CHIME, "0", "CS-CHIME"),
    ]


def test_inventory_picker_requires_known_relay_state_when_advertised(device_requests):
    client, sent, replies = device_requests
    replies.extend([_OK, {**_OK, "data": {"deviceList": [{"serialNum": "unexpected"}]}}])
    with pytest.raises(PyEzvizError, match="Invalid local relay"):
        rules.link_wireless_chime(
            client,
            _DOORBELL,
            _CHIME,
            _CAMERA,
            picker=rules.WirelessChimePicker.LINKAGE,
        )
    assert [r.method for r in sent] == ["GET", "GET"]


def test_inventory_picker_without_relay_capability_does_not_probe_the_relay(device_requests):
    client, sent, replies = device_requests
    replies.extend([_OK, _inventory()])
    choices = rules.list_wireless_chime_targets(
        client,
        _DOORBELL,
        {"supportExt": {"735": "1"}},
        picker=rules.WirelessChimePicker.LINKAGE,
    )
    assert {c.serial for c in choices} == {_CHIME, _RELAY, "EXISTING"}
    assert all("LocalDeviceAssociation" not in r.url for r in sent)


@pytest.mark.parametrize(
    "rows,targets",
    [
        ([_scene()], [_target()]),
        ([], [_target(), _target()]),
        ([], [_target("OTHER")]),
        ([], [_target(localIndex="")]),
    ],
)
def test_link_rejects_existing_ambiguous_or_unavailable_targets(device_requests, rows, targets):
    client, sent, replies = device_requests
    replies.extend([{**_OK, "autoRules": rows}, {**_OK, "onAndIfDeviceVos": targets}])
    with pytest.raises(PyEzvizError, match="unique, unlinked"):
        rules.link_wireless_chime(client, _DOORBELL, _CHIME, _CAMERA)
    assert [r.method for r in sent] == ["GET", "GET"]


def test_link_rejects_wrong_source_picker_and_self_before_io(device_requests):
    client, sent, _ = device_requests
    with pytest.raises(PyEzvizError, match="does not advertise"):
        rules.link_wireless_chime(client, _DOORBELL, _CHIME, {})
    with pytest.raises(ValueError, match="match the requested serial"):
        rules.link_wireless_chime(client, "OTHER", _CHIME, _CAMERA)
    with pytest.raises(ValueError, match="different"):
        rules.link_wireless_chime(client, _DOORBELL, "BELL00001", _CAMERA)
    assert not sent


def test_update_keeps_schedule_target_and_other_scene(device_requests):
    client, sent, replies = device_requests
    call = _scene()
    motion = _scene(12, event="alarm")
    replies.extend([{**_OK, "autoRules": [call, motion]}, _OK])
    rules.set_wireless_chime_rule(client, _DOORBELL, 12, enabled=True, sound_index=19)
    _assert_paths(sent, ("GET", "/manager/device/scenes"), ("POST", "/manager/batch/create/rule"))
    (row,) = json.loads(sent[1].body)
    assert row["ruleBaseInfoQo"] == {
        "homePageDisplaySwitch": 0,
        "backgroundUrl": "",
        "familyId": 0,
        "jobId": 0,
        "weekdays": '["1","5"]',
        "ruleName": "alarm scene",
        "startTime": "09:00",
        "displaySwitch": 1,
        "endTime": "20:00",
        "sceneType": 6,
        "ruleId": 12,
        "enableSwitch": 1,
    }
    (action,) = row["thenInfoQos"]
    assert action["actionTarget"] == _CHIME and action["localIndex"] == "0"
    assert action["actionParams"] == {"playSoundType": "alarm", "index": 19, "extension": "keep"}
    assert action["delay"] == ""
    assert row["onInfoQo"]["eventSource"] == _DOORBELL


@pytest.mark.parametrize(
    ("changes", "expected_enabled", "expected_index"),
    [
        ({"sound_index": 7}, 1, 7),
        ({"enabled": False}, 0, 3),
    ],
)
def test_rule_edits_preserve_reported_action_delay(
    device_requests, changes, expected_enabled, expected_index
):
    client, sent, replies = device_requests
    call = _scene()
    call["autoRulePageThens"][0]["delay"] = "5"
    replies.extend([{**_OK, "autoRules": [call, _scene(12, event="alarm")]}, _OK])

    rules.set_wireless_chime_rule(client, _DOORBELL, 11, **changes)

    _assert_paths(sent, ("GET", "/manager/device/scenes"), ("POST", "/manager/batch/create/rule"))
    (row,) = json.loads(sent[1].body)
    assert row["ruleBaseInfoQo"]["ruleId"] == 11
    assert row["ruleBaseInfoQo"]["enableSwitch"] == expected_enabled
    (action,) = row["thenInfoQos"]
    assert action["delay"] == "5"
    assert action["actionParams"]["index"] == expected_index


def test_rule_edit_rejects_unknown_delay_shape_without_writing(device_requests):
    client, sent, replies = device_requests
    call = _scene()
    call["autoRulePageThens"][0]["delay"] = {"unexpected": True}
    replies.append({**_OK, "autoRules": [call]})

    with pytest.raises(PyEzvizError, match="unsupported action delay"):
        rules.set_wireless_chime_rule(client, _DOORBELL, 11, enabled=False)

    _assert_paths(sent, ("GET", "/manager/device/scenes"))


@pytest.mark.parametrize(
    "changes",
    [
        {"sound_index": 20},
        {"sound_index": True},
        {"enabled": 1},
        {},
    ],
)
def test_update_rejects_invalid_selection_before_io(device_requests, changes):
    client, sent, _ = device_requests
    with pytest.raises(ValueError):
        rules.set_wireless_chime_rule(client, _DOORBELL, 11, **changes)
    assert not sent


@pytest.mark.parametrize(
    "mutate",
    [
        lambda rows: rows.append(deepcopy(rows[0])),
        lambda rows: rows[0].update(autoRulePageIfs=[{"other": True}]),
        lambda rows: rows[0]["autoRulePageThens"].append(_target("OTHER")),
        lambda rows: rows[0]["autoRulePageOnAndIfs"][0].update(judgeMethod="notEquals"),
        lambda rows: rows[0]["autoRulePageOnAndIfs"][0].update(localIndex="2"),
    ],
)
def test_update_rejects_duplicate_or_unverified_scene_layout(device_requests, mutate):
    client, sent, replies = device_requests
    rows = [_scene()]
    mutate(rows)
    replies.append({**_OK, "autoRules": rows})
    with pytest.raises(PyEzvizError, match="not editable"):
        rules.set_wireless_chime_rule(client, _DOORBELL, 11, enabled=False)
    assert [r.method for r in sent] == ["GET"]


def test_update_skips_noop_and_reports_server_refusal(device_requests):
    client, sent, replies = device_requests
    read = {**_OK, "autoRules": [_scene()]}
    replies.extend([read, read, _FAIL])
    rules.set_wireless_chime_rule(client, _DOORBELL, 11, sound_index=3)
    with pytest.raises(PyEzvizError, match="Could not save"):
        rules.set_wireless_chime_rule(client, _DOORBELL, 11, sound_index=0)
    assert [r.method for r in sent] == ["GET", "GET", "POST"]


def test_unlink_deletes_only_the_target_pair(device_requests):
    client, sent, replies = device_requests
    replies.extend(
        [
            {
                **_OK,
                "autoRules": [
                    _scene(12, event="alarm"),
                    _scene(13, target="OTHER"),
                    _scene(),
                ],
            },
            _OK,
        ]
    )
    rules.unlink_wireless_chime(client, _DOORBELL, _CHIME)
    _assert_paths(sent, ("GET", "/manager/device/scenes"), ("DELETE", "/manager/batch/rules"))
    assert json.loads(sent[-1].body) == [11, 12]
    assert sent[-1].headers["Content-Type"] == "application/json"


@pytest.mark.parametrize(
    "extra",
    [
        [_scene(13)],
        [_scene(12, target="OTHER")],
        [_scene(13, serial="OTHER")],
    ],
)
def test_unlink_does_not_delete_an_ambiguous_or_old_rule_pair(device_requests, extra):
    client, sent, replies = device_requests
    replies.append({**_OK, "autoRules": [_scene(), _scene(12, event="alarm"), *extra]})
    with pytest.raises(PyEzvizError, match="unambiguous"):
        rules.unlink_wireless_chime(client, _DOORBELL, _CHIME)
    assert [r.method for r in sent] == ["GET"]


def test_scene_metadata_errors_are_not_treated_as_empty(device_requests):
    client, sent, replies = device_requests
    replies.extend([_FAIL, {**_OK, "autoRules": "malformed"}])
    for message in ("Could not list", "Invalid wireless chime response"):
        with pytest.raises(PyEzvizError, match=message):
            rules.link_wireless_chime(client, _DOORBELL, _CHIME, _CAMERA)
    assert [r.method for r in sent] == ["GET", "GET"]
