"""Android device-scene rules, separate from wired chimes and ChimeMusic."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from pyezvizapi._shared.coercion import decode_json
from pyezvizapi.constants import SupportExt
from pyezvizapi.devices.capabilities import SupportExtView
from pyezvizapi.exceptions import PyEzvizError

if TYPE_CHECKING:
    from pyezvizapi.client import EzvizClient

_RULE = "/v3/inter/connection/v1/rule"
_SCENE_TYPE = 6
_ACTION = "PlaySpecificSound"
_SOUND_INDEX = range(20)
_RELAY_SUPPORT = "734"
_LINKAGE_SUPPORT = "735"


class WirelessChimeEvent(StrEnum):
    """Independent doorbell press and motion rules."""

    CALL = "call"
    ALARM = "alarm"


class WirelessChimePicker(StrEnum):
    """Independent Android pickers for cloud-discovered and inventory chimes."""

    WIRELESS = "wireless"
    LINKAGE = "linkage"


_EVENTS = {
    WirelessChimeEvent.CALL: ("CallSignalMgr", "VoiceTalkEvent"),
    WirelessChimeEvent.ALARM: ("PIR", "PIR"),
}


@dataclass(frozen=True, slots=True)
class WirelessChimeRule:
    """One simple editable scene, with a tone index from the wireless chime picker."""

    rule_id: int
    target_serial: str
    event: WirelessChimeEvent
    enabled: bool
    sound_index: int


@dataclass(frozen=True, slots=True)
class WirelessChimeTarget:
    """An account chime available in the selected picker."""

    serial: str
    name: str
    online: bool | None


@dataclass(frozen=True, slots=True)
class _EditableRule:
    summary: WirelessChimeRule
    trigger: Mapping[str, Any]
    action: Mapping[str, Any]
    params: Mapping[str, Any]


def _object_list(
    response: Mapping[str, Any], field: str, *, optional: bool = False
) -> list[dict[str, Any]]:
    value = response.get(field)
    if value is None and optional:
        return []
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise PyEzvizError(f"Invalid wireless chime response: {field}")
    return value


def _scene_rows(client: EzvizClient, serial: str) -> list[dict[str, Any]]:
    response = client._request_json(  # noqa: SLF001
        "GET",
        f"{_RULE}/manager/device/scenes",
        params={"deviceSerial": serial, "sceneType": _SCENE_TYPE},
    )
    client._ensure_ok(response, "Could not list wireless chime rules")  # noqa: SLF001
    return _object_list(response, "autoRules", optional=True)


def _is_one(value: Any) -> bool:
    return type(value) in (int, str) and value in (1, "1")


def _target_serial(row: Mapping[str, Any]) -> str | None:
    value = row.get("deviceSerial")
    return value if isinstance(value, str) and bool(value.strip()) else None


def _is_other_device(serial: str, target: str) -> bool:
    return target not in (serial, serial.split("-", 1)[0])


def _resource_index(row: Mapping[str, Any]) -> str | None:
    value = row.get("localIndex")
    return value if isinstance(value, str) and bool(value.strip()) else None


def _editable_rule(serial: str, row: Mapping[str, Any]) -> _EditableRule | None:
    triggers, actions = row.get("autoRulePageOnAndIfs"), row.get("autoRulePageThens")
    if (
        not isinstance(triggers, list)
        or len(triggers) != 1
        or not isinstance(trigger := triggers[0], Mapping)
        or not isinstance(actions, list)
        or len(actions) != 1
        or not isinstance(action := actions[0], Mapping)
        or row.get("autoRulePageIfs")
        or row.get("ifInfoQos")
    ):
        return None
    if (
        trigger.get("deviceSerial") != serial
        or trigger.get("exist", 1) != 1
        or not _is_one(trigger.get("eventData"))
        or trigger.get("localIndex") != "1"
        or trigger.get("resourceType", "Video") != "Video"
        or trigger.get("judgeMethod", "equals") != "equals"
        or trigger.get("eventSubTypeEnum", "DEVICE_EVENT_V3") != "DEVICE_EVENT_V3"
        or action.get("identifier") != _ACTION
        or action.get("domainIdentifier") != "SoundSetting"
        or action.get("actionType") != "V3_OPERATE"
        or action.get("exist", 1) != 1
        or _resource_index(action) is None
        or (target := _target_serial(action)) is None
        or not _is_other_device(serial, target)
    ):
        return None
    params = decode_json(action.get("actionParams"))
    if not isinstance(params, Mapping):
        return None
    event = next(
        (
            choice
            for choice, (domain, identifier) in _EVENTS.items()
            if params.get("playSoundType") == choice.value
            and trigger.get("domainIdentifier") == domain
            and trigger.get("identifier") == identifier
        ),
        None,
    )
    rule_id, enabled, index = row.get("ruleId"), row.get("ruleEnable"), params.get("index")
    if (
        event is None
        or row.get("sceneType") != _SCENE_TYPE
        or type(rule_id) is not int
        or rule_id <= 0
        or type(enabled) not in (bool, int)
        or enabled not in (0, 1)
        or type(index) is not int
        or index < 0
    ):
        return None
    return _EditableRule(
        WirelessChimeRule(rule_id, target, event, bool(enabled), index), trigger, action, params
    )


def list_wireless_chime_rules(client: EzvizClient, serial: str) -> tuple[WirelessChimeRule, ...]:
    """List traced PlaySpecificSound rules, omitting unrelated or unsupported layouts."""
    return tuple(
        parsed.summary
        for row in _scene_rows(client, serial)
        if (parsed := _editable_rule(serial, row)) is not None
    )


def _discovery_rows(client: EzvizClient, serial: str) -> list[dict[str, Any]]:
    response = client._request_json(  # noqa: SLF001
        "GET",
        f"{_RULE}/configuration/then/device/list",
        params={
            "type": "then",
            "refDeviceSerial": serial.split("-", 1)[0],
            "deviceCategory": "DBChime",
        },
    )
    client._ensure_ok(response, "Could not list available wireless chimes")  # noqa: SLF001
    return _object_list(response, "onAndIfDeviceVos", optional=True)


def _device_info(device_data: Mapping[str, Any]) -> Mapping[str, Any]:
    info = device_data.get("deviceInfos", device_data)
    return info if isinstance(info, Mapping) else {}


def wireless_chime_pickers(camera_data: Mapping[str, Any]) -> tuple[WirelessChimePicker, ...]:
    """Return the doorbell's advertised scene pickers without I/O."""
    if _device_info(camera_data).get("deviceCategory") in ("DBChime", "Base"):
        return ()
    support = SupportExtView.from_camera_data(camera_data)
    return tuple(
        picker
        for picker, capability in (
            (WirelessChimePicker.WIRELESS, str(SupportExt.SupportInterconnectionDbChime.value)),
            (WirelessChimePicker.LINKAGE, _LINKAGE_SUPPORT),
        )
        if _is_one(support.get(capability))
    )


def _relay_serial(client: EzvizClient, serial: str, camera_data: Mapping[str, Any]) -> str | None:
    if not _is_one(SupportExtView.from_camera_data(camera_data).get(_RELAY_SUPPORT)):
        return None
    response = client.get_device_feature_value(
        serial, "Video", "EZLink", "LocalDeviceAssociation", local_index="1"
    )
    data = response.get("data")
    if not isinstance(data, Mapping):
        raise PyEzvizError("Missing local relay association")
    devices = _object_list(data, "deviceList")
    if not devices:
        return None
    relay = devices[0].get("serialNum")
    if len(devices) != 1 or not isinstance(relay, str) or len(relay) != 9 or not relay.strip():
        raise PyEzvizError("Invalid local relay association")
    return None if relay == "000000000" else relay


def _owned_resources(target: str, resources: Any) -> bool:
    return (
        isinstance(resources, list)
        and bool(resources)
        and all(
            isinstance(row, Mapping)
            and row.get("deviceSerial") == target
            and type(share := row.get("shareType")) is int
            and share in (0, 1)
            for row in resources
        )
    )


def _linkage_rows(
    client: EzvizClient, serial: str, camera_data: Mapping[str, Any]
) -> list[dict[str, Any]]:
    relay = _relay_serial(client, serial, camera_data)
    targets = []
    for target, data in client.get_device_infos().items():
        if not isinstance(data, Mapping) or target == relay:
            continue
        info = _device_info(data)
        if (
            info.get("deviceSerial") != target
            or info.get("deviceCategory") != "DBChime"
            or not _is_one(info.get("status"))
            or not _is_one(SupportExtView.from_camera_data(data).get(_LINKAGE_SUPPORT))
            or not _owned_resources(target, data.get("resourceInfos"))
        ):
            continue
        targets.append(
            {
                "deviceSerial": target,
                "resourceName": info.get("name"),
                "deviceType": info.get("deviceType", ""),
                "localIndex": "0",
                "online": True,
            }
        )
    return targets


def _action_targets(row: Mapping[str, Any]) -> set[str]:
    return {
        serial
        for action in _object_list(row, "autoRulePageThens", optional=True)
        if (serial := _target_serial(action)) is not None
    }


def _available_rows(
    client: EzvizClient, serial: str, camera_data: Mapping[str, Any], picker: WirelessChimePicker
) -> list[tuple[str, dict[str, Any]]]:
    if not isinstance(picker, WirelessChimePicker):
        raise ValueError("picker must be a WirelessChimePicker")
    if _device_info(camera_data).get("deviceSerial", serial) != serial:
        raise ValueError("Doorbell inventory must match the requested serial")
    if picker not in wireless_chime_pickers(camera_data):
        raise PyEzvizError("Device does not advertise the selected wireless chime picker")
    scene_targets = {
        target for row in _scene_rows(client, serial) for target in _action_targets(row)
    }
    rows = (
        _discovery_rows(client, serial)
        if picker is WirelessChimePicker.WIRELESS
        else _linkage_rows(client, serial, camera_data)
    )
    return [
        (target, row)
        for row in rows
        if (target := _target_serial(row)) is not None
        and _is_other_device(serial, target)
        and target not in scene_targets
        and _resource_index(row) is not None
    ]


def list_wireless_chime_targets(
    client: EzvizClient,
    serial: str,
    camera_data: Mapping[str, Any],
    *,
    picker: WirelessChimePicker = WirelessChimePicker.WIRELESS,
) -> tuple[WirelessChimeTarget, ...]:
    """Discover unlinked DBChime targets from one advertised picker."""
    rows = _available_rows(client, serial, camera_data, picker)
    if len({target for target, _ in rows}) != len(rows):
        raise PyEzvizError("Ambiguous wireless chime discovery")
    return tuple(
        WirelessChimeTarget(
            target,
            name if isinstance(name := row.get("resourceName"), str) and name else target,
            online if type(online := row.get("online")) is bool else None,
        )
        for target, row in rows
    )


def _rule_base(
    event: WirelessChimeEvent, *, rule_id: int = 0, enabled: bool, reported: Mapping[str, Any]
) -> dict[str, Any]:
    name = (
        "\u6309\u94c3\u58f0\u97f3"
        if event is WirelessChimeEvent.CALL
        else "\u63d0\u9192\u58f0\u97f3"
    )
    base = {
        "homePageDisplaySwitch": 0,
        "backgroundUrl": "",
        "familyId": 0,
        "jobId": 0,
        "weekdays": '["1","2","3","4","5","6","7"]',
        "ruleName": name,
        "startTime": "00:00",
        "displaySwitch": 1,
        "endTime": "n00:00",
    }
    return {
        **{key: reported.get(key, value) for key, value in base.items()},
        "sceneType": _SCENE_TYPE,
        "ruleId": rule_id,
        "enableSwitch": int(enabled),
    }


def _trigger_qo(
    serial: str,
    event: WirelessChimeEvent,
    *,
    resource_name: str = "",
    reported: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    domain, identifier = _EVENTS[event]
    trigger = {
        "identifier": identifier,
        "domainIdentifier": domain,
        "eventSubType": "DEVICE_EVENT_V3",
        "dataType": "integer",
        "onlineStatus": 1,
        "eventSource": serial,
        "eventType": "DEVICE_EVENT",
        "judgeMethod": "equals",
        "eventData": 1,
        "eventDesc": "",
        "localIndex": "1",
        "blnExist": 1,
        "resourceType": "Video",
        "resourceName": resource_name,
        "exist": 1,
    }
    if reported is not None:
        trigger.update(
            eventData=reported.get("eventData", 1),
            eventDesc=reported.get("eventDesc", ""),
            resourceName=reported.get("resourceName", ""),
            deviceType=reported.get("deviceType", ""),
            groupName="",
            online=reported.get("online", True),
            supportModify=True,
        )
    return trigger


def _action_qo(
    target: str, params: Mapping[str, Any], reported: Mapping[str, Any], *, delay: str = ""
) -> dict[str, Any]:
    return {
        "identifier": _ACTION,
        "domainIdentifier": "SoundSetting",
        "actionType": "V3_OPERATE",
        "targetCategory": "DEVICE_ACTION",
        "actionTarget": target,
        "localIndex": reported["localIndex"],
        "deviceType": reported.get("deviceType", ""),
        "actionParams": dict(params),
        "dataType": "integer",
        "groupId": reported.get("groupId", "1"),
        "onlineStatus": 1,
        "resourceName": reported.get("resourceName", ""),
        "actionParamsDesc": "",
        "resourceCategory": reported.get("resourceCategory", "global"),
        "exist": 1,
        "groupName": reported.get("groupName", ""),
        "delay": delay,
        "online": reported.get("online", True),
        "id": 1,
        "showIcon": reported.get("showIcon", ""),
    }


def _rule_qo(
    base: dict[str, Any], trigger: dict[str, Any], action: dict[str, Any]
) -> dict[str, Any]:
    return {
        "ruleBaseInfoQo": base,
        "onInfoQo": trigger,
        "ifInfoQos": [],
        "thenInfoQos": [action],
    }


def _update_scenes(client: EzvizClient, rows: list[dict[str, Any]]) -> None:
    response = client._request_json(  # noqa: SLF001
        "POST", f"{_RULE}/manager/batch/create/rule", json_body=rows
    )
    client._ensure_ok(response, "Could not save wireless chime rules")  # noqa: SLF001


def link_wireless_chime(
    client: EzvizClient,
    serial: str,
    target_serial: str,
    camera_data: Mapping[str, Any],
    *,
    picker: WirelessChimePicker = WirelessChimePicker.WIRELESS,
) -> None:
    """Create the app's call/motion pair, without pairing a relay or changing ChimeMusic.

    The press rule starts enabled, motion disabled, both on the first tone.
    Refresh rules afterwards rather than assuming locally assigned IDs.
    """
    if (
        not isinstance(target_serial, str)
        or not target_serial.strip()
        or not _is_other_device(serial, target_serial)
    ):
        raise ValueError("Select a different wireless chime")
    matches = [
        row
        for target, row in _available_rows(client, serial, camera_data, picker)
        if target == target_serial
    ]
    if len(matches) != 1:
        raise PyEzvizError("Wireless chime is not a unique, unlinked target")
    name = _device_info(camera_data).get("name")
    _update_scenes(
        client,
        [
            _rule_qo(
                _rule_base(event, enabled=event is WirelessChimeEvent.CALL, reported={}),
                _trigger_qo(serial, event, resource_name=name if isinstance(name, str) else ""),
                _action_qo(target_serial, {"playSoundType": event.value, "index": 0}, matches[0]),
            )
            for event in WirelessChimeEvent
        ],
    )


def set_wireless_chime_rule(
    client: EzvizClient,
    serial: str,
    rule_id: int,
    *,
    enabled: bool | None = None,
    sound_index: int | None = None,
) -> None:
    """Change the selected rule's toggle and/or tone, not its sibling or target."""
    if type(rule_id) is not int or rule_id <= 0:
        raise ValueError("rule_id must be a positive integer")
    if enabled is None and sound_index is None:
        raise ValueError("Specify enabled or sound_index")
    if enabled is not None and type(enabled) is not bool:
        raise ValueError("enabled must be a bool")
    if sound_index is not None and (
        type(sound_index) is not int or sound_index not in _SOUND_INDEX
    ):
        raise ValueError("Wireless chime sound index must be from 0 to 19")
    matches = [row for row in _scene_rows(client, serial) if row.get("ruleId") == rule_id]
    if len(matches) != 1 or (parsed := _editable_rule(serial, matches[0])) is None:
        raise PyEzvizError("Wireless chime rule is missing, ambiguous, or not editable")
    rule = parsed.summary
    enabled = rule.enabled if enabled is None else enabled
    sound_index = rule.sound_index if sound_index is None else sound_index
    if enabled == rule.enabled and sound_index == rule.sound_index:
        return
    delay = parsed.action.get("delay", "")
    if not isinstance(delay, str):
        raise PyEzvizError("Cannot edit a wireless chime rule with an unsupported action delay")
    _update_scenes(
        client,
        [
            _rule_qo(
                _rule_base(rule.event, rule_id=rule.rule_id, enabled=enabled, reported=matches[0]),
                _trigger_qo(serial, rule.event, reported=parsed.trigger),
                _action_qo(
                    rule.target_serial,
                    {**parsed.params, "index": sound_index},
                    parsed.action,
                    delay=delay,
                ),
            )
        ],
    )


def unlink_wireless_chime(client: EzvizClient, serial: str, target_serial: str) -> None:
    """Delete only an unambiguous call/motion pair for this doorbell and chime."""
    if not isinstance(target_serial, str) or not target_serial.strip():
        raise ValueError("Select a wireless chime")
    rows = _scene_rows(client, serial)
    matches = [_editable_rule(serial, row) for row in rows if target_serial in _action_targets(row)]
    rules = [parsed.summary for parsed in matches if parsed is not None]
    ids = sorted(rule.rule_id for rule in rules)
    if (
        len(matches) != 2
        or {rule.event for rule in rules} != set(WirelessChimeEvent)
        or len(set(ids)) != 2
        or sum(row.get("ruleId") in ids for row in rows) != 2
    ):
        raise PyEzvizError("Wireless chime does not have one unambiguous call/motion pair")
    response = client._request_json(  # noqa: SLF001
        "DELETE", f"{_RULE}/manager/batch/rules", json_body=ids
    )
    client._ensure_ok(response, "Could not unlink wireless chime")  # noqa: SLF001
