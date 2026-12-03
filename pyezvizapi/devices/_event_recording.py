"""Write prerequisites from Android's SD-card per-algorithm recording editor."""

from collections.abc import Mapping
from typing import Any

from pyezvizapi._shared.coercion import decode_json
from pyezvizapi.devices.capabilities import SupportExtView
from pyezvizapi.exceptions import PyEzvizError

RECORDING_PATH = "/IntelligentAPP/AlgorithmLanguageRecordSwitch/prop"


def _positive_code(value: object) -> bool:
    # Accept Android's numeric/string codes, not bools or Python-only int syntax.
    return (type(value) is int and value > 0) or (
        isinstance(value, str) and value.isascii() and value.isdecimal() and bool(value.strip("0"))
    )


def _mode_gate(support: SupportExtView, status: Mapping[str, Any], switches: Any) -> None:
    # Unknown flag encodings must not silently select the legacy switch branch.
    flags = tuple(str(support.get(key, 0)) for key in ("219", "615"))
    if "1" in flags:
        optionals = status.get("optionals")
        mode = decode_json(optionals.get("Record_Mode")) if isinstance(optionals, Mapping) else None
        if not isinstance(mode, Mapping) or str(mode.get("mode")) not in ("0", "3"):
            raise PyEzvizError("Event recording requires Record_Mode 0 or 3")
        return
    if flags != ("0", "0"):
        raise PyEzvizError("Unknown recording mode capability")

    # Android's default for a missing switch is off. That is not evidence.
    matches = (
        [row for row in switches if isinstance(row, Mapping) and str(row.get("type")) == "29"]
        if isinstance(switches, list)
        else []
    )
    if len(matches) == 1:
        row = matches[0]
        enabled = row.get("enable")
        off = enabled is False or (type(enabled) is int and enabled == 0)
        if type(row["type"]) is int and str(row.get("channelNo", 0)) == "0" and off:
            return
    raise PyEzvizError("Event recording requires device switch 29 to be explicitly off")


def recording_resource(device: Mapping[str, Any]) -> str:
    """Require fresh editor prerequisites and resolve Video/1's opaque resource ID."""
    support = SupportExtView.from_camera_data(device)
    if str(support.get("682")) != "1":
        raise PyEzvizError("Per-event recording is not advertised")
    status = device.get("STATUS")
    if not isinstance(status, Mapping):
        raise PyEzvizError("Missing recording storage status")
    state = status.get("diskState")
    if not (
        _positive_code(status.get("diskNum"))
        and isinstance(state, str)
        and "0" in state
        and all(char in "0123456789-" for char in state)
    ):
        raise PyEzvizError("Per-event recording requires a working disk")
    _mode_gate(support, status, device.get("SWITCH"))

    # Discovery takes an opaque resourceId, not the "1" in the fixed IoT action route.
    rows = device.get("resourceInfos")
    rows = rows if isinstance(rows, list) else []
    matches = [
        row for row in rows if isinstance(row, Mapping) and str(row.get("localIndex")) == "1"
    ]
    if (
        len(matches) != 1
        or matches[0].get("resourceIdentifier") != "Video"
        or str(matches[0].get("resourceType", 50)) != "50"
    ):
        raise PyEzvizError("Missing or ambiguous Video/1 recording resource")
    resource_id = matches[0].get("resourceId")
    if (
        not isinstance(resource_id, str)
        or not resource_id.strip()
        or resource_id != resource_id.strip()
        or resource_id in (".", "..")
        or sum(isinstance(row, Mapping) and row.get("resourceId") == resource_id for row in rows)
        != 1
    ):
        raise PyEzvizError("Missing or ambiguous recording resource ID")
    return resource_id


def _advertises_recording(row: Any) -> bool:
    abilities = row.get("abilityList") if isinstance(row, Mapping) else None
    return isinstance(abilities, list) and any(
        isinstance(item, Mapping) and item.get("abilityKey") == RECORDING_PATH for item in abilities
    )


def require_recording_app(data: Mapping[str, Any], app_id: str) -> None:
    """Require both the visible recording section and the exact, active algorithm."""
    configs = data.get("abilityConfigs")
    if not isinstance(configs, list) or not configs or not _advertises_recording(configs[0]):
        raise PyEzvizError("The recording section is not advertised")
    matches = [row for row in configs if isinstance(row, Mapping) and row.get("appId") == app_id]
    if len(matches) != 1 or not _advertises_recording(matches[0]):
        raise PyEzvizError("The requested app does not uniquely advertise event recording")
    native = data.get("nativeList")
    statuses = (
        [
            row.get("loadStatus")
            for row in native
            if isinstance(row, Mapping) and row.get("id") == app_id
        ]
        if isinstance(native, list)
        else []
    )
    if len(statuses) != 1 or not _positive_code(statuses[0]):
        raise PyEzvizError("The requested recording app is not active or is ambiguous")
