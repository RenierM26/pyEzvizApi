"""Write guards for Android's vehicle lingering slider (Video/1 parking rule 10)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pyezvizapi._shared.coercion import decode_json
from pyezvizapi.devices._app_config import (
    native_load_status,
    require_app_ability,
    video_one_app_resource_id,
)
from pyezvizapi.devices._video_profile import device_row, require_video_one_property
from pyezvizapi.exceptions import PyEzvizError

PROPERTY = "ParkingRuleParams"
_ENABLED_SECONDS = range(60, 901, 60)
_OFF_THRESHOLD = 5


def validate_selection(seconds: int, app_id: str) -> None:
    """Reject invalid input before making even a discovery request."""
    if type(seconds) is not int or (seconds != 0 and seconds not in _ENABLED_SECONDS):
        raise ValueError("seconds must be 0 (off) or 60 to 900 in whole minutes")
    if not isinstance(app_id, str) or not app_id or app_id != app_id.strip():
        raise ValueError("Expected the full advertised app ID")


def editor_resource(page: object, serial: str, app_id: str) -> tuple[str, bool]:
    """Resolve the selected camera's resource ID and whether its editor is decoupled."""
    if not isinstance(page, Mapping):
        raise PyEzvizError("Missing parking inventory")
    device = device_row(page, serial)
    flags = decode_json(device.get("supportExt"))
    if not isinstance(flags, Mapping):
        raise PyEzvizError("Missing parking editor capabilities")
    flag = str(flags.get("682", 0))
    category = device.get("deviceCategory")
    if flag != "1" and not (
        flag == "0"
        and device.get("deviceSubCategory") == "EL3"
        and isinstance(category, str)
        and category.strip()
        and category != "DBScreen"
        and app_id == "app_car_detect"
    ):
        raise PyEzvizError("Vehicle lingering is not advertised by this editor")
    require_video_one_property(page, device, "Parking", PROPERTY, write=True)
    rows = page.get("resourceInfos")
    resources = (
        [row for row in rows if isinstance(row, Mapping) and row.get("deviceSerial") == serial]
        if isinstance(rows, list)
        else []
    )
    return video_one_app_resource_id(resources), flag == "1"


def require_editor_app(detail: Mapping[str, Any], app_id: str, *, decoupled: bool) -> None:
    """The detail screen mounts the settings list only for loadStatus == 1."""
    if str(native_load_status(detail, app_id)) != "1":
        raise PyEzvizError("The selected vehicle lingering app is not active")
    if decoupled:
        require_app_ability(detail, app_id, "support_car_long_stay_time")


def updated_rules(data: object, seconds: int) -> dict[str, Any] | None:
    """Change the duration only if Android's singleton payload loses no reported data."""
    if not isinstance(data, Mapping) or data.keys() != {"ruleInfo"}:
        raise PyEzvizError("Cannot replace missing or unrecognized parking configuration")
    rows = data["ruleInfo"]
    if not isinstance(rows, list) or len(rows) != 1:
        raise PyEzvizError("Cannot safely update a parking configuration without exactly one rule")
    rule = rows[0]
    if not isinstance(rule, Mapping) or rule.keys() != {
        "ruleID",
        "sensitivityLevel",
        "enabled",
        "timeThreshold",
    }:
        raise PyEzvizError("Cannot replace missing or unrecognized parking rule fields")
    rule_id, sensitivity = rule["ruleID"], rule["sensitivityLevel"]
    if type(rule_id) is not int or rule_id != 10:
        raise PyEzvizError("Expected parking rule 10")
    if type(sensitivity) is not int or sensitivity != 1:
        raise PyEzvizError("Refusing to change parking sensitivity")
    enabled, threshold = rule["enabled"], rule["timeThreshold"]
    if not (
        type(enabled) is bool
        and type(threshold) is int
        and threshold in (_ENABLED_SECONDS if enabled else (_OFF_THRESHOLD,))
    ):
        raise PyEzvizError("Unrecognized vehicle lingering state")
    if seconds == (threshold if enabled else 0):
        return None
    return {
        "ruleInfo": [{**rule, "enabled": seconds != 0, "timeThreshold": seconds or _OFF_THRESHOLD}]
    }
