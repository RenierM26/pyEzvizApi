"""Write guards for Android's Video/1 human and vehicle lingering editors."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, NamedTuple

from pyezvizapi._shared.coercion import decode_json
from pyezvizapi.devices._app_config import (
    advertises_ability,
    native_load_status,
    require_app_ability,
    video_one_app_resource_id,
)
from pyezvizapi.devices._video_profile import device_row, has_video_property, video_one_domains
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


class LingeringEditor(NamedTuple):
    resource_id: str
    decoupled: bool
    check_time_lapse: bool


def editor_resource(
    page: object, serial: str, *, vehicle_app: str | None = None
) -> LingeringEditor:
    """Match the human property (or vehicle_app's parking property) to the current editor."""
    if not isinstance(page, Mapping):
        raise PyEzvizError("Missing lingering inventory")
    device = device_row(page, serial)
    flags = decode_json(device.get("supportExt"))
    if not isinstance(flags, Mapping):
        raise PyEzvizError("Missing lingering editor capabilities")
    flag = str(flags.get("682", 0))
    category = device.get("deviceCategory")
    if flag != "1" and not (
        flag == "0"
        and device.get("deviceSubCategory") == "EL3"
        and isinstance(category, str)
        and category.strip()
        and category != "DBScreen"
        and vehicle_app in (None, "app_car_detect")
    ):
        raise PyEzvizError("Lingering is not advertised by this editor")
    domains = video_one_domains(page, device)
    domain, prop = (
        ("Parking", PROPERTY) if vehicle_app is not None else ("HumanDetection", "LongStayTime")
    )
    if not has_video_property(domains, domain, prop, write=True):
        raise PyEzvizError(f"Missing writable {domain}/{prop} on Video/1")
    decoupled = flag == "1"
    check_time_lapse = decoupled and has_video_property(
        domains, "BatCustomSpecial", "TimeLapseMode"
    )
    rows = page.get("resourceInfos")
    resources = (
        [row for row in rows if isinstance(row, Mapping) and row.get("deviceSerial") == serial]
        if isinstance(rows, list)
        else []
    )
    return LingeringEditor(video_one_app_resource_id(resources), decoupled, check_time_lapse)


def require_vehicle_app(detail: Mapping[str, Any], app_id: str, *, decoupled: bool) -> None:
    """The detail screen mounts the settings list only for loadStatus == 1."""
    if str(native_load_status(detail, app_id)) != "1":
        raise PyEzvizError("The selected vehicle lingering app is not active")
    if decoupled:
        require_app_ability(detail, app_id, "support_car_long_stay_time")


def require_human_app(detail: Mapping[str, Any], *, decoupled: bool) -> None:
    """This device-wide setting needs at least one eligible editor, not a guessed app ID."""
    if not decoupled:
        if str(native_load_status(detail, "app_human_detect")) != "1":
            raise PyEzvizError("The EL3 human detection app is not active")
        return
    key = "support_human_long_stay_time"
    native, configs = detail.get("nativeList"), detail.get("abilityConfigs")
    if isinstance(native, list) and isinstance(configs, list):
        active = {
            row["id"]
            for row in native
            if isinstance(row, Mapping)
            and isinstance(row.get("id"), str)
            and row["id"].strip()
            and str(row.get("loadStatus")) == "1"
        }
        for config in configs:
            if not isinstance(config, Mapping) or not advertises_ability(config, key):
                continue
            app_id = config.get("appId")
            if isinstance(app_id, str) and app_id in active:
                native_load_status(detail, app_id)  # Require a unique native identity.
                require_app_ability(detail, app_id, key)
                return
    raise PyEzvizError("No active app advertises human lingering")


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
