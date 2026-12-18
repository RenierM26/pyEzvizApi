"""Mutable reports and read-only snapshots for one self-hosted device."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from pyezvizapi.constants import DeviceSwitchType, SoundMode

from . import _settings
from ._settings import DevicePlan

_WDR_SWITCH = (3100, DeviceSwitchType.WIDE_DYNAMIC_RANGE.value)


def _freeze_json(value: Any) -> Any:
    """Detach and freeze the JSON containers in a snapshot."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze_json(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json(item) for item in value)
    return value


@dataclass(frozen=True)
class DeviceState:
    """Read-only snapshot of the last reports and link state of one device."""

    subserial: str
    connected: bool = False
    switches: Mapping[int, bool] = field(default_factory=dict)
    info: Mapping[str, Any] = field(default_factory=dict)
    network: Mapping[str, str] = field(default_factory=dict)
    last_seen: float | None = None
    cloud_recording: Mapping[int, bool] = field(default_factory=dict, kw_only=True)
    motion_sensitivity: int | None = None
    alarm_tone: SoundMode | None = None
    switches_by_domain: Mapping[tuple[int, int], bool] = field(default_factory=dict, repr=False)
    reported_settings: Mapping[tuple[int, str], _settings.SettingValue] = field(
        default_factory=dict, repr=False
    )
    reported_plans: Mapping[tuple[int, int], DevicePlan | None] = field(
        default_factory=dict, repr=False
    )

    def __post_init__(self) -> None:
        object.__setattr__(self, "cloud_recording", MappingProxyType(dict(self.cloud_recording)))
        object.__setattr__(self, "switches", MappingProxyType(dict(self.switches)))
        object.__setattr__(self, "info", _freeze_json(self.info))
        object.__setattr__(self, "network", MappingProxyType(dict(self.network)))
        object.__setattr__(
            self, "switches_by_domain", MappingProxyType(dict(self.switches_by_domain))
        )
        object.__setattr__(self, "reported_settings", _freeze_json(self.reported_settings))
        object.__setattr__(self, "reported_plans", MappingProxyType(dict(self.reported_plans)))


@dataclass
class MutableDeviceState:
    """Mutable state owned by the server."""

    subserial: str
    connected: bool = False
    switches: dict[int, bool] = field(default_factory=dict)
    info: dict[str, Any] = field(default_factory=dict)
    network: dict[str, str] = field(default_factory=dict)
    last_seen: float | None = None
    cloud_recording: dict[int, bool] = field(default_factory=dict, kw_only=True)
    motion_sensitivity: int | None = None
    alarm_tone: SoundMode | None = None
    switches_by_domain: dict[tuple[int, int], bool] = field(default_factory=dict)
    reported_settings: dict[tuple[int, str], _settings.SettingValue] = field(
        default_factory=dict, repr=False
    )
    reported_plans: dict[tuple[int, int], DevicePlan | None] = field(
        default_factory=dict, repr=False
    )

    # Track receipt separately from public values: a repeat can be fresh
    # evidence for a write without being a change for subscribers.
    wdr_switch_seen: bool = False
    fresh_picture: set[tuple[int, str]] = field(default_factory=set)

    def snapshot(self) -> DeviceState:
        """Detach the public fields without exposing command freshness flags."""
        return DeviceState(
            subserial=self.subserial,
            connected=self.connected,
            switches=self.switches,
            info=self.info,
            network=self.network,
            last_seen=self.last_seen,
            cloud_recording=self.cloud_recording,
            motion_sensitivity=self.motion_sensitivity,
            alarm_tone=self.alarm_tone,
            switches_by_domain=self.switches_by_domain,
            reported_settings=self.reported_settings,
            reported_plans=self.reported_plans,
        )

    def reset_reports(self) -> None:
        # Never present a previous connection's reports as fresh state.
        self.switches.clear()
        self.cloud_recording.clear()
        self.switches_by_domain.clear()
        self.reported_settings.clear()
        self.wdr_switch_seen = False
        self.fresh_picture.clear()
        self.reported_plans.clear()
        self.motion_sensitivity = None
        self.alarm_tone = None

    def invalidate_picture_report(self, topic: tuple[int, int]) -> None:
        # An unreadable picture report could supersede the last good value.
        # Keep the public snapshot, but do not authorize a write with it.
        if topic == _settings.PICTURE_SWITCH_REPORT:
            self.wdr_switch_seen = False
        elif topic == _settings.PICTURE_STATUS_REPORT:
            self.fresh_picture.clear()

    def apply_network(self, network: dict[str, str]) -> bool:
        if self.network == network:
            return False
        self.network = network
        return True

    def apply_switches(self, changes: dict[int, bool], *, domain: int | None) -> bool:
        """Merge a flat switch report, mirroring it by domain for the settings trial."""
        if all(self.switches.get(k) == v for k, v in changes.items()):
            return False
        self.switches.update(changes)
        if domain is not None:
            self.switches_by_domain.update({(domain, k): v for k, v in changes.items()})
        return True

    def consume_picture_report(
        self, key: tuple[int, str], expected: _settings.SettingValue | None
    ) -> None:
        """Recheck this selector under the command lock, then consume its evidence."""
        if (
            not self.connected
            or key not in self.fresh_picture
            or not isinstance(expected, Mapping)
            or self.reported_settings.get(key) != expected
        ):
            raise ValueError("Need fresh, unchanged picture reports on this connection")
        if key == _settings.WDR_STATUS:
            switch = self.switches_by_domain.get(_WDR_SWITCH)
            if (
                not self.wdr_switch_seen
                or switch is None
                or expected != _settings.wdr_value(switch)
            ):
                raise ValueError("Need fresh matching WDR reports in mode 0 at position 0")
            self.wdr_switch_seen = False
        elif key == _settings.DAY_NIGHT_STATUS:
            if expected["mode"] != 0 or expected["sensitivity"] not in (1, 2, 3):
                raise ValueError("Day/night sensitivity requires automatic mode and a known level")
        elif key == _settings.IMAGE_STATUS and not all(
            type(v) is int and 0 <= v <= 100 for v in expected.values()
        ):
            raise ValueError("Need reported image levels from 0 to 100")
        self.fresh_picture.remove(key)

    def apply_settings_report(self, topic: tuple[int, int], body: bytes) -> bool:
        """Merge only reported values. An empty or partial report is not a reset."""
        domain, _ = topic
        if topic == _settings.SENSITIVITY_REPORT:
            level = _settings.parse_sensitivity_report(body, self.subserial)
            if level == self.motion_sensitivity:
                return False
            self.motion_sensitivity = level
        elif topic == _settings.TONE_REPORT:
            mode = _settings.parse_tone_report(body, self.subserial)
            if mode is self.alarm_tone:
                return False
            self.alarm_tone = mode
        elif topic in _settings.EXTRA_SWITCH_REPORTS:
            switches = _settings.parse_switch_report(body, self.subserial, extra_domain=domain)
            changes = {(domain, k): v for k, v in switches.items()}
            if topic == _settings.PICTURE_SWITCH_REPORT:
                # The parser skips unknown entries. Require a usable 604 in
                # the latest switch report, not just a cached value.
                self.wdr_switch_seen = _WDR_SWITCH in changes
            if all(self.switches_by_domain.get(k) == v for k, v in changes.items()):
                return False
            self.switches_by_domain.update(changes)
        elif topic in _settings.PLAN_REPORTS:
            kind, plan = _settings.parse_plan(body, self.subserial, domain)
            plan_key = (domain, kind)
            if plan_key in self.reported_plans and self.reported_plans[plan_key] == plan:
                return False
            self.reported_plans[plan_key] = plan
        else:
            key, value = _settings.parse_setting(topic, body, self.subserial)
            if key in _settings.PICTURE_STATUSES:
                self.fresh_picture.add(key)
            if self.reported_settings.get(key) == value:
                return False
            self.reported_settings[key] = value
        return True
