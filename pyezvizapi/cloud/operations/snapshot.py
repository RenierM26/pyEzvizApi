"""One bounded inventory acquisition, with isolated per-device rendering errors."""

from __future__ import annotations

# ruff: noqa: SLF001 -- inventory operation owns the client's private poll lock/cache
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
import time
from typing import Any

from pyezvizapi.cloud.deadline import remaining_request_budget, request_deadline
from pyezvizapi.cloud.operations.devices import _device_kind
from pyezvizapi.constants import DeviceSwitchType
from pyezvizapi.devices import factory
from pyezvizapi.devices.channels import camera_channels
from pyezvizapi.devices.detector import EzvizDetector
from pyezvizapi.devices.intercom_events import IntercomEvent, get_intercom_events
from pyezvizapi.devices.monitor import monitor_status
from pyezvizapi.devices.observation import observed_fields, plug_power, power_state
from pyezvizapi.devices.snapshot import (
    CameraState,
    DetectorState,
    DeviceCapabilities,
    DeviceHealth,
    DeviceKind,
    DevicePollOptions,
    DeviceSnapshot,
    DeviceState,
    LightState,
    MonitorState,
    PlugState,
)
from pyezvizapi.exceptions import (
    EzvizAuthTokenExpired,
    EzvizAuthVerificationCode,
    HTTPError,
    PyEzvizError,
)
from pyezvizapi.models import EzvizDeviceRecord


def _render(
    client: Any,
    serial: str,
    record: EzvizDeviceRecord,
    kind: DeviceKind,
    alarms: dict[str, dict[str, Any] | None],
    refresh: bool,
) -> DeviceState:
    raw = dict(record.raw)
    if "STATUS" in raw and not isinstance(raw["STATUS"], Mapping):
        raise TypeError("Device STATUS section must be a mapping")
    info = raw.get("deviceInfos")
    connectivity = info.get("status") if isinstance(info, Mapping) else None
    observed: frozenset[str] = frozenset()
    state_type: type[DeviceState]
    if kind == "camera":
        alarm = alarms.get(serial)
        values = factory.camera_status(
            client,
            serial,
            raw,
            refresh=refresh and (alarm is not None or serial not in alarms),
            latest_alarm=alarm,
            switches=record.switches,
        )
        if not refresh:
            for key in (
                "Motion_Trigger",
                "Seconds_Last_Trigger",
                "last_alarm_time",
                "last_alarm_pic",
                "last_alarm_type_code",
                "last_alarm_type_name",
            ):
                values[key] = None
        state_type = CameraState
    elif kind == "monitor":
        values = monitor_status(serial, raw)
        state_type = MonitorState
    elif kind == "detector":
        wrapper = EzvizDetector(client, serial, record)
        values = wrapper.status()
        values["status"] = connectivity
        observed = wrapper.observed_fields() | observed_fields(raw, kind)
        return DetectorState(serial, kind, values, DeviceCapabilities(observed))
    elif kind == "light":
        values = factory.light_bulb_status(client, serial, raw)
        state_type = LightState
    else:
        # Legacy switch_values bool-coerces ints and discards strings/nulls.
        # Render metadata from an isolated valid row, then restore strict source
        # power below. Never require the legacy parser to accept a new raw code.
        renderer_raw = dict(raw)
        rows = raw.get("SWITCH")
        renderer_raw["SWITCH"] = (
            [
                row
                for row in rows
                if not isinstance(row, Mapping) or row.get("type") != DeviceSwitchType.PLUG.value
            ]
            if isinstance(rows, list)
            else []
        )
        renderer_raw["SWITCH"].append({"type": DeviceSwitchType.PLUG.value, "enable": 0})
        values = factory.smart_plug_status(client, serial, renderer_raw)
        values.get("switches", {}).pop(DeviceSwitchType.PLUG.value, None)
        state_type = PlugState
    values["status"] = connectivity
    if kind == "plug":
        if "resourceInfos" in raw:
            # Keep per-device ownership observations for settings permission gates.
            values["resourceInfos"] = raw["resourceInfos"]
        if "SWITCH" in raw:
            # Preserve channel observations, never the synthetic relay row used above.
            values["SWITCH"] = raw["SWITCH"]
        values["is_on"] = plug_power(raw)[1]
        known_power = power_state(values["is_on"])
        if known_power is not None:
            values.setdefault("switches", {})[DeviceSwitchType.PLUG.value] = known_power
    observed = observed_fields(raw, kind)
    return state_type(serial, kind, values, DeviceCapabilities(observed))


def _events(
    client: Any, records: dict[str, EzvizDeviceRecord], options: DevicePollOptions
) -> tuple[tuple[IntercomEvent, ...], bool | None, str | None]:
    if not options.include_intercom_events:
        return (), None, None
    try:
        remaining = remaining_request_budget()
        budget = min(2.0, remaining / 4) if remaining is not None else 2.0
        # Optional history cannot consume the entire inventory/publication budget.
        with request_deadline(time.monotonic() + budget, monotonic=time.monotonic):
            events = get_intercom_events(
                client, tuple(s for s, r in records.items() if r.device_category == "BDoorBell")
            )
    except (EzvizAuthTokenExpired, EzvizAuthVerificationCode):
        raise
    except (HTTPError, PyEzvizError, OSError) as error:
        return (), False, type(error).__name__
    return events, True, None


def _retain_channel_hints(
    state: DeviceState, previous: DeviceSnapshot | None, instant: datetime
) -> DeviceState:
    """Expose one-poll-old channel labels only for independently matched resource IDs."""
    if previous is None or not isinstance(state, CameraState):
        return state
    old = previous.devices.get(state.serial)
    health = previous.health.get(state.serial)
    if (
        not isinstance(old, CameraState)
        or health is None
        or not health.current
        or health.last_success is None
        or not 0 <= (instant - health.last_success).total_seconds() <= 120
    ):
        return state

    def rows_by_id(camera: CameraState) -> dict[str, Mapping]:
        rows = camera.values.get("resourceInfos")
        result: dict[str, Mapping] = {}
        if not isinstance(rows, (tuple, list)):
            return result
        for row in rows:
            if not isinstance(row, Mapping) or row.get("deviceSerial") != camera.serial:
                continue
            key = row.get("resourceId")
            if isinstance(key, str) and key.strip():
                if key in result:
                    return {}  # Cannot match ambiguous IDs.
                result[key] = row
        return result

    old_rows = rows_by_id(old)
    old_channels = set(old.channels)
    current = set(state.channels)
    hints = set()
    for key, row in rows_by_id(state).items():
        prior = old_rows.get(key)
        if prior is None:
            continue
        fields = ("resourceIdentifier", "localIndex")
        if all(field in row for field in fields) or any(
            field in row and row[field] != prior.get(field) for field in fields
        ):
            continue
        hints.update(old_channels.intersection(camera_channels({"resourceInfos": [prior]})))
    if not hints - current:
        return state
    return replace(state, stale_channels=tuple(sorted(hints - current, key=lambda ch: ch.key)))


def poll_devices(client: Any, options: DevicePollOptions) -> DeviceSnapshot:
    """Publish once after a complete bounded poll; global failures keep the prior snapshot."""
    deadline = time.monotonic() + options.timeout
    parent = remaining_request_budget()
    wait = options.timeout if parent is None else min(options.timeout, parent)
    if not client._inventory_lock.acquire(timeout=wait):
        raise TimeoutError("Inventory lock exhausted polling deadline")
    try:
        with request_deadline(deadline):
            records = client.get_device_records(None)
            if not isinstance(records, dict) or any(
                not isinstance(v, EzvizDeviceRecord) for v in records.values()
            ):
                raise PyEzvizError("Inventory response is not a device-record mapping")
            if len(records) > options.max_devices:
                raise PyEzvizError("Inventory device budget exhausted")
            kinds: dict[str, DeviceKind | None] = {
                s: _device_kind(r, client.SUPPORTED_CATEGORIES) for s, r in records.items()
            }
            alarms = (
                client._prefetch_latest_camera_alarms(
                    [s for s, k in kinds.items() if k == "camera"]
                )
                if options.include_camera_alarms
                else {}
            )
            previous = client._device_snapshot
            states = (
                {
                    s: replace(v, stale_channels=())
                    if isinstance(v, CameraState) and v.stale_channels
                    else v
                    for s, v in previous.devices.items()
                }
                if previous
                else {}
            )
            health = (
                {
                    s: DeviceHealth(False, False, v.last_success, "MissingFromInventory")
                    for s, v in previous.health.items()
                }
                if previous
                else {}
            )
            instant = datetime.now(UTC)
            for serial, record in records.items():
                remaining_request_budget()
                kind = kinds[serial]
                if kind is None:
                    if serial in health:
                        health[serial] = DeviceHealth(
                            True, False, health[serial].last_success, "UnsupportedCategory"
                        )
                    continue
                try:
                    state = _render(
                        client, serial, record, kind, alarms, options.include_camera_alarms
                    )
                    states[serial] = _retain_channel_hints(state, previous, instant)
                except (EzvizAuthTokenExpired, EzvizAuthVerificationCode):
                    raise  # Account authentication failure is not a device defect.
                except (PyEzvizError, KeyError, TypeError, ValueError, AttributeError) as error:
                    health[serial] = DeviceHealth(
                        True,
                        False,
                        health.get(serial, DeviceHealth(True, False, None)).last_success,
                        type(error).__name__,
                    )
                else:
                    health[serial] = DeviceHealth(True, True, instant)
            intercom_events, events_current, events_error = _events(client, records, options)
            remaining_request_budget()
            snapshot = DeviceSnapshot(
                1 if previous is None else previous.revision + 1,
                instant,
                states,
                health,
                intercom_events,
                events_current,
                events_error,
            )
        client._device_snapshot = snapshot
        return snapshot
    finally:
        client._inventory_lock.release()
