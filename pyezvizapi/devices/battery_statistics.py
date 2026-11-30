"""EZVIZ Android battery history and remaining-life predictions."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal

from pyezvizapi.cloud.responses import object_section
from pyezvizapi.exceptions import PyEzvizError

if TYPE_CHECKING:
    from pyezvizapi.client import EzvizClient

_STATISTICS = "/v3/statistics/electricity"
_QUERY = {
    "localIndex": "0",
    "domainId": "BatteryMgr",
    "identifiter": "BatteryPercentageTelemeter",  # codespell:ignore identifiter
}
_ESTIMATE_MODES = "1,2,3,4,5,6,7,8,9,10"


def _end_time(end: datetime | None) -> tuple[str, float]:
    if end is None:
        end = datetime.now().astimezone()
    if not isinstance(end, datetime) or (offset := end.utcoffset()) is None:
        raise ValueError("end must be a timezone-aware datetime")
    return end.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S"), offset / timedelta(hours=1)


def _rows(value: Any, label: str) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise PyEzvizError(f"Invalid battery {label} response")
    return tuple(value)


def get_battery_history(
    client: EzvizClient, serial: str, *, days: Literal[1, 14] = 1, end: datetime | None = None
) -> tuple[dict[str, Any], ...]:
    """Return the Android chart's hourly (1 day) or daily (14 day) sample rows.

    The current local timezone is used unless an aware end time is supplied.
    Preserves raw timePoint/electricity values and server order; no gaps are filled.
    """
    if type(days) is not int or days not in (1, 14):
        raise ValueError("days must be 1 (hourly samples) or 14 (daily samples)")
    end_time, offset = _end_time(end)
    statistic_type, interval = ("0", "24") if days == 1 else ("1", "14")
    body = {
        **_QUERY,
        "deviceSerial": serial,
        "statisticType": statistic_type,
        "interval": interval,
        "endTime": end_time,
        "offset": offset,
    }
    response = client._request_json("POST", f"{_STATISTICS}/show", json_body=body)  # noqa: SLF001
    client._ensure_ok(response, "Could not read battery history")  # noqa: SLF001
    return _rows(response.get("data"), "history")


def get_battery_estimates(
    client: EzvizClient, serial: str, *, end: datetime | None = None
) -> tuple[dict[str, Any], ...]:
    """Return server predictions (mode and remainValue hours), not battery work-mode IDs."""
    end_time, _ = _end_time(end)
    response = client._request_json(  # noqa: SLF001
        "POST",
        f"{_STATISTICS}/prediction",
        json_body={**_QUERY, "deviceSerial": serial, "endTime": end_time, "mode": _ESTIMATE_MODES},
    )
    client._ensure_ok(response, "Could not read battery estimates")  # noqa: SLF001
    return _rows(object_section(response, "data", required=True).get("list"), "estimate")
