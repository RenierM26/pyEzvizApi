"""Request and response parity for the EZVIZ battery chart and forecast."""

from datetime import UTC, datetime, timedelta, timezone
import json
from urllib.parse import urlsplit

import pytest

from pyezvizapi.devices import battery_statistics
from pyezvizapi.exceptions import PyEzvizError

_OK = {"meta": {"code": 200}}
_QUERY = {
    "deviceSerial": "CAM123",
    "localIndex": "0",
    "domainId": "BatteryMgr",
    "identifiter": "BatteryPercentageTelemeter",  # codespell:ignore identifiter
    "endTime": "2026-11-29 06:30:12",
}
_END = datetime(2026, 11, 29, 12, 0, 12, tzinfo=timezone(timedelta(hours=5, minutes=30)))


@pytest.mark.parametrize(("days", "statistic_type", "interval"), [(1, "0", "24"), (14, "1", "14")])
def test_history_requests_the_app_windows_and_preserves_samples(
    device_requests, days, statistic_type, interval
):
    client, sent, replies = device_requests
    rows = [
        {"timePoint": "2026-11-29 00:00:00", "electricity": "0"},
        {"timePoint": "2026-11-28 00:00:00", "electricity": 44, "extra": 7},
        {"timePoint": "2026-11-27 00:00:00", "electricity": None},
    ]
    replies.append({**_OK, "data": rows})
    assert battery_statistics.get_battery_history(client, "CAM123", days=days, end=_END) == tuple(
        rows
    )
    (request,) = sent
    assert request.method == "POST"
    url = urlsplit(request.url)
    assert url.path == "/v3/statistics/electricity/show" and not url.query
    assert json.loads(request.body) == {
        **_QUERY,
        "statisticType": statistic_type,
        "interval": interval,
        "offset": 5.5,
    }


def test_battery_forecast_uses_distinct_mode_ids_and_returns_raw_hours(device_requests):
    client, sent, replies = device_requests
    rows = [{"mode": 1, "remainValue": 7.5}, {"mode": "4", "remainValue": "146"}]
    replies.append({**_OK, "data": {"list": rows}})
    assert battery_statistics.get_battery_estimates(client, "CAM123", end=_END) == tuple(rows)
    (request,) = sent
    assert request.method == "POST"
    assert urlsplit(request.url).path == "/v3/statistics/electricity/prediction"
    assert json.loads(request.body) == {**_QUERY, "mode": "1,2,3,4,5,6,7,8,9,10"}


def test_no_samples_is_distinct_from_an_invalid_or_rejected_response(device_requests):
    client, _, replies = device_requests
    end = datetime(2026, 11, 29, tzinfo=UTC)
    replies.extend(
        [
            {**_OK, "data": []},
            {**_OK, "data": {"list": []}},
            {**_OK, "data": [None]},
            {**_OK, "data": {"list": {}}},
            {"meta": {"code": 403}},
        ]
    )
    assert battery_statistics.get_battery_history(client, "CAM123", end=end) == ()
    assert battery_statistics.get_battery_estimates(client, "CAM123", end=end) == ()
    with pytest.raises(PyEzvizError, match="Invalid battery history"):
        battery_statistics.get_battery_history(client, "CAM123", end=end)
    with pytest.raises(PyEzvizError, match="Invalid battery estimate"):
        battery_statistics.get_battery_estimates(client, "CAM123", end=end)
    with pytest.raises(PyEzvizError, match="Could not read battery history"):
        battery_statistics.get_battery_history(client, "CAM123", end=end)


def test_statistics_reject_unsupported_dates_or_windows_before_http(device_requests):
    client, sent, _ = device_requests
    with pytest.raises(ValueError, match="days must be"):
        battery_statistics.get_battery_history(client, "CAM123", days=7)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="timezone-aware"):
        battery_statistics.get_battery_estimates(client, "CAM123", end=datetime(2026, 11, 29))
    assert not sent
