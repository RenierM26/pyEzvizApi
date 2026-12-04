"""Outlet editor limits and full-list pass-through, using only synthetic requests."""

import json
from urllib.parse import parse_qs

import pytest

from pyezvizapi.devices.smart_plug import EzvizSmartPlug
from pyezvizapi.exceptions import PyEzvizError

_OK = {"meta": {"code": 200}}
_ROW = {
    "index": 0,
    "enable": 1,
    "openEnable": 1,
    "closeEnable": 1,
    "openTime": "06:00",
    "closeTime": "",
    "weekDay": "1,2",
}


def _posted(request):
    assert request.method == "POST"
    return json.loads(parse_qs(request.body)["scheduleContentQos"][0])


def test_roundtrip_all_rows_not_unique_indices(device_requests):
    client, sent, replies = device_requests
    plug = EzvizSmartPlug(client, "PLUG", {})
    # DeviceSocket initializes new rows with index 0. Positions, not index values, drive edits.
    rows = [{**_ROW, "openTime": f"{hour:02d}:00", "extra": {"raw": hour}} for hour in range(8)]
    replies.extend([{**_OK, "outletSchedules": rows}, _OK])
    plug.replace_weekly_schedules(plug.get_weekly_schedules())
    assert _posted(sent[-1]) == rows


@pytest.mark.parametrize(
    "rows",
    [
        {},
        "",
        [None],
        [{**_ROW, "weekDay": None}],
        [{key: value for key, value in _ROW.items() if key != "closeTime"}],
        [{**_ROW, "closeTime": None}],
        [{**_ROW, "closeTime": False}],
        [{**_ROW, "openTime": "24:00"}],
        [{**_ROW, "weekDay": "0,1"}],
        [{**_ROW, "weekDay": "1,1"}],
        [{**_ROW, "enable": True}],
        [{**_ROW, "index": -1}],
        [{**_ROW, "index": i, "openTime": f"{i:02d}:00"} for i in range(9)],
        [_ROW, {**_ROW, "index": 1, "weekDay": "2,3"}],
        [_ROW, {**_ROW, "index": 1, "weekDay": "2", "closeTime": "06:00", "openTime": ""}],
        [_ROW, {**_ROW, "index": 1, "enable": 0}],  # The Android editor checks disabled rows too.
    ],
)
def test_invalid_schedule_never_posts(device_requests, rows):
    client, sent, _ = device_requests
    with pytest.raises(ValueError):
        EzvizSmartPlug(client, "PLUG", {}).replace_weekly_schedules(rows)
    assert not sent


def test_different_weekdays_allow_same_transition_and_explicit_clear(device_requests):
    client, sent, replies = device_requests
    plug = EzvizSmartPlug(client, "PLUG", {})
    rows = [_ROW, {**_ROW, "weekDay": "3", "openTime": "", "closeTime": "06:00"}]
    replies.extend([_OK, _OK])
    plug.replace_weekly_schedules(rows)
    plug.replace_weekly_schedules([])
    assert [_posted(r) for r in sent] == [rows, []]


def test_existing_dayless_timer_can_be_carried_unchanged(device_requests):
    client, sent, replies = device_requests
    plug = EzvizSmartPlug(client, "PLUG", {})
    timer = {**_ROW, "weekDay": "", "extra": 1}
    rows = [_ROW, timer]
    replies.extend([{**_OK, "outletSchedules": [timer]}, _OK])
    plug.replace_weekly_schedules(rows)
    assert [r.method for r in sent] == ["GET", "POST"]
    assert _posted(sent[-1]) == rows


@pytest.mark.parametrize("existing", [[], [{**_ROW, "weekDay": "", "openTime": "09:00"}]])
def test_do_not_create_or_edit_dayless_timers(device_requests, existing):
    client, sent, replies = device_requests
    replies.append({**_OK, "outletSchedules": existing})
    with pytest.raises(PyEzvizError):
        EzvizSmartPlug(client, "PLUG", {}).replace_weekly_schedules([{**_ROW, "weekDay": ""}])
    assert [r.method for r in sent] == ["GET"]


@pytest.mark.parametrize("minutes", [0, 1, 1439, 1440])
def test_countdown_picker_limits(device_requests, minutes):
    client, sent, replies = device_requests
    replies.append(_OK)
    EzvizSmartPlug(client, "PLUG", {}).set_countdown(minutes, power_on=True)
    assert parse_qs(sent[0].body) == {"minutes": [str(minutes)], "enable": ["1"]}


@pytest.mark.parametrize("minutes", [1441, -1, True])
def test_reject_out_of_range_countdown_before_request(device_requests, minutes):
    client, sent, _ = device_requests
    with pytest.raises(ValueError):
        EzvizSmartPlug(client, "PLUG", {}).set_countdown(minutes, power_on=False)
    assert not sent


def test_outlet_rejected_meta_not_overridden_by_legacy_success(device_requests):
    client, _, replies = device_requests
    replies.append({"meta": {"code": 403}, "resultCode": 0})
    with pytest.raises(PyEzvizError):
        EzvizSmartPlug(client, "PLUG", {}).set_countdown(1, power_on=False)
