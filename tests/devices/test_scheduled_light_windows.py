"""Offline contracts for editing one window in the legacy Android scheduled-light plan."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from pyezvizapi.devices.camera import EzvizCamera
from pyezvizapi.exceptions import PyEzvizError

_OK = {"meta": {"code": 200}}
_SERIAL = "CAM123"
_READ = "/v3/devconfig/v2/plan"
_WRITE = "/v3/devconfig/v3/plan"
_SELECT = {"deviceSerial": [_SERIAL], "channelNo": ["0"], "timingPlanType": ["11"]}
_MON = {"week": "0", "startTime": "06:30", "endTime": "07:30"}
_SUN = {"week": "6", "startTime": "23:00", "endTime": "n01:00"}


def _reply(*windows, enabled=1):
    rows = [
        {"week": w["week"], "timeVos": [{"startTime": w["startTime"], "endTime": w["endTime"]}]}
        for w in windows
    ]
    return {**_OK, "timingPlanInfos": [{"enable": enabled, "timingPlanInfos": rows}]}


@pytest.fixture
def editor(device_requests, monkeypatch):
    client, sent, replies = device_requests

    def inventory(serial):
        assert serial == _SERIAL
        return {"supportExt": {"384": "1"}}

    monkeypatch.setattr(client, "get_device_infos", inventory)
    return EzvizCamera(client, _SERIAL, {}), sent, replies


def _assert_wrote(sent, windows, *, enabled=1):
    read, write = sent
    assert read.method == "GET" and urlsplit(read.url).path == _READ
    assert parse_qs(urlsplit(read.url).query) == _SELECT
    assert write.method == "PUT" and urlsplit(write.url).path == _WRITE
    query = parse_qs(urlsplit(write.url).query)
    (encoded,) = query.pop("timerDefenceQos")
    assert json.loads(encoded) == windows
    assert query == {**_SELECT, "enable": [str(enabled)]}
    assert not read.body and not write.body


def _add(camera):
    camera.add_scheduled_light_window(weekdays=[4], start_time="09:00", end_time="10:00")


def _edit(camera, operation, expected):
    if operation == "remove":
        camera.remove_scheduled_light_window(expected)
    else:
        camera.update_scheduled_light_window(
            expected, weekdays=[2], start_time="02:00", end_time="03:00"
        )


@pytest.mark.parametrize(
    ("days", "week", "start", "end"),
    [((4, 2, 1), "1,2,4", "22:00", "n03:30"), ([3], "3", "04:15", "n04:15")],
)
def test_add_preserves_siblings_and_flattens_only_at_write(editor, days, week, start, end):
    camera, sent, replies = editor
    replies.extend([_reply(_SUN, _MON), _OK])
    camera.add_scheduled_light_window(weekdays=days, start_time=start, end_time=end)
    _assert_wrote(sent, [_SUN, _MON, {"week": week, "startTime": start, "endTime": end}])


@pytest.mark.parametrize("operation", ["update", "remove"])
def test_edit_finds_getter_snapshot_after_reordering_and_keeps_new_sibling(editor, operation):
    camera, sent, replies = editor
    replies.append(_reply(_MON, _SUN))
    expected = camera.get_scheduled_light_plan()["windows"][1]
    assert expected == _SUN
    sent.clear()
    other = {**_MON, "week": "5"}
    replies.extend([_reply(other, _SUN, _MON), _OK])
    _edit(camera, operation, expected)
    middle = [{"week": "2", "startTime": "02:00", "endTime": "03:00"}]
    _assert_wrote(sent, [other, *(middle if operation == "update" else []), _MON])
    assert expected == _SUN


def test_remove_last_disables_and_writes_empty_array(editor):
    camera, sent, replies = editor
    replies.extend([_reply(_SUN), _OK])
    camera.remove_scheduled_light_window(_SUN)
    _assert_wrote(sent, [], enabled=0)


def test_update_same_window_only_reads(editor):
    camera, sent, replies = editor
    replies.append(_reply(_SUN))
    camera.update_scheduled_light_window(_SUN, weekdays=[6], start_time="23:00", end_time="n01:00")
    assert [r.method for r in sent] == ["GET"]


@pytest.mark.parametrize("operation", ["update", "remove"])
@pytest.mark.parametrize("fresh", [[], [{**_MON, "endTime": "07:31"}], [_MON, _MON]])
def test_stale_or_ambiguous_target_never_writes(editor, operation, fresh):
    camera, sent, replies = editor
    replies.append(_reply(_MON))
    expected = camera.get_scheduled_light_plan()["windows"][0]
    sent.clear()
    replies.append(_reply(*fresh))
    with pytest.raises(PyEzvizError):
        _edit(camera, operation, expected)
    assert [r.method for r in sent] == ["GET"]


@pytest.mark.parametrize(
    ("days", "start", "end"),
    [
        ([], "00:00", "01:00"),
        ([0, 0], "00:00", "01:00"),
        ([-1], "00:00", "01:00"),
        ([7], "00:00", "01:00"),
        ([False], "00:00", "01:00"),
        ([1.0], "00:00", "01:00"),
        ("0", "00:00", "01:00"),
        ([1], "9:00", "10:00"),
        ([1], "n09:00", "10:00"),
        ([1], "09:00", "24:00"),
        ([1], "09:60", "10:00"),
        ([1], "09:00", "10:00:00"),
        ([1], "09:00", "10:00\n"),
        ([1], "\uff10\uff19:\uff10\uff10", "10:00"),  # Fullwidth digits are not wire clocks.
        ([1], "09:00", "09:00"),  # Same day: zero minutes.
        ([1], "23:30", "01:00"),  # No implicit overnight rollover.
        ([1], "09:00", "n09:01"),  # Longer than a day.
    ],
)
def test_bad_input_never_writes(editor, days, start, end):
    camera, sent, replies = editor
    replies.append(_reply(_SUN))
    with pytest.raises(ValueError):
        camera.add_scheduled_light_window(weekdays=days, start_time=start, end_time=end)
    assert all(r.method == "GET" for r in sent)


@pytest.mark.parametrize(
    ("current", "days", "start", "end"),
    [
        (_SUN, [0], "00:30", "01:30"),  # Sunday overnight overlaps Monday.
        (_MON, [6], "23:00", "n07:00"),  # Candidate spills into an existing Monday.
        (_MON, [0, 3], "06:00", "08:00"),
    ],
)
def test_add_refuses_overlap_anywhere_in_repeating_week(editor, current, days, start, end):
    camera, sent, replies = editor
    replies.append(_reply(current))
    with pytest.raises(ValueError):
        camera.add_scheduled_light_window(weekdays=days, start_time=start, end_time=end)
    assert [r.method for r in sent] == ["GET"]


def test_touching_midnight_endpoints_do_not_overlap(editor):
    camera, sent, replies = editor
    sunday = {**_SUN, "endTime": "n00:00"}
    replies.extend([_reply(sunday), _OK])
    camera.add_scheduled_light_window(weekdays=[0], start_time="00:00", end_time="00:01")
    _assert_wrote(sent, [sunday, {"week": "0", "startTime": "00:00", "endTime": "00:01"}])


def test_remove_compares_exact_week_string_and_not_just_normalized_days(editor):
    camera, sent, replies = editor
    expected = {**_MON, "week": "2,4"}
    replies.append(_reply({**expected, "week": "4,2"}))
    with pytest.raises(PyEzvizError):
        camera.remove_scheduled_light_window(expected)
    assert [r.method for r in sent] == ["GET"]


def test_update_checks_other_rows_for_overlap(editor):
    camera, sent, replies = editor
    replies.append(_reply(_MON, _SUN))
    with pytest.raises(ValueError):
        camera.update_scheduled_light_window(
            _MON, weekdays=[0], start_time="00:30", end_time="02:00"
        )
    assert [r.method for r in sent] == ["GET"]


def test_four_row_limit_counts_rows_not_weekdays_and_allows_replacement(editor):
    camera, sent, replies = editor
    full = [{**_MON, "week": week} for week in ("0,1", "2", "3", "4")]
    replies.append(_reply(*full))
    with pytest.raises(ValueError):
        _add(camera)
    assert [r.method for r in sent] == ["GET"]
    sent.clear()
    replies.extend([_reply(*full), _OK])
    camera.update_scheduled_light_window(
        full[-1], weekdays=[4], start_time="06:35", end_time="07:35"
    )
    _assert_wrote(sent, [*full[:-1], {"week": "4", "startTime": "06:35", "endTime": "07:35"}])


@pytest.mark.parametrize("flag", [0, "2", True, None])
def test_cached_support_does_not_override_fresh_384(device_requests, monkeypatch, flag):
    client, sent, _ = device_requests
    lookups = []

    def inventory(serial):
        lookups.append(serial)
        return {"supportExt": {"384": flag}}

    monkeypatch.setattr(client, "get_device_infos", inventory)
    camera = EzvizCamera(client, _SERIAL, {"supportExt": {"384": 1}})
    with pytest.raises(PyEzvizError):
        _add(camera)
    assert lookups == [_SERIAL]
    assert not sent


@pytest.mark.parametrize(
    "response",
    [
        _reply(_SUN, enabled=0),
        _reply(_MON, enabled=True),
        _reply(_MON, {**_MON, "startTime": "07:00"}),
        {**_OK, "timingPlanInfos": []},
        {**_OK, "timingPlanInfos": _reply(_MON)["timingPlanInfos"] * 2},
        _reply({**_MON, "week": "0,7"}),
        _reply({**_MON, "week": "0,0"}),
        _reply({**_MON, "endTime": "n99:99"}),
        _reply(*[{**_MON, "week": str(n)} for n in range(5)]),
    ],
)
def test_disabled_or_malformed_plan_is_not_rewritten(editor, response):
    camera, sent, replies = editor
    replies.append(response)
    with pytest.raises(PyEzvizError):
        _add(camera)
    assert [r.method for r in sent] == ["GET"]


@pytest.mark.parametrize("shape", ["plan", "row", "time", "multiple times"])
def test_refuses_lossy_sibling_shapes(editor, shape):
    camera, sent, replies = editor
    response = _reply(_MON, _SUN)
    plan = response["timingPlanInfos"][0]
    sibling = plan["timingPlanInfos"][1]
    times = sibling["timeVos"]
    if shape == "multiple times":
        times.append({"startTime": "12:00", "endTime": "13:00"})
    else:
        {"plan": plan, "row": sibling, "time": times[0]}[shape]["futureField"] = "preserve me"
    replies.append(response)
    with pytest.raises(PyEzvizError):
        camera.remove_scheduled_light_window(_MON)
    assert [r.method for r in sent] == ["GET"]


@pytest.mark.parametrize("status", [200, 307, 401])
def test_write_rejection_never_redirects_relogs_retries_or_falls_back(
    device_requests, editor, monkeypatch, status
):
    client, _, _ = device_requests
    camera, sent, replies = editor
    replies.append(_reply(_MON))
    normal_send = requests.Session.send

    def send(session, request, **kwargs):
        if request.method == "GET":
            return normal_send(session, request, **kwargs)
        assert request.method == "PUT" and urlsplit(request.url).path == _WRITE
        assert kwargs["allow_redirects"] is False
        sent.append(request)
        response = requests.Response()
        response.status_code = status
        response.headers["Location"] = "https://other.invalid/"
        response._content = b'{"meta":{"code":403}}'  # noqa: SLF001 - synthetic response
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    monkeypatch.setattr(client, "login", lambda: pytest.fail("unexpected re-login"))
    with pytest.raises(PyEzvizError):
        _add(camera)
    assert [r.method for r in sent] == ["GET", "PUT"]
