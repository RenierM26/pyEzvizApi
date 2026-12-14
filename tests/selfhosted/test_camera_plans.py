"""Synthetic reports: device plans are distinct from current state."""

from __future__ import annotations

import json
import logging
from types import MappingProxyType

import pytest

from pyezvizapi.selfhosted import DevicePlan, DeviceProfile, SelfHostedServer, _settings, codec

from .test_camera_reads import _status
from .test_camera_settings import _connect, _send
from .test_selfhosted_server import SERIAL, FakePlug, _run

SERIAL_TAG = f"<DevSerial>{SERIAL}</DevSerial>"
CLOCK = '{"mode":1,"sensitivity":2,"autoTimeBegin":"21:30","autoTimeEnd":"06:45"}'
ICR = _status("device_ICR_DSS", CLOCK)
STORAGE = (
    f"<Request>{SERIAL_TAG}<Authorization/><Type>STORAGE</Type>"
    "<Params><FormatingRate>35</FormatingRate></Params></Request>"
)
AUTO = f"<Request><Authorization/>{SERIAL_TAG}<Enable>0</Enable></Request>"
DEFENCE = (
    f"<Request>{SERIAL_TAG}<Type>DEFENCE</Type><Params>"
    '<Defence Actor="D" Channel="0" Type="Global" Status="1"/></Params></Request>'
)
SLOT = '<Plan B="8:5" E="12:0"/>'


PADDED = '<Plan B="00:00" E="07:05"/>'
VOICE_SLOT = PADDED.replace("/>", ' EventArg="index:2 content:PRIVATE &amp; text"/>')
VOICE = {
    "index": "1",
    "name": "PRIVATE_LABEL",
    "url": "https://example.invalid/PRIVATE",
    "status": "1",
    "createtime": "1234",
}
ON = '<Plan On="0:0" Off="9:5"/>'
DISK = (
    '<Storage Index="1" Type="2" Capacity="100" Status="3" '
    'FirstRecordTime="PRIVATE_TIME" HealthLevel="-1" CID="PRIVATE_CARD"/>'
)


def _storage(entries: str) -> str:
    return STORAGE.replace("<Params>", "<Params>" + entries)


def _week(first: str, *, daily: bool = False) -> str:
    return "".join(
        f'<Date Weekday="{i}">{first if daily or not i else ""}</Date>' for i in range(7)
    )


def _auto(first: str) -> str:
    return AUTO.replace("<Enable>0</Enable>", "<Enable>1</Enable>" + _week(first))


def _plan(kind: int, first: str | None = None) -> str:
    identity = {1: "<Authorization/>" + SERIAL_TAG, 2: SERIAL_TAG}.get(kind, "<Authorization/>")
    force = "<Force>0</Force>" if kind == 4 else ""
    event = "" if kind == 1 else ' EventType="0"'
    intervals = SLOT * 7 + '<Plan B="13:0" E="24:0"/>' if kind == 1 else ""
    dates = _week(intervals, daily=True) if first is None else _week(first)
    return (
        f"<Request>{identity}<Type>DevicePlan</Type><Params><Enable>1</Enable>{force}"
        f'<Actor Channel="0" PlanType="{kind}"{event}>D</Actor>{dates}</Params></Request>'
    )


def test_plan_slots_and_current_values_are_independent(caplog: pytest.LogCaptureFixture) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        updates.clear()
        plans = {(1100, 4), (3200, 1), (2000, 2), (2000, 5), (2000, 7), (2000, 8), (2000, 11)}
        for domain, kind in sorted(plans):
            await _send(device, f"/{domain}/12366", kind, _plan(kind), 1)
        state = server.state(SERIAL)
        assert set(state.reported_plans) == plans
        assert not state.reported_settings and not state.switches
        assert isinstance(state.reported_plans, MappingProxyType)
        record = state.reported_plans[3200, 1]
        intervals = (("8:5", "12:0"),) * 7 + (("13:0", "24:0"),)
        assert record == DevicePlan(True, None, None, (intervals,) * 7)
        assert state.reported_plans[1100, 4] == DevicePlan(True, False, 0, ((),) * 7)
        assert state.reported_plans[2000, 8] is None and state.reported_plans[2000, 11] is None
        for seq in (20, 21):
            await _send(device, "/1100/12339", seq, STORAGE, 1)
            await _send(device, "/1100/12315", seq, AUTO, 1)
            await _send(device, "/2000/12343", seq, DEFENCE, 1)
            await _send(device, "/3100/12382", seq, ICR, 1)
            await _send(device, "/3200/12366", seq, _plan(1), 1)
        # Bad replacements must not invalidate the last complete report.
        await _send(device, "/3200/12366", 22, _plan(1).replace(SLOT, SLOT * 2, 1), 1)
        await _send(device, "/3100/12382", 23, ICR.replace("21:30", "24:00"), 1)
        previous = server.state(SERIAL)
        assert len(updates) == 11 and previous.reported_plans == state.reported_plans
        assert previous.reported_settings == {
            (1100, "STORAGE"): {"FormatingRate": 35},
            (1100, "AutoOnline"): {"Enable": 0},
            (2000, "DEFENCE"): {"Status": 1},
            (3100, "device_ICR_DSS"): {
                "mode": 1,
                "sensitivity": 2,
                "autoTimeBegin": "21:30",
                "autoTimeEnd": "06:45",
            },
        }
        assert isinstance(previous.reported_settings[3100, "device_ICR_DSS"], MappingProxyType)
        await _send(device, "/2000/12366", 24, _plan(8).replace(">1</Enable>", ">0</Enable>"), 1)
        assert len(updates) == 11  # Only the placeholder's flag changed.
        await _send(device, "/2000/12366", 25, _plan(5, PADDED), 1)
        assert len(updates) == 12
        current = server.state(SERIAL)
        assert current.reported_plans[2000, 8] is None
        assert current.reported_plans[2000, 5] != previous.reported_plans[2000, 5]
        assert current.reported_settings == previous.reported_settings
        replacement = FakePlug(device.lbs_port)
        try:
            replacement.auth_i_0102 = True
            await replacement.authenticate()
            assert await replacement.connect() == codec.CONNACK_ACCEPTED
            fresh = server.state(SERIAL)
            assert not fresh.reported_plans and not fresh.reported_settings
            assert previous.reported_plans[3200, 1] == record
        finally:
            await replacement.close()

    with caplog.at_level(logging.DEBUG, logger="pyezvizapi.selfhosted"):
        _run(scenario)
    messages = "\n".join(record.getMessage() for record in caplog.records)
    plan_repr = repr(_settings.parse_plan(_plan(1).encode(), SERIAL, 3200))
    for private in ("21:30", "06:45", "8:5", "12:0"):
        assert private not in messages and private not in plan_repr


@pytest.mark.parametrize(
    ("domain", "report"),
    [
        (1100, _plan(8)),
        (2000, _plan(4)),
        (2000, _plan(16)),
        (2000, _plan(2).replace(SERIAL, "OTHER")),
        (2000, _plan(2).replace(SERIAL_TAG, "<Authorization/>")),
        (2000, _plan(5).replace("<Authorization/>", "")),
        (2000, _plan(5).replace("<Authorization/>", "<Authorization>bad</Authorization>")),
        (2000, _plan(5).replace(">D<", ">I<")),
        (2000, _plan(5).replace('Channel="0"', 'Channel="1"')),
        (2000, _plan(5).replace('EventType="0"', 'EventType="1"')),
        (2000, _plan(7).replace("DevicePlan", "Other")),
        (2000, _plan(8).replace("</Date>", SLOT + "</Date>")),
        (1100, _plan(4).replace("<Force>0</Force>", "")),
        (1100, _plan(4).replace("<Force>0", "<Force>2")),
        (3200, _plan(1).replace(SERIAL_TAG, "")),
        (3200, _plan(1).replace('Weekday="6"', 'Weekday="0"')),
        (3200, _plan(1, '<Plan B="0:0" E="00:00"/>')),
        (3200, _plan(1, "").replace('<Date Weekday="0"></Date>', "")),
        (1100, _plan(4, ON)),
        (2000, _plan(5, SLOT)),
        (2000, _plan(2, PADDED.replace("07:05", "24:01"))),
        (2000, _plan(2, PADDED.replace("00:00", "24:00"))),
        (2000, _plan(2, PADDED.replace("07:05", "00:00"))),
        (2000, _plan(7, PADDED)),
        (2000, _plan(7, VOICE_SLOT.replace("index:2", "index:-2"))),
        (2000, _plan(7, VOICE_SLOT.replace("content:", "label:"))),
        (2000, _plan(5, VOICE_SLOT)),
        (3200, _plan(1).replace(SLOT, SLOT * 2, 1)),
        (3200, _plan(1).replace("8:5", "24:0", 1)),
        (3200, _plan(1).replace("12:0", "1:60", 1)),
        (3200, _plan(1).replace("24:0", "24:1", 1)),
        (3200, _plan(1).replace(' E="12:0"', "", 1)),
    ],
)
def test_reject_invalid_plan_layouts(domain: int, report: str) -> None:
    with pytest.raises(ValueError):
        _settings.parse_plan(report.encode(), SERIAL, domain)


@pytest.mark.parametrize(
    ("domain", "kind", "period", "limit"),
    [
        (3200, 1, SLOT, 8),
        (1100, 4, SLOT, 4),
        (2000, 2, PADDED, 4),
        (2000, 5, PADDED, 4),
        (2000, 7, VOICE_SLOT, 4),
        (2000, 8, PADDED, 4),
        (2000, 11, PADDED, 4),
    ],
)
def test_sparse_plans_and_slot_limits(domain: int, kind: int, period: str, limit: int) -> None:
    for count in (0, 1, limit):
        key, plan = _settings.parse_plan(_plan(kind, period * count).encode(), SERIAL, domain)
        assert key == kind
        if kind in (8, 11):
            assert plan is None
            continue
        assert plan is not None and plan.enabled
        pair = ("8:5", "12:0") if period == SLOT else ("00:00", "07:05")
        assert plan.days == ((pair,) * count,) + ((),) * 6
        if kind == 7:
            assert plan.voice_indices == ((2,) * count,) + ((),) * 6
        else:
            assert plan.voice_indices is None
    with pytest.raises(ValueError):
        _settings.parse_plan(_plan(kind, period * (limit + 1)).encode(), SERIAL, domain)


def test_plan_order_and_midnight_are_preserved() -> None:
    slots = SLOT + '<Plan B="0:0" E="24:0"/>' + SLOT + '<Plan B="23:59" E="0:0"/>'
    _, recording = _settings.parse_plan(_plan(1, slots).encode(), SERIAL, 3200)
    assert recording is not None
    assert recording.days[0] == (
        ("8:5", "12:0"),
        ("0:0", "24:0"),
        ("8:5", "12:0"),
        ("23:59", "0:0"),
    )
    _, voice = _settings.parse_plan(
        _plan(7, VOICE_SLOT + VOICE_SLOT.replace("index:2", "index:1")).encode(), SERIAL, 2000
    )
    assert voice is not None and voice.voice_indices is not None
    assert voice.voice_indices[0] == (2, 1)
    assert "PRIVATE" not in repr(voice) and "voice_indices" not in repr(voice)
    _, sleep = _settings.parse_plan(_plan(4).replace("<Force>0", "<Force>1").encode(), SERIAL, 1100)
    assert sleep is not None and sleep.force is True and sleep.days == ((),) * 7


def test_populated_reports_replace_only_their_own_snapshot(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        updates.clear()
        voices = _status("CustomVoice", json.dumps([VOICE]))
        voice_plan = _plan(7, VOICE_SLOT)
        disks = _storage(
            DISK
            + DISK.replace('Index="1"', 'Index="2"')
            .replace('"-1"', '"82"')
            .replace(' CID="PRIVATE_CARD"', "")
        )
        for seq in (1, 2):
            await _send(device, "/3999/12382", seq, voices, 1)
            await _send(device, "/2000/12366", seq, voice_plan, 1)
            await _send(device, "/1100/12339", seq, disks, 1)
            await _send(device, "/1100/12315", seq, _auto(ON * 2), 1)
        old = server.state(SERIAL)
        assert len(updates) == 4
        assert old.reported_settings[3999, "CustomVoice"] == {"count": 1}
        assert old.reported_settings[1100, "AutoOnline"] == {
            "Enable": 1,
            "Date": ((("0:0", "9:5"),) * 2,) + ((),) * 6,
        }
        storage = old.reported_settings[1100, "STORAGE"]
        assert isinstance(storage, MappingProxyType)
        records = storage["Storage"]
        expected = {"Index": 1, "Type": 2, "Capacity": 100, "Status": 3, "HealthLevel": None}
        assert records == (expected, {**expected, "Index": 2, "HealthLevel": 82})
        assert isinstance(records, tuple) and isinstance(records[0], MappingProxyType)
        assert storage["FormatingRate"] == 35
        assert "PRIVATE" not in repr(old.reported_settings)
        # Discarded fields cannot cause updates; malformed reports cannot erase prior data.
        await _send(device, "/3999/12382", 3, voices.replace("PRIVATE", "OTHER"), 1)
        await _send(device, "/2000/12366", 3, voice_plan.replace("PRIVATE", "OTHER"), 1)
        await _send(device, "/1100/12339", 3, disks.replace("PRIVATE", "OTHER"), 1)
        await _send(device, "/3999/12382", 4, voices.replace("createtime", "extra"), 1)
        await _send(device, "/2000/12366", 4, voice_plan.replace("index:2", "index:x"), 1)
        await _send(device, "/1100/12339", 4, disks.replace('Index="2"', 'Index="1"'), 1)
        await _send(device, "/1100/12315", 4, _auto(ON * 5), 1)
        same = server.state(SERIAL)
        assert same.reported_settings == old.reported_settings
        assert same.reported_plans == old.reported_plans and len(updates) == 4
        await _send(device, "/3999/12382", 5, _status("CustomVoice", "[]"), 1)
        await _send(device, "/1100/12339", 5, STORAGE, 1)
        await _send(device, "/1100/12315", 5, AUTO, 1)
        await _send(device, "/2000/12366", 5, voice_plan.replace("index:2", "index:1"), 1)
        current = server.state(SERIAL)
        assert len(updates) == 8
        assert current.reported_settings == {
            (3999, "CustomVoice"): {"count": 0},
            (1100, "AutoOnline"): {"Enable": 0},
            (1100, "STORAGE"): {"FormatingRate": 35},
        }
        assert current.reported_plans != old.reported_plans
        assert old.reported_settings[3999, "CustomVoice"] == {"count": 1}
        assert "Storage" in storage

    with caplog.at_level(logging.DEBUG, logger="pyezvizapi.selfhosted"):
        _run(scenario)
    assert "PRIVATE" not in caplog.text and "07:05" not in caplog.text


@pytest.mark.parametrize("count", [0, 4])
def test_enabled_auto_online_requires_a_week_but_allows_empty_days(count: int) -> None:
    key, value = _settings.parse_setting((1100, 12315), _auto(ON * count).encode(), SERIAL)
    assert key == (1100, "AutoOnline")
    assert value == {"Enable": 1, "Date": ((("0:0", "9:5"),) * count,) + ((),) * 6}


def test_full_storage_inventory() -> None:
    entries = "".join(DISK.replace('Index="1"', f'Index="{i}"') for i in range(1, 17))
    _, value = _settings.parse_setting((1100, 12339), _storage(entries).encode(), SERIAL)
    assert not isinstance(value, int)
    disks = value["Storage"]
    assert isinstance(disks, tuple) and len(disks) == 16


def test_voice_count_at_capacity() -> None:
    voices = [{**VOICE, "index": str(i + 1)} for i in range(3)]
    report = _status("CustomVoice", json.dumps(voices))
    assert _settings.parse_setting((3999, 12382), report.encode(), SERIAL) == (
        (3999, "CustomVoice"),
        {"count": 3},
    )


@pytest.mark.parametrize(
    "values",
    [
        {},
        [{}],
        [VOICE, VOICE],
        [VOICE, {**VOICE, "index": "01"}],
        [{**VOICE, "index": str(i)} for i in range(4)],
        [{**VOICE, "name": None}],
        [{**VOICE, "index": "-1"}],
        [{**VOICE, "status": True}],
        [{**VOICE, "status": "active"}],
        [{**VOICE, "createtime": "invalid"}],
        [{**VOICE, "CustomVoice": "PRIVATE"}],
    ],
)
def test_invalid_voice_lists(values: object) -> None:
    report = _status("CustomVoice", json.dumps(values))
    with pytest.raises(ValueError):
        _settings.parse_setting((3999, 12382), report.encode(), SERIAL)


@pytest.mark.parametrize("profile", list(DeviceProfile))
def test_other_profiles_and_bad_envelopes_cannot_set_reported_state(profile: DeviceProfile) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        reports = (
            ("/3200/12366", _plan(1)),
            ("/1100/12339", STORAGE),
            ("/1100/12315", AUTO),
            ("/2000/12343", DEFENCE),
            ("/3100/12382", ICR),
            ("/3999/12382", _status("CustomVoice", "[]")),
            ("/2000/12366", _plan(7, VOICE_SLOT)),
            ("/1100/12339", _storage(DISK)),
            ("/1100/12315", _auto(ON)),
        )
        await _connect(server, device, profile)
        updates.clear()
        for topic, body in reports:
            if profile is not DeviceProfile.CAMERA_SETTINGS_TRIAL:
                await _send(device, topic, 1, body, 1)
            else:
                await _send(device, topic, 1, body, 2)
                await _send(device, topic, 1, body, 1, "wrong")
                await _send(device, "/other" + topic, 1, body, 1)
        assert not updates
        assert not server.state(SERIAL).reported_plans
        assert not server.state(SERIAL).reported_settings

    _run(scenario)


@pytest.mark.parametrize(
    ("topic", "body"),
    [
        ((1100, 12339), STORAGE.replace("35", "101")),
        ((1100, 12339), STORAGE.replace("STORAGE", "Other")),
        ((1100, 12339), STORAGE.replace("</Params>", "<Storage/></Params>")),
        ((1100, 12339), STORAGE.replace(SERIAL, "OTHER")),
        ((1100, 12315), AUTO.replace(SERIAL, "OTHER")),
        ((1100, 12315), AUTO.replace(">0<", ">false<")),
        ((2000, 12343), DEFENCE.replace("Global", "Local")),
        ((2000, 12343), DEFENCE.replace(SERIAL, "OTHER")),
        ((2000, 12343), DEFENCE.replace('Status="1"', 'Status="2"')),
        ((3100, 12382), ICR.replace("21:30", "1:0")),
        ((3100, 12382), ICR.replace("21:30", "24:00")),
        ((3100, 12382), ICR.replace("06:45", "06:60")),
        ((3100, 12382), _status("device_ICR_DSS", CLOCK.replace(":1,", ":true,"))),
        ((3100, 12382), _status("device_ICR_DSS", CLOCK.replace('"06:45"', "645"))),
        ((3100, 12382), _status("device_ICR_DSS", CLOCK.replace("{", '{"mode":2,'))),
        ((3100, 12382), _status("device_ICR_DSS", CLOCK.replace("{", '{"extra":2,'))),
        ((7000, 12382), ICR),
        ((2000, 12382), _status("CustomVoice", "[]")),
        ((3999, 12382), _status("CustomVoice", '[{"index":"1","index":"2"}]')),
        ((1100, 12339), _storage(DISK.replace('HealthLevel="-1"', 'HealthLevel="-2"'))),
        ((1100, 12339), _storage(DISK.replace('Status="3"', 'Status="x"'))),
        ((1100, 12339), _storage(DISK.replace('Type="2"', 'Type="1" Other="9"'))),
        ((1100, 12339), _storage(DISK.replace("FirstRecordTime", "Other"))),
        ((1100, 12339), _storage(DISK.replace("/>", "><Child/></Storage>"))),
        ((1100, 12339), _storage(DISK * 17)),
        ((1100, 12339), _storage(DISK).replace("<FormatingRate>35</FormatingRate>", "")),
        ((1100, 12315), AUTO.replace(">0<", ">1<")),
        ((1100, 12315), _auto(ON).replace("<Enable>1", "<Enable>0")),
        ((1100, 12315), _auto(ON * 5)),
        ((1100, 12315), _auto(ON.replace("9:5", "0:0"))),
        ((1100, 12315), _auto(ON).replace('Weekday="3"', 'Weekday="5"')),
        ((1100, 12315), _auto(SLOT)),
    ],
)
def test_unqualified_reports(topic: tuple[int, int], body: str) -> None:
    with pytest.raises(ValueError):
        _settings.parse_setting(topic, body.encode(), SERIAL)
