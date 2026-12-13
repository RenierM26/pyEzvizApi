"""Synthetic reports: device plans are distinct from current state."""

from __future__ import annotations

import logging
from types import MappingProxyType

import pytest

from pyezvizapi.selfhosted import DevicePlan, DeviceProfile, SelfHostedServer, _settings, codec

from .test_husky_reads import _status
from .test_husky_settings import _connect, _send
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


def _plan(kind: int) -> str:
    identity = {1: "<Authorization/>" + SERIAL_TAG, 2: SERIAL_TAG}.get(kind, "<Authorization/>")
    force = "<Force>0</Force>" if kind == 4 else ""
    event = "" if kind == 1 else ' EventType="0"'
    intervals = SLOT * 7 + '<Plan B="13:0" E="24:0"/>' if kind == 1 else ""
    dates = "".join(f'<Date Weekday="{i}">{intervals}</Date>' for i in range(7))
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
        assert state.reported_plans[2000, 8] == DevicePlan(True, None, 0, ((),) * 7)
        for seq in (20, 21):
            await _send(device, "/1100/12339", seq, STORAGE, 1)
            await _send(device, "/1100/12315", seq, AUTO, 1)
            await _send(device, "/2000/12343", seq, DEFENCE, 1)
            await _send(device, "/3100/12382", seq, ICR, 1)
            await _send(device, "/3200/12366", seq, _plan(1), 1)
        # Bad replacements must not invalidate the last complete report.
        await _send(device, "/3200/12366", 22, _plan(1).replace(SLOT, "", 1), 1)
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
        assert len(updates) == 12
        current = server.state(SERIAL)
        assert not current.reported_plans[2000, 8].enabled
        assert previous.reported_plans[2000, 8].enabled and current.reported_plans[2000, 11].enabled
        assert current.reported_settings == previous.reported_settings
        replacement = FakePlug(device.lbs_port)
        try:
            replacement.husky = True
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
        (3200, _plan(1).replace(SLOT, "", 1)),
        (3200, _plan(1).replace(SLOT, SLOT * 2, 1)),
        (3200, _plan(1).replace("8:5", "24:0", 1)),
        (3200, _plan(1).replace("12:0", "1:60", 1)),
        (3200, _plan(1).replace("24:0", "24:1", 1)),
        (3200, _plan(1).replace(' E="12:0"', "", 1)),
    ],
)
def test_only_observed_plan_layouts(domain: int, report: str) -> None:
    with pytest.raises(ValueError):
        _settings.parse_plan(report.encode(), SERIAL, domain)


@pytest.mark.parametrize("profile", list(DeviceProfile))
def test_other_profiles_and_bad_envelopes_cannot_set_reported_state(profile: DeviceProfile) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        reports = (
            ("/3200/12366", _plan(1)),
            ("/1100/12339", STORAGE),
            ("/1100/12315", AUTO),
            ("/2000/12343", DEFENCE),
            ("/3100/12382", ICR),
        )
        await _connect(server, device, profile)
        updates.clear()
        for topic, body in reports:
            if profile is not DeviceProfile.HUSKY_SETTINGS_TRIAL:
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
        ((3999, 12382), _status("CustomVoice", "[]")),
    ],
)
def test_unqualified_reports(topic: tuple[int, int], body: str) -> None:
    with pytest.raises(ValueError):
        _settings.parse_setting(topic, body.encode(), SERIAL)
