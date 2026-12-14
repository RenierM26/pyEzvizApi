"""Offline camera grid commands and passive reports, with synthetic values only."""

from __future__ import annotations

import asyncio
from base64 import b64encode
import json
import logging
from types import MappingProxyType
from typing import cast
from xml.sax.saxutils import quoteattr

import pytest

from pyezvizapi.selfhosted import (
    DeviceCommandError,
    DeviceNotConnected,
    DeviceProfile,
    MotionDetectionArea,
    SelfHostedServer,
    _settings,
    codec,
)

from .test_camera_settings import ACK, ANSWER, OP, _command, _connect, _send, _switch_command
from .test_selfhosted_server import SERIAL, FakePlug, _run

AREA_FIELDS = f"<DevSerial>{SERIAL}</DevSerial><Channel>1</Channel>"
# Asymmetric, including both the lowest and highest usable bits, in network order.
ROWS = bytes.fromhex("00000101 00200000") + bytes(60) + bytes.fromhex("00000002")
PARTIAL = MotionDetectionArea(22, 18, frozenset({(0, 0), (0, 8), (1, 21), (17, 1)}))
FULL = MotionDetectionArea(22, 18, frozenset((r, c) for r in range(18) for c in range(22)))
START = f"<Request><DevSerial>{SERIAL}</DevSerial><Authorization/>"
SPAN = '{"BusiID":2000,"Type":"AlarmSpan","Flag":0,"Version":1,"Value":[{"channel":0,"span":"60"}]}'


def _area(data: bytes) -> str:
    return (
        '<Response><Result>0</Result><Resolution width="22" height="18"/>'
        f"<Data>{b64encode(data).decode()}</Data></Response>"
    )


def _switches(*pairs: tuple[int, int], special: bool = False) -> str:
    label = "" if special else "<Type>SWITCHENABLE</Type>"
    items = "".join(f'<Switch Channel="0" Type="{k}" Enable="{v}"/>' for k, v in pairs)
    return f"{START}{label}<Params>{items}</Params></Request>"


def _status(name: str, raw: str) -> str:
    return f'{START}<Status Type="{name}" Value={quoteattr(raw)}/></Request>'


def test_grid_query_requires_matching_reply_and_does_not_cache(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        updates.clear()
        task = asyncio.create_task(server.get_motion_detection_area(SERIAL, operation_code=OP))
        seq = await _command(device, "2000/19201", AREA_FIELDS)
        topic = "/2000/19202"
        reply = _area(ROWS)
        await _send(device, topic, seq + 1, reply)
        await _send(device, "/other" + topic, seq, reply)
        await _send(device, topic, seq, reply, role=1)
        await _send(device, topic, seq, reply, version="wrong")
        await _send(device, "/1100/18784", seq, ANSWER)
        await _send(device, "/2000/13332", seq, ACK)
        await _send(device, topic, seq, ACK)
        await _send(device, topic, seq, _area(bytes(71)))
        assert not task.done() and not updates
        await _send(device, topic, seq, reply)
        grid = await task
        assert grid == PARTIAL
        assert isinstance(grid.selected_cells, frozenset) and "selected_cells" not in repr(grid)
        assert not server.state(SERIAL).reported_settings and not updates

    with caplog.at_level(logging.DEBUG, logger="pyezvizapi.selfhosted"):
        _run(scenario)
    assert all(value not in caplog.text for value in (OP, "TEST&lt;", b64encode(ROWS).decode()))


@pytest.mark.parametrize(
    "bad",
    [
        _area(ROWS).replace('height="18"', 'height="15"'),
        _area(ROWS).replace('width="22"', 'width="32"'),
        _area(ROWS).replace('width="22"', 'width="22" extra="1"'),
        _area(ROWS).replace("/>", ">1</Resolution>"),
        _area(ROWS).replace("<Data>", "<Data/><Data>"),
        _area(ROWS).replace("<Data>A", "<Data>!"),
        _area(ROWS).replace("<Data>A", "<Data>A "),  # writes allow a space, reads do not
        _area(bytes(71)),  # still 96 Base64 characters
        _area(bytes(73)),
        _area(bytes.fromhex("00400000") + bytes(68)),
        _area(ROWS).replace(">0<", ">-1<"),
    ],
)
def test_grid_rejects_unknown_shapes_and_padding(bad: str) -> None:
    with pytest.raises(ValueError):
        _settings.parse_area_reply(bad.encode())


def _write_fields(rows: bytes) -> str:
    # Independent byte vectors, with one space after 45 source bytes.
    prefix = b64encode(rows[:45]).decode()
    suffix = b64encode(rows[45:]).decode()
    return f'{AREA_FIELDS}<Resolution width="22" height="18"/><Data>{prefix} {suffix}</Data>'


@pytest.mark.parametrize(
    ("area", "rows"), [(PARTIAL, ROWS), (FULL, bytes.fromhex("003fffff") * 18)]
)
def test_grid_write_requires_result_only_and_separate_readback(
    area: MotionDetectionArea, rows: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        updates.clear()
        task = asyncio.create_task(
            server.set_motion_detection_area(SERIAL, area, operation_code=OP)
        )
        seq = await _command(device, "2000/19203", _write_fields(rows))
        topic = "/2000/19204"
        await _send(device, "/2000/19202", seq, _area(rows))
        await _send(device, "/1100/19204", seq, ACK)
        await _send(device, topic, seq, ACK, role=1)
        await _send(device, topic, seq, ACK, version="wrong")
        await _send(device, topic, seq, _area(rows))
        await _send(device, topic, seq, "<Response><Result>0</Result><Result>1</Result></Response>")
        assert not task.done()
        await _send(device, topic, seq, ACK)
        await task
        assert not updates and not server.state(SERIAL).reported_settings

        # The caller explicitly queries. A successful save cannot supply this answer.
        read = asyncio.create_task(server.get_motion_detection_area(SERIAL, operation_code=OP))
        read_seq = await _command(device, "2000/19201", AREA_FIELDS)
        await _send(device, topic, read_seq, ACK)
        assert not read.done()
        await _send(device, "/2000/19202", read_seq, _area(ROWS))
        assert await read == PARTIAL
        assert not updates

    with caplog.at_level(logging.DEBUG, logger="pyezvizapi.selfhosted"):
        _run(scenario)
    assert all(
        value not in caplog.text for value in (OP, "TEST&lt;", b64encode(rows[:45]).decode())
    )


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        MotionDetectionArea(22, 15, PARTIAL.selected_cells),
        MotionDetectionArea(32, 18, PARTIAL.selected_cells),
        MotionDetectionArea(cast(int, 22.0), 18, PARTIAL.selected_cells),
        MotionDetectionArea(22, 18, frozenset()),
        MotionDetectionArea(22, 18, cast(frozenset[tuple[int, int]], {(1, 2)})),
    ],
)
def test_grid_write_rejects_invalid_replacements(invalid: object) -> None:
    with pytest.raises(ValueError):
        _settings.area_set_request(OP, SERIAL, cast(MotionDetectionArea, invalid))


@pytest.mark.parametrize(
    "bad",
    [(-1, 0), (18, 0), (0, -1), (0, 22), (False, 2), (1, True), (1.0, 1), "01", (1,), (1, 2, 3)],
)
def test_grid_write_rejects_invalid_cells(bad: object) -> None:
    cells = frozenset({(2, 3), cast(tuple[int, int], bad)})
    with pytest.raises(ValueError, match="cell"):
        _settings.area_set_request(OP, SERIAL, MotionDetectionArea(22, 18, cells))


def test_grid_write_does_not_send_invalid_requests_or_retry() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        updates.clear()
        with pytest.raises(ValueError, match="nonempty"):
            await server.set_motion_detection_area(
                SERIAL, MotionDetectionArea(22, 18, frozenset()), operation_code=OP
            )
        with pytest.raises(ValueError, match="operation code"):
            await server.set_motion_detection_area(SERIAL, FULL, operation_code="")
        with pytest.raises(TimeoutError):
            await server.set_motion_detection_area(SERIAL, PARTIAL, operation_code=OP, timeout=0.04)
        stale = await _command(device, "2000/19203", _write_fields(ROWS))
        task = asyncio.create_task(
            server.set_motion_detection_area(SERIAL, FULL, operation_code=OP)
        )
        seq = await _command(device, "2000/19203", _write_fields(bytes.fromhex("003fffff") * 18))
        await _send(device, "/2000/19204", stale, ACK)
        assert not task.done()
        await _send(device, "/2000/19204", seq, ACK.replace(">0<", ">-7<"))
        with pytest.raises(DeviceCommandError) as error:
            await task
        assert error.value.result == -7 and not updates

        task = asyncio.create_task(
            server.set_motion_detection_area(SERIAL, PARTIAL, operation_code=OP)
        )
        await _command(device, "2000/19203", _write_fields(ROWS))
        await device.close()
        with pytest.raises(DeviceNotConnected):
            await task

    _run(scenario)


def test_grid_rejection_deadline_and_disconnect() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        task = asyncio.create_task(server.get_motion_detection_area(SERIAL, operation_code=OP))
        seq = await _command(device, "2000/19201", AREA_FIELDS)
        await _send(device, "/2000/19202", seq, ACK.replace(">0<", ">-7<"))
        with pytest.raises(DeviceCommandError) as exc:
            await task
        assert exc.value.result == -7
        with pytest.raises(TimeoutError):
            await server.get_motion_detection_area(SERIAL, operation_code=OP, timeout=0)
        task = asyncio.create_task(server.get_motion_detection_area(SERIAL, operation_code=OP))
        await _command(device, "2000/19201", AREA_FIELDS)
        await device.close()
        with pytest.raises(DeviceNotConnected):
            await task

    _run(scenario)


@pytest.mark.parametrize(
    "profile", [DeviceProfile.CS_T30, DeviceProfile.CAMERA, DeviceProfile.CAMERA_SWITCH_TRIAL]
)
def test_grid_commands_and_reports_require_settings_trial(profile: DeviceProfile) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, profile)
        updates.clear()
        with pytest.raises(ValueError):
            await server.get_motion_detection_area(SERIAL, operation_code=OP)
        with pytest.raises(ValueError):
            await server.set_motion_detection_area(SERIAL, PARTIAL, operation_code=OP)
        await _send(device, "/2000/12355", 1, _switches((303, 1)), 1)
        await _send(device, "/3100/12382", 2, _status("display_mode", '{"mode":1}'), 1)
        await _send(device, "/1002/10", 3, SPAN, 1)
        state = server.state(SERIAL)
        assert not state.switches_by_domain and not state.reported_settings
        assert not state.switches and not updates

    _run(scenario)


def test_switch_domains_preserve_partial_state_without_enabling_writes() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        updates.clear()
        with pytest.raises(ValueError):
            await server.set_switch(SERIAL, 303, True)
        task = asyncio.create_task(server.set_switch(SERIAL, 3, True))
        seq = await _switch_command(device)
        await _send(device, "/3100/18700", seq, ACK)
        await _send(device, "/2000/18700", seq, ACK)
        expected = {}
        for domain, kind in (
            (1100, 3),
            (2000, 303),
            (3100, 702),
            (3200, 29),
            (3600, 8),
            (3999, 15),
        ):
            report = _switches((kind, 1), special=domain == 3999)
            await _send(device, f"/{domain}/12355", seq, report, 1)
            expected[domain, kind] = True
        await _send(device, "/3600/12355", seq, _switches(), 1)
        await _send(device, "/3600/12355", seq, _switches((8, 1)), 1)
        previous = server.state(SERIAL)
        assert previous.switches_by_domain == expected
        assert len(updates) == 6 and not task.done()
        # Numerically equal IDs from different domains must not clobber one another.
        await _send(device, "/3600/12355", seq, _switches((3, 0), (25, 1)), 1)
        state = server.state(SERIAL)
        assert state.switches_by_domain == {**expected, (3600, 3): False, (3600, 25): True}
        assert state.switches == {3: True} and previous.switches_by_domain == expected
        assert isinstance(state.switches_by_domain, MappingProxyType)
        await _send(device, "/1100/18700", seq, ACK)
        await task
        assert len(updates) == 7

    _run(scenario)


@pytest.mark.parametrize(
    ("domain", "name", "value"),
    [
        (1100, "ChimeMusic", {"doorbell": 1, "pir": 2, "volume": 3}),
        (2000, "Alarm_Light", {"luminance": 42}),
        (2000, "Alarm_DetectHumanCar", {"type": 1}),
        (2000, "CustomVoice_Volume", {"microphone_volume": 1, "volume": 2}),
        (3100, "image_para", {"brightness": 1, "contrast": 2, "saturation": 3, "sharpness": 4}),
        (3100, "NightVision_Model", {"duration": 10, "graphicType": 1, "luminance": 3}),
        (3100, "inverse_mode", {"enable": 0, "position": 1, "mode": 2}),
        (3100, "display_mode", {"mode": 2}),
        (3100, "Auto_night_vision", 0),
        (3100, "video_para", {"MainEncode": 1, "SubEncode": 2, "channel": 1}),
        (3200, "Record_Mode", {"mode": 0}),
        (3300, "talkMode", {"mode": 1}),
        (3999, "ICR", 1),
        (3999, "Route_LinkageStatus", 0),
        (3999, "Battery_WorkStatus", {"KeepAlive": 1, "WorkTime": 2}),
    ],
)
def test_status_field_sets(domain: int, name: str, value: int | dict[str, int]) -> None:
    body = _status(name, json.dumps(value)).encode()
    assert _settings.parse_status_report(body, SERIAL, domain) == (name, value)


def test_reports_are_immutable_deduplicated_and_scoped_to_connection() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        updates.clear()
        for seq in (1, 2):
            await _send(device, "/2000/12382", seq, _status("Alarm_Light", '{"luminance":5}'), 1)
            await _send(device, "/3100/12382", seq, _status("Auto_night_vision", "0"), 1)
            await _send(device, "/1002/10", seq, SPAN, 1)
            await _send(device, "/2000/12355", seq, _switches((303, 0)), 1)
        assert len(updates) == 4
        previous = server.state(SERIAL)
        light = (2000, "Alarm_Light")
        assert previous.reported_settings == {
            light: {"luminance": 5},
            (3100, "Auto_night_vision"): 0,
            (2000, "AlarmSpan"): 60,
        }
        assert isinstance(previous.reported_settings, MappingProxyType)
        assert isinstance(previous.reported_settings[light], MappingProxyType)
        await _send(device, "/2000/12382", 3, _status("Alarm_Light", '{"luminance":7}'), 1)
        assert len(updates) == 5 and server.state(SERIAL).reported_settings[light] == {
            "luminance": 7
        }
        replacement = FakePlug(device.lbs_port)
        try:
            replacement.auth_i_0102 = True
            await replacement.authenticate()
            assert await replacement.connect() == codec.CONNACK_ACCEPTED
            state = server.state(SERIAL)
            assert not state.switches_by_domain and not state.reported_settings
            assert previous.reported_settings[light] == {"luminance": 5}
            assert previous.switches_by_domain == {(2000, 303): False}
        finally:
            await replacement.close()

    _run(scenario)


def test_malformed_and_unrelated_reports_are_ignored(caplog: pytest.LogCaptureFixture) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        updates.clear()
        switch = _switches((303, 1))
        status = _status("Alarm_Light", '{"luminance":42}')
        for topic, valid in (("/2000/12355", switch), ("/2000/12382", status), ("/1002/10", SPAN)):
            await _send(device, topic, 1, valid, 2)
            await _send(device, topic, 1, valid, True)
            await _send(device, topic, 1, valid, 1, "wrong")
            await _send(device, "/other" + topic, 1, valid, 1)
        await _send(device, "/3100/12382", 1, status, 1)
        await _send(device, "/3999/12355", 1, switch, 1)
        for bad in (
            _switches((303, 0), (303, 1)),
            _switches((303, 1), special=True),
            switch.replace(SERIAL, "OTHER"),
            switch.replace('Channel="0"', 'Channel="1"'),
            switch.replace("<Authorization/>", "<Authorization>PRIVATE</Authorization>"),
            switch.replace('Enable="1"', 'Enable="2"'),
            switch.replace("<Switch ", '<Switch Extra="1" '),
        ):
            await _send(device, "/2000/12355", 1, bad, 1)
        for bad in (
            status.replace(SERIAL, "OTHER"),
            status.replace("Alarm_Light", "Unknown"),
            status.replace("<Status ", '<Status Other="1" '),
            _status("Alarm_Light", '{"luminance":1,"luminance":2}'),
            _status("Alarm_Light", '{"luminance":false}'),
            _status("Alarm_Light", '{"luminance":1,"extra":42}'),
            _status("Alarm_Light", "1"),
            _status("Alarm_Light", "PRIVATE"),
        ):
            await _send(device, "/2000/12382", 1, bad, 1)
        for bad in (
            SPAN.replace("AlarmSpan", "Alarm_Interval"),
            SPAN.replace("2000", "3100"),
            SPAN.replace('"60"', "60"),
            SPAN.replace('"60"', '"-1"'),
            SPAN.replace('"channel":0', '"channel":false'),
            SPAN.replace('"channel":0', '"channel":1'),
            SPAN.replace('"Flag":0', '"Flag":0,"Flag":0'),
            SPAN.replace("}]", "},{}]"),
            "[" * 1500 + "]" * 1500,
            " " * 4096 + SPAN,
        ):
            await _send(device, "/1002/10", 1, bad, 1)
        state = server.state(SERIAL)
        assert state.connected and not state.reported_settings and not state.switches_by_domain
        assert not updates

    with caplog.at_level(logging.DEBUG, logger="pyezvizapi.selfhosted"):
        _run(scenario)
    assert "PRIVATE" not in caplog.text
