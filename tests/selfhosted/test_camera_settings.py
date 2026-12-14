"""Loopback-only camera trials using synthetic operation fields and an independent peer."""

from __future__ import annotations

import asyncio
import json
import logging
import struct
from typing import cast

import pytest

from pyezvizapi.constants import DeviceSwitchType, SoundMode
from pyezvizapi.push.longlink import codec as client
from pyezvizapi.selfhosted import (
    DeviceCommandError,
    DeviceNotConnected,
    DeviceProfile,
    SelfHostedServer,
    _settings,
    codec,
)

from .test_selfhosted_server import CODE, SERIAL, FakePlug, _mqtt_string, _read, _run

OP = "TEST<&>"
HEAD = '<?xml version="1.0" encoding="utf-8"?><Request><OperationCode>TEST&lt;&amp;&gt;</OperationCode>'
ACK = "<Response><Result>0</Result></Response>"
ANSWER = '<Response><Result>0</Result><Algorithm Channel="1" Type="0" Value="5"/></Response>'
REPORT = (
    f"<Request><DevSerial>{SERIAL}</DevSerial><Authorization/><Type>AlgorithmInfo</Type>"
    '<Params><Info Channel="1" SubType="0" Value="6"/></Params></Request>'
)
TONE = f'<Request><DevSerial>{SERIAL}</DevSerial><Enable>1</Enable><Sound Type="2"/></Request>'


async def _connect(
    server: SelfHostedServer,
    device: FakePlug,
    profile: DeviceProfile = DeviceProfile.CAMERA_SETTINGS_TRIAL,
) -> None:
    server.add_device(SERIAL, CODE, profile=profile)
    device.auth_i_0102 = True
    await device.authenticate()
    assert await device.connect() == codec.CONNACK_ACCEPTED


async def _command(device: FakePlug, route: str, fields: str = "") -> int:
    assert device.reader and device.session_key
    first, payload = await _read(device.reader)
    assert first == 0x30
    prefix = _mqtt_string(f"/{SERIAL}/{route}".encode())
    assert payload.startswith(prefix)
    plain = client.decrypt(device.session_key, payload[len(prefix) :])
    size = int.from_bytes(plain[:2], "big")
    meta = json.loads(plain[2 : 2 + size])
    seq = meta.pop("Seq")
    assert type(seq) is int
    assert meta == {"CmdVer": "2.0", "isCrypto": 0, "Compress": ""}
    assert plain[2 + size :] == (HEAD + fields + "</Request>").encode()
    return seq


async def _send(
    device: FakePlug, topic: str, seq: int, body: str, role: object = 2, version: str = "v1.0.0"
) -> None:
    assert device.reader and device.writer and device.session_key
    meta = json.dumps({"CmdVer": version, "Seq": seq, "MsgType": role}).encode()
    cipher = client.encrypt(device.session_key, struct.pack(">H", len(meta)) + meta + body.encode())
    data = _mqtt_string(topic.encode()) + cipher
    # Retained QoS 0. PINGRESP confirms the previous message was processed.
    device.writer.write(b"\x31" + client.header(3, len(data))[1:] + data + b"\xc0\0")
    await device.writer.drain()
    assert await _read(device.reader) == (0xD0, b"")


def test_query_uses_exact_route_sequence_and_role(caplog: pytest.LogCaptureFixture) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        before = server.state(SERIAL)
        updates.clear()
        task = asyncio.create_task(server.get_motion_sensitivity(SERIAL, operation_code=OP))
        seq = await _command(device, "1100/18783")
        await _send(device, "/1100/18700", seq, ACK)
        await _send(device, "/2000/13332", seq, ACK)
        await _send(device, "/1100/18782", seq, ACK)
        await _send(device, "/1100/18784", seq + 1, ANSWER)
        await _send(device, "/other/1100/18784", seq, ANSWER)
        await _send(device, "/1100/18784", seq, ANSWER, 1)
        await _send(device, "/1100/18784", seq, ANSWER, 2, "wrong")
        await _send(device, "/1100/18784", seq, ACK)
        await _send(device, "/1100/18784", seq, "<Response>PRIVATE-BODY")
        await _send(device, "/3600/12336", seq, REPORT, 1)
        await _send(device, "/1100/12336", seq, REPORT, True)
        await _send(device, "/1100/12336", seq, REPORT.replace(SERIAL, "other"), 1)
        await _send(device, "/1100/12336", seq, REPORT.replace("AlgorithmInfo", "PtzLinkage"), 1)
        assert not task.done() and not updates
        await _send(device, "/1100/12336", seq + 10, REPORT, 1)
        await _send(device, "/1100/12336", seq + 11, REPORT, 1)
        assert not task.done() and updates == [SERIAL]
        await _send(device, "/1100/18784", seq, ANSWER)
        assert await task == 5
        assert before.motion_sensitivity is None
        assert server.state(SERIAL).motion_sensitivity == 6
        assert updates == [SERIAL]

    with caplog.at_level(logging.DEBUG, logger="pyezvizapi.selfhosted"):
        _run(scenario)
    assert all(value not in caplog.text for value in (OP, "TEST&lt;", "PRIVATE-BODY"))


@pytest.mark.parametrize(("level", "report_first"), [(6, False), (5, True)])
def test_sensitivity_write_separates_result_and_report(level: int, report_first: bool) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        updates.clear()
        task = asyncio.create_task(server.set_motion_sensitivity(SERIAL, level, operation_code=OP))
        seq = await _command(
            device, "1100/18781", f'<Algorithm Channel="1" Type="0" Value="{level}" />'
        )
        await _send(device, "/1100/18784", seq, ANSWER)
        await _send(device, "/2000/18782", seq, ACK)
        await _send(device, "/1100/18782", seq + 1, ACK)
        await _send(device, "/1100/18782", seq, ACK, 1)
        await _send(device, "/1100/18782", seq, ANSWER)
        assert not task.done() and not updates
        report = REPORT.replace('Value="6"', f'Value="{level}"')
        if report_first:
            await _send(device, "/1100/12336", seq + 10, report, 1)
            assert not task.done() and server.state(SERIAL).motion_sensitivity == level
        await _send(device, "/1100/18782", seq, ACK)
        await task
        if not report_first:
            assert server.state(SERIAL).motion_sensitivity is None and not updates
            await _send(device, "/1100/12336", seq + 10, report, 1)
        assert server.state(SERIAL).motion_sensitivity == level
        assert updates == [SERIAL]

    _run(scenario)


def test_sensitivity_write_validates_before_sending_and_does_not_retry() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        updates.clear()
        for invalid in (True, False, 0, -1, 7, 3.0, "5", None):
            with pytest.raises(ValueError, match="integer sensitivity"):
                await server.set_motion_sensitivity(SERIAL, cast(int, invalid), operation_code=OP)
        with pytest.raises(ValueError, match="operation code"):
            await server.set_motion_sensitivity(SERIAL, 1, operation_code="")
        with pytest.raises(TimeoutError):
            await server.set_motion_sensitivity(SERIAL, 1, operation_code=OP, timeout=0.04)
        stale = await _command(device, "1100/18781", '<Algorithm Channel="1" Type="0" Value="1" />')
        task = asyncio.create_task(server.set_motion_sensitivity(SERIAL, 2, operation_code=OP))
        seq = await _command(device, "1100/18781", '<Algorithm Channel="1" Type="0" Value="2" />')
        await _send(device, "/1100/18782", stale, ACK)
        assert not task.done()
        await _send(device, "/1100/18782", seq, "<Response><Result>-5</Result></Response>")
        with pytest.raises(DeviceCommandError) as error:
            await task
        assert error.value.result == -5
        assert server.state(SERIAL).motion_sensitivity is None and not updates

    _run(scenario)


@pytest.mark.parametrize("mode", [SoundMode.SOFT, SoundMode.SILENT])
@pytest.mark.parametrize("report_first", [True, False])
def test_tone_result_never_implies_report(mode: SoundMode, report_first: bool) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        updates.clear()
        cmd = asyncio.create_task(server.set_alarm_tone(SERIAL, mode, operation_code=OP))
        seq = await _command(
            device, "2000/13331", f'<Enable>1</Enable><Sound Type="{mode.value}" VoiceIndex="0"/>'
        )
        report = TONE.replace('Type="2"', f'Type="{mode.value}"')
        await _send(device, "/2000/13333", seq, report, 2)
        await _send(device, "/2000/13333", seq, report.replace(SERIAL, "other"), 1)
        await _send(device, "/2000/13332", seq, ACK, 1)
        await _send(device, "/2000/13332", seq + 1, ACK)
        await _send(device, "/2000/13332", seq, ANSWER)
        assert not updates and not cmd.done()
        if report_first:
            await _send(device, "/2000/13333", seq + 10, report, 1)
            assert server.state(SERIAL).alarm_tone is mode and not cmd.done()
        await _send(device, "/2000/13332", seq, ACK)
        await cmd
        if not report_first:
            assert server.state(SERIAL).alarm_tone is None and not updates
            await _send(device, "/2000/13333", seq + 10, report, 1)
        await _send(device, "/2000/13333", seq + 11, report, 1)
        assert server.state(SERIAL).alarm_tone is mode
        assert updates == [SERIAL]

    _run(scenario)


@pytest.mark.parametrize(
    "profile", [DeviceProfile.CS_T30, DeviceProfile.CAMERA, DeviceProfile.CAMERA_SWITCH_TRIAL]
)
def test_settings_require_separate_profile(profile: DeviceProfile) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        server.add_device(SERIAL, CODE, profile=profile)
        await device.authenticate()
        assert await device.connect() == 0
        updates.clear()
        with pytest.raises(ValueError, match="profile"):
            await server.get_motion_sensitivity(SERIAL, operation_code=OP)
        with pytest.raises(ValueError, match="profile"):
            await server.set_motion_sensitivity(SERIAL, 5, operation_code=OP)
        with pytest.raises(ValueError, match="profile"):
            await server.set_alarm_tone(SERIAL, SoundMode.SILENT, operation_code=OP)
        await _send(device, "/1100/12336", 101, REPORT, 1)
        await _send(device, "/2000/13333", 102, TONE, 1)
        assert not updates

    _run(scenario)


def test_timeout_rejection_and_retirement() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        with pytest.raises(TimeoutError):
            await server.get_motion_sensitivity(SERIAL, operation_code=OP, timeout=0.04)
        stale = await _command(device, "1100/18783")
        task = asyncio.create_task(server.get_motion_sensitivity(SERIAL, operation_code=OP))
        seq = await _command(device, "1100/18783")
        await _send(device, "/1100/18784", stale, ANSWER)
        assert not task.done()
        await _send(device, "/1100/18784", seq, ACK.replace(">0<", ">-5<"))
        with pytest.raises(DeviceCommandError) as err:
            await task
        assert err.value.result == -5
        await _send(device, "/1100/12336", 77, REPORT, 1)
        await _send(device, "/2000/13333", 78, TONE, 1)
        task = asyncio.create_task(server.get_motion_sensitivity(SERIAL, operation_code=OP))
        await _command(device, "1100/18783")
        tone = asyncio.create_task(
            server.set_alarm_tone(SERIAL, SoundMode.SILENT, operation_code=OP)
        )
        await asyncio.sleep(0)
        replacement = FakePlug(device.lbs_port)
        try:
            replacement.auth_i_0102 = True
            await replacement.authenticate()
            assert await replacement.connect() == 0
            with pytest.raises(DeviceNotConnected):
                await task
            with pytest.raises(DeviceNotConnected):
                await tone
            assert server.state(SERIAL).motion_sensitivity is None
            assert server.state(SERIAL).alarm_tone is None
            await _send(replacement, "/1100/18784", seq, ANSWER)
        finally:
            await replacement.close()

    _run(scenario)


@pytest.mark.parametrize("invalid", ["", " ", "a b", "A\x00B", "x" * 129])
def test_invalid_code_is_not_echoed(invalid: str) -> None:
    with pytest.raises(ValueError) as error:
        _settings.sensitivity_request(invalid)
    assert str(error.value) == "Expected a nonempty printable operation code"


@pytest.mark.parametrize(
    "mode", [SoundMode.INTENSE, SoundMode.CUSTOM, SoundMode.PLAN, SoundMode.UNKNOWN]
)
def test_other_modes_are_not_qualified(mode: SoundMode) -> None:
    with pytest.raises(ValueError):
        _settings.tone_request(OP, mode)


@pytest.mark.parametrize(
    "bad",
    [
        ANSWER.replace('Channel="1"', 'Channel="2"'),
        ANSWER.replace('Type="0"', 'SubType="0"'),
        ANSWER.replace('Value="5"', 'Value="0"'),
        ANSWER.replace('Value="5"', 'Value="7"'),
        ANSWER.replace("<Result>", "<Result>1</Result><Result>"),
        ANSWER.replace("<Result>0", "<Result><Extra/>0"),
        ANSWER.replace(">0<", ">0.0<"),
        ANSWER.replace("Response", "Request"),
        "<Response/>",
        "<!DOCTYPE r>" + ANSWER,
        ANSWER + " " * 4096,
        ANSWER.replace("<Algorithm", "\x00<Algorithm"),
    ],
)
def test_ambiguous_sensitivity_reply(bad: str) -> None:
    with pytest.raises(ValueError):
        _settings.parse_reply(bad.encode(), sensitivity=True)


@pytest.mark.parametrize(
    "bad",
    [
        TONE.replace(">1<", ">0<"),
        TONE.replace('Type="2"', 'Type="3"'),
        TONE.replace("<Sound", '<Sound VoiceIndex="0"'),
    ],
)
def test_unverified_tone_report(bad: str) -> None:
    with pytest.raises(ValueError):
        _settings.parse_tone_report(bad.encode(), SERIAL)


def test_expired_tone_request_does_not_write() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        with pytest.raises(TimeoutError):
            await server.set_alarm_tone(SERIAL, SoundMode.SOFT, operation_code=OP, timeout=0)
        with pytest.raises(ValueError, match="finite"):
            await server.set_alarm_tone(
                SERIAL, SoundMode.SOFT, operation_code=OP, timeout=float("nan")
            )
        query = asyncio.create_task(server.get_motion_sensitivity(SERIAL, operation_code=OP))
        seq = await _command(device, "1100/18783")
        with pytest.raises(TimeoutError):
            await server.set_alarm_tone(SERIAL, SoundMode.SOFT, operation_code=OP, timeout=0.03)
        assert not query.done()
        await _send(device, "/1100/18784", seq, ANSWER)
        assert await query == 5
        # A PING barrier also proves there was no intervening tone PUBLISH.
        await _send(device, "/1100/18784", seq, ANSWER)

    _run(scenario)


def test_camera_numeric_switch_layout() -> None:
    """Test the wire layout only; an SDK name does not mean the camera supports it."""
    for kind in [*(switch.value for switch in DeviceSwitchType), 98765, 9_999_999_999]:
        topic = DeviceProfile.CAMERA_SWITCH_TRIAL.switch_topic(SERIAL, kind)
        assert topic == f"/{SERIAL}/1001/18699"
        body = codec.switch_request(SERIAL, kind, True)
        assert f'<Switch Channel="0" Enable="1" Type="{kind}"/>' in body
        report = (
            f'<Request><Params><Switch Type="{kind}" Channel="0" Enable="1"/></Params></Request>'
        )
        assert _settings.parse_switch_report(report.encode(), SERIAL) == {kind: True}


@pytest.mark.parametrize("domain", [1100, 3100])
def test_trial_switch_result_requires_a_single_matching_response(domain: int) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, DeviceProfile.CAMERA_SWITCH_TRIAL)
        updates.clear()
        task = asyncio.create_task(server.set_switch(SERIAL, 98765, False))
        seq = await _switch_command(device)
        topic = f"/{domain}/18700"
        for bad in (
            "<Request><Result>0</Result></Request>",
            "<Response><Result>0</Result><Result>-1</Result></Response>",
            "<Response><Result>0<Extra/></Result></Response>",
            "<Response><Result>0</Result><Algorithm/></Response>",
        ):
            await _send(device, topic, seq, bad)
            assert not task.done()
        await _send(device, topic, seq, ACK, role=1)
        assert not task.done()
        await _send(device, topic, seq, "<Response><Result>-3</Result></Response>")
        with pytest.raises(DeviceCommandError) as err:
            await task
        assert err.value.result == -3
        assert not server.state(SERIAL).switches and not updates

    _run(scenario)


async def _switch_command(device: FakePlug) -> int:
    assert device.reader and device.session_key
    first, payload = await _read(device.reader)
    req = codec.decode_publish(first, payload, device.session_key)
    assert req.topic == f"/{SERIAL}/1001/18699" and req.sequence is not None
    return req.sequence


def test_trial_switch_reports_require_consistent_identity_and_values() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, DeviceProfile.CAMERA_SWITCH_TRIAL)
        updates.clear()
        topic = "/3100/12355"
        report = device.report()
        for bad in (
            report.replace(SERIAL, "OTHER"),
            report.replace("SWITCHENABLE", "AlgorithmInfo"),
            report.replace("Request", "Response"),
            report.replace("<Params>", "<Params/><Params>"),
            report.replace("<DevSerial>", "<DevSerial>OTHER</DevSerial><DevSerial>"),
            report.replace("</Params>", '<Switch Type="14" Channel="0" Enable="1"/></Params>'),
            codec.switch_request(SERIAL, 14, True),
        ):
            await _send(device, topic, 43, bad, role=1)
            assert not updates and not server.state(SERIAL).switches
        await _send(device, topic, 44, report, role=2)
        await _send(device, topic, 45, report, role=True)
        assert not updates
        await _send(device, topic, 46, report, role=1)
        assert server.state(SERIAL).switches == {14: False}
        assert updates == [SERIAL]

    _run(scenario)


def test_trial_switch_reconnect_requires_new_reports() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, DeviceProfile.CAMERA_SWITCH_TRIAL)
        await _send(device, "/1100/12355", 42, device.report(), role=1)
        previous = server.state(SERIAL)
        assert previous.switches == {14: False}
        replacement = FakePlug(device.lbs_port)
        try:
            replacement.auth_i_0102 = True
            await replacement.authenticate()
            assert await replacement.connect() == codec.CONNACK_ACCEPTED
            assert server.state(SERIAL).connected and not server.state(SERIAL).switches
            assert previous.switches == {14: False}
            await _send(replacement, "/3100/12355", 44, replacement.report(), role=1)
            assert server.state(SERIAL).switches == {14: False}
        finally:
            await replacement.close()

    _run(scenario)


def test_cancelled_switch_cannot_complete_its_successor() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, DeviceProfile.CAMERA_SWITCH_TRIAL)
        first = asyncio.create_task(server.set_switch(SERIAL, 702, False))
        old_seq = await _switch_command(device)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        second = asyncio.create_task(server.set_switch(SERIAL, 702, True))
        seq = await _switch_command(device)
        assert seq != old_seq
        await _send(device, "/3100/18700", old_seq, ACK)
        assert not second.done()
        await _send(device, "/1100/18700", seq, ACK)
        await second
        assert not server.state(SERIAL).switches

    _run(scenario)
