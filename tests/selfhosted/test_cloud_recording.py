"""Synthetic C1C recording controls: exact wire contract, no hardware or cloud."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import cast

import pytest

from pyezvizapi.push.longlink import codec as client
from pyezvizapi.selfhosted import (
    DeviceCapability as Cap,
    DeviceCategory,
    DeviceCommandError,
    DeviceNotConnected,
    DevicePolicy,
    DeviceProfile,
    SelfHostedServer,
    _cloud_recording as cloud,
)

from ._camera import _connect, _send
from ._peer import CODE, SERIAL, FakePlug, _mqtt_string, _read, _run

POLICY = DevicePolicy(DeviceCategory.CAMERA, {Cap.SET_CLOUD_RECORDING_ALL_DAY})


def report(*bits: int, version: int = 0) -> str:
    return json.dumps(
        {
            "BusiID": 3000,
            "Version": version,
            "Flag": 1,
            "SPV": 2,
            "Type": "Cloud",
            "Value": [{"status": bit, "channel": ch} for ch, bit in enumerate(bits)],
        }
    )


async def command(device: FakePlug, bit: int) -> int:
    assert device.reader and device.session_key
    first, payload = await _read(device.reader)
    assert first == 0x30
    prefix = _mqtt_string(f"/{SERIAL}/1002/20288".encode())
    assert payload.startswith(prefix)
    plain = client.decrypt(device.session_key, payload[len(prefix) :])
    size = int.from_bytes(plain[:2], "big")
    meta = json.loads(plain[2 : 2 + size])
    seq = meta.pop("Seq")
    assert type(seq) is int
    assert meta == {"CmdVer": "2.0", "isCrypto": 0, "Compress": ""}
    assert json.loads(plain[2 + size :]) == {
        "BusiID": 3000,
        "Data": {
            "Cloud": [
                {
                    "recordPlan": {"items": [{"off": "00:00", "on": "00:00"}]},
                    "channel": 1,
                    "planStatus": 3,
                    "status": bit,
                }
            ],
            "TypeList": [],
        },
    }
    return seq


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("report_first", [False, True])
def test_exact_command_and_independent_report(enabled: bool, report_first: bool) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, POLICY)
        before = server.state(SERIAL)
        updates.clear()
        task = asyncio.create_task(server.set_cloud_recording_all_day(SERIAL, enabled))
        seq = await command(device, int(enabled))
        if report_first:
            await _send(device, "/1002/10", 91, report(int(enabled), int(enabled)), 1, "V2.0.0")
            assert not task.done()
        await _send(device, "/1002/20289", seq, '{"result":0}', 2, "V2.0.0")
        await task
        if not report_first:
            assert not server.state(SERIAL).cloud_recording and not updates
            await _send(device, "/1002/10", 92, report(int(enabled), int(enabled)), 1, "V2.0.0")
        state = server.state(SERIAL)
        assert state.cloud_recording == {0: enabled, 1: enabled}
        assert not before.cloud_recording
        with pytest.raises(TypeError):
            state.cloud_recording[1] = False  # type: ignore[index]
        await _send(device, "/1002/10", 93, report(int(enabled), int(enabled)), 1, "V2.0.0")
        assert updates == [SERIAL]
        assert not state.switches and not state.reported_settings

    _run(scenario)


def test_wrong_reply_or_report_cannot_complete_command(caplog: pytest.LogCaptureFixture) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, POLICY)
        updates.clear()
        task = asyncio.create_task(server.set_cloud_recording_all_day(SERIAL, True))
        seq = await command(device, 1)
        for topic, number, role, version, body in [
            ("/3000/20289", seq, 2, "V2.0.0", '{"result":0}'),
            ("/other/1002/20289", seq, 2, "V2.0.0", '{"result":0}'),
            ("/1002/20289", seq + 1, 2, "V2.0.0", '{"result":0}'),
            ("/1002/20289", seq, 1, "V2.0.0", '{"result":0}'),
            ("/1002/20289", seq, True, "V2.0.0", '{"result":0}'),
            ("/1002/20289", seq, 2, "v1.0.0", '{"result":0}'),
            ("/1002/20289", seq, 2, "V2.0.0", '{"result":false}'),
            ("/1002/20289", seq, 2, "V2.0.0", '{"result":0,"result":1}'),
            ("/1002/20289", seq, 2, "V2.0.0", '{"result":0,"private":"PRIVATE-BODY"}'),
            ("/1002/20289", seq, 2, "V2.0.0", "<Response><Result>0</Result></Response>"),
            ("/1002/10", seq, 2, "V2.0.0", report(1, 1)),
            ("/other/1002/10", seq, 1, "V2.0.0", report(1, 1)),
            ("/1002/10", seq, 1, "2.0", report(1, 1)),
            ("/1002/10", seq, 1, "V2.0.0", report(1, 1).replace('"channel": 1', '"channel": 0')),
        ]:
            await _send(device, topic, number, body, role, version)
            assert not task.done() and not updates
        await _send(device, "/1002/20289", seq, '{"result":1052679}', 2, "V2.0.0")
        with pytest.raises(DeviceCommandError) as err:
            await task
        assert err.value.result == 1052679
        assert not server.state(SERIAL).cloud_recording

    with caplog.at_level(logging.DEBUG, logger="pyezvizapi.selfhosted"):
        _run(scenario)
    assert "PRIVATE-BODY" not in caplog.text


@pytest.mark.parametrize("profile", [*DeviceProfile, DevicePolicy(DeviceCategory.CAMERA)])
def test_presets_and_report_only_policy_cannot_send(profile: DeviceProfile | DevicePolicy) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, profile)
        with pytest.raises(ValueError, match="set_cloud_recording_all_day"):
            await server.set_cloud_recording_all_day(SERIAL, True)
        # Ping barrier detects an accidental command before PINGRESP.
        await _send(device, "/unhandled", 1, "{}")

    _run(scenario)


def test_timeout_is_single_send_and_old_reply_cannot_satisfy_next_command() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, POLICY)
        for value in (0, 1, None, "true", 1.0):
            with pytest.raises(ValueError, match="boolean"):
                await server.set_cloud_recording_all_day(SERIAL, cast(bool, value))
        with pytest.raises(TimeoutError):
            await server.set_cloud_recording_all_day(SERIAL, True, timeout=0.04)
        old = await command(device, 1)
        await _send(device, "/1002/20289", old, '{"result":0}', 2, "V2.0.0")
        assert not server.state(SERIAL).cloud_recording
        task = asyncio.create_task(server.set_cloud_recording_all_day(SERIAL, False))
        seq = await command(device, 0)
        assert seq != old
        await _send(device, "/1002/20289", old, '{"result":0}', 2, "V2.0.0")
        assert not task.done()
        await _send(device, "/1002/20289", seq, '{"result":0}', 2, "v2.0.0")
        await task
        assert not server.state(SERIAL).cloud_recording

    _run(scenario)


def test_queue_timeout_and_replaced_connection_never_replay() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, POLICY)
        await _send(device, "/1002/10", 1, report(0, 0), 1, "V2.0.0")
        old_state = server.state(SERIAL)
        first = asyncio.create_task(server.set_cloud_recording_all_day(SERIAL, True))
        await command(device, 1)
        with pytest.raises(TimeoutError):
            await server.set_cloud_recording_all_day(SERIAL, False, timeout=0.03)
        queued = asyncio.create_task(server.set_cloud_recording_all_day(SERIAL, False))
        await asyncio.sleep(0)
        server.add_device(SERIAL, CODE, profile=POLICY)
        for task in (first, queued):
            with pytest.raises(DeviceNotConnected):
                await task
        assert not server.state(SERIAL).cloud_recording
        assert old_state.cloud_recording == {0: False, 1: False}
        await device.authenticate()
        assert await device.connect() == 0
        assert not server.state(SERIAL).cloud_recording
        await _send(device, "/1002/10", 2, report(1, 1), 1, "V2.0.0")
        assert server.state(SERIAL).cloud_recording == {0: True, 1: True}

    _run(scenario)


@pytest.mark.parametrize("version", ["v1.0.0", "v2.0.0", "V2.0.0"])
def test_report_only_pair_and_single_channel_no_inference(version: str) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, DevicePolicy(DeviceCategory.CAMERA))
        for seq, bits in enumerate([(1, 1), (0, 0), (1, 1), (0, 1)], 1):
            await _send(device, "/1002/10", seq, report(*bits), 1, version)
            assert server.state(SERIAL).cloud_recording == dict(enumerate(map(bool, bits)))
        single = json.loads(report(0, 1))
        single["Value"] = [{"channel": 1, "status": 0}]
        single.pop("SPV")
        await _send(device, "/1002/10", 8, json.dumps(single), 1, version)
        assert server.state(SERIAL).cloud_recording == {1: False}
        # A reconnect without re-registering also resets reports.
        await device.authenticate()
        assert await device.connect() == 0
        assert not server.state(SERIAL).cloud_recording

    _run(scenario)


@pytest.mark.parametrize(
    "body",
    [
        b"{}",
        b"[]",
        b'{"result":true}',
        b'{"result":"0"}',
        b'{"result":0.0}',
        b'{"result":0,"extra":1}',
        b'{"result":0,"result":0}',
        b'{"result":2147483648}',
        b'{"result":-2147483649}',
        b'{"result":0}\0\0',
        b'{"result":0}' + b" " * 4096,
        b"\xff",
        b'{"result":NaN}',
    ],
)
def test_malformed_ack(body: bytes) -> None:
    with pytest.raises(ValueError):
        cloud.parse_reply(body)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("BusiID", 3000.0),
        ("Flag", True),
        ("Flag", 0),
        ("Version", True),
        ("Version", -1),
        ("Version", 2**31),
        ("SPV", True),
        ("SPV", 3),
        ("Value", []),
        ("Value", [{}]),
        ("Value", [None]),
        ("Value", [{"channel": True, "status": 1}]),
        ("Value", [{"channel": 2, "status": 1}]),
        ("Value", [{"channel": 1, "status": True}]),
        ("Value", [{"channel": 1, "status": 2}]),
        ("Value", [{"channel": 1, "status": "0"}]),
        ("Value", [{"channel": 1, "status": 0, "unknown": 1}]),
        ("Value", [{"channel": 1, "status": 0}] * 2),
        ("Value", [{"channel": 1, "status": 0}] * 3),
        ("unknown", 1),
    ],
)
def test_malformed_reports(key: str, value: object) -> None:
    raw = json.loads(report(0, 1))
    raw[key] = value
    with pytest.raises(ValueError):
        cloud.parse_report(json.dumps(raw).encode())


def test_json_bounds_missing_fields_and_other_shadows() -> None:
    for body in (
        b"[]",
        b"\xff",
        b" " * 4097,
        report(1).encode() + b"\0\0",
        report(1).replace('"SPV": 2', '"SPV": 2, "SPV": 2').encode(),
        b"[" * 2000 + b"]" * 2000,
    ):
        with pytest.raises(ValueError):
            cloud.parse_report(body)
    for key in ("Version", "Flag", "Value"):
        raw = json.loads(report(1))
        del raw[key]
        with pytest.raises(ValueError):
            cloud.parse_report(json.dumps(raw).encode())
    assert cloud.parse_report(b'{"BusiID":2000,"Type":"AlarmSpan"}') is None
    assert cloud.parse_reply(b'{"result":0}\0') == (0, None)
    assert cloud.parse_report(report(0, 1).encode() + b"\0") == {0: False, 1: True}
