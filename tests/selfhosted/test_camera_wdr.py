"""Offline WDR commands against the synthetic camera peer."""

from __future__ import annotations

import asyncio
import json
from typing import cast

import pytest

from pyezvizapi.selfhosted import (
    DeviceCommandError,
    DeviceProfile,
    SelfHostedServer,
    codec,
)

from .test_camera_reads import _status, _switches
from .test_camera_settings import ACK, ANSWER, OP, _command, _connect, _send
from .test_selfhosted_server import SERIAL, FakePlug, _run

ON = '<Type>inverse_mode</Type><Value>{"mode":0,"enable":1,"position":0}</Value>'
OFF = '<Type>inverse_mode</Type><Value>{"mode":0,"enable":0,"position":0}</Value>'
REPLY = "/3100/18830"


def _mode(enabled: int, *, mode: int = 0, position: int = 0) -> str:
    return _status(
        "inverse_mode", json.dumps({"enable": enabled, "mode": mode, "position": position})
    )


async def _baseline(device: FakePlug) -> None:
    await _send(device, "/3100/12355", 1, _switches((604, 0)), 1)
    await _send(device, "/3100/12382", 2, _mode(0), 1)


async def _write(server: SelfHostedServer, enabled: bool, *, timeout: float = 2) -> None:
    await server.set_wide_dynamic_range(
        SERIAL, enabled, operation_code=OP, blc_disabled=True, timeout=timeout
    )


def test_wdr_uses_separate_command_result_and_reports() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        await _baseline(device)
        before = server.state(SERIAL)
        updates.clear()
        with pytest.raises(ValueError):
            await server.set_switch(SERIAL, 604, True)
        task = asyncio.create_task(_write(server, True))
        seq = await _command(device, "1001/18829", ON)
        for topic in ("/1001/18830", "/3100/18700", "/1100/18782", "/other/3100/18830"):
            await _send(device, topic, seq, ACK)
        await _send(device, REPLY, seq + 1, ACK)
        await _send(device, REPLY, seq, ACK, 1)
        await _send(device, REPLY, seq, ANSWER)
        assert not task.done()
        await _send(device, REPLY, seq, ACK)
        await task
        assert server.state(SERIAL).reported_settings == before.reported_settings
        assert server.state(SERIAL).switches_by_domain == before.switches_by_domain
        assert not updates

        # An acknowledgment alone, or just one new report, is insufficient.
        with pytest.raises(ValueError, match="reports"):
            await _write(server, False)
        await _send(device, "/3100/12355", 3, _switches((604, 1)), 1)
        with pytest.raises(ValueError, match="reports"):
            await _write(server, False)
        await _send(device, "/3100/12382", 4, _mode(1), 1)
        assert server.state(SERIAL).switches_by_domain[3100, 604] is True
        assert len(updates) == 2

        # Both reports may also precede the result. Neither completes the command.
        task = asyncio.create_task(_write(server, False))
        seq = await _command(device, "1001/18829", OFF)
        await _send(device, "/3100/12382", 5, _mode(0), 1)
        await _send(device, "/3100/12355", 6, _switches((604, 0)), 1)
        assert not task.done()
        assert server.state(SERIAL).reported_settings == before.reported_settings
        assert server.state(SERIAL).switches_by_domain == before.switches_by_domain
        await _send(device, REPLY, seq, ACK)
        await task
        assert len(updates) == 4

    _run(scenario)


def test_wdr_requires_agreeing_neutral_reports_on_this_link() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        with pytest.raises(ValueError, match="reports"):
            await _write(server, True)
        await _send(device, "/2000/12355", 1, _switches((604, 0)), 1)
        await _send(device, "/3100/12382", 2, _mode(0), 1)
        with pytest.raises(ValueError, match="reports"):
            await _write(server, True)
        await _send(device, "/3100/12355", 3, _switches((604, 0)), 1)
        for bad in (_mode(0, mode=1), _mode(0, position=1), _mode(2), _mode(1)):
            await _send(device, "/3100/12382", 4, bad, 1)
            with pytest.raises(ValueError, match="reports"):
                await _write(server, True)
        await _baseline(device)
        with pytest.raises(ValueError, match="boolean"):
            await _write(server, cast(bool, 1))
        for flag in (False, cast(bool, 1)):
            with pytest.raises(ValueError, match="backlight"):
                await server.set_wide_dynamic_range(
                    SERIAL, True, operation_code=OP, blc_disabled=flag
                )
        with pytest.raises(ValueError, match="operation code"):
            await server.set_wide_dynamic_range(SERIAL, True, operation_code="", blc_disabled=True)

        replacement = FakePlug(device.lbs_port)
        try:
            replacement.auth_i_0102 = True
            await replacement.authenticate()
            assert await replacement.connect() == codec.CONNACK_ACCEPTED
            with pytest.raises(ValueError, match="reports"):
                await _write(server, True)
        finally:
            await replacement.close()

    _run(scenario)


@pytest.mark.parametrize(
    ("topic", "body"),
    [
        ("/3100/12355", _switches((604, 2))),
        ("/3100/12355", _switches((604, 1), (604, 0))),
        ("/3100/12355", _switches()),
        ("/3100/12382", _status("inverse_mode", '{"mode":0,"enable":0}')),
    ],
)
def test_bad_picture_report_blocks_writes_but_preserves_snapshot(topic: str, body: str) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        await _baseline(device)
        before = server.state(SERIAL)
        updates.clear()
        await _send(device, topic, 3, body, 1)
        with pytest.raises(ValueError, match="reports"):
            await _write(server, True)
        assert server.state(SERIAL).reported_settings == before.reported_settings
        assert server.state(SERIAL).switches_by_domain == before.switches_by_domain
        assert not updates

    _run(scenario)


def test_wdr_rechecks_reports_after_queue_and_consumes_them_on_timeout() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        await _baseline(device)
        read = asyncio.create_task(server.get_motion_sensitivity(SERIAL, operation_code=OP))
        seq = await _command(device, "1100/18783")
        queued = asyncio.create_task(_write(server, True))
        await asyncio.sleep(0)
        await _send(device, "/3100/12382", 3, _mode(0, mode=1), 1)
        await _send(device, "/1100/18784", seq, ANSWER)
        assert await read == 5
        with pytest.raises(ValueError, match="reports"):
            await queued

        await _baseline(device)
        updates.clear()
        with pytest.raises(TimeoutError):
            await _write(server, True, timeout=0.05)
        stale = await _command(device, "1001/18829", ON)
        await _send(device, "/3100/12382", 4, _mode(0), 1)
        await _send(device, "/3100/12355", 5, _switches((702, 1)), 1)
        with pytest.raises(ValueError, match="reports"):
            await _write(server, True)
        # Repeated observations refresh eligibility without duplicate notifications.
        await _send(device, "/3100/12355", 6, _switches((604, 0)), 1)
        assert updates == [SERIAL]
        task = asyncio.create_task(_write(server, True))
        seq = await _command(device, "1001/18829", ON)
        await _send(device, REPLY, stale, ACK)
        assert not task.done()
        await _send(device, REPLY, seq, ACK.replace(">0<", ">-7<"))
        with pytest.raises(DeviceCommandError) as exc:
            await task
        assert exc.value.result == -7
        with pytest.raises(ValueError, match="reports"):
            await _write(server, True)

    _run(scenario)


@pytest.mark.parametrize(
    "profile", [DeviceProfile.CS_T30, DeviceProfile.CAMERA, DeviceProfile.CAMERA_SWITCH_TRIAL]
)
def test_wdr_requires_settings_profile(profile: DeviceProfile) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, profile)
        with pytest.raises(ValueError, match="settings trial"):
            await _write(server, True)

    _run(scenario)
