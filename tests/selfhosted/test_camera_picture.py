"""Camera picture settings: synthetic peers only, not vendor sessions."""

from __future__ import annotations

import asyncio
import json
from typing import cast

import pytest

from pyezvizapi.selfhosted import (
    DeviceCapability,
    DeviceCategory,
    DeviceCommandError,
    DevicePolicy,
    DeviceProfile,
    SelfHostedServer,
    _settings,
    codec,
)

from ._camera import ACK, ANSWER, OP, _command, _connect, _send, _status
from ._peer import SERIAL, FakePlug, _run

ROUTE = "1001/18829"
RESULT = "/3100/18830"
STATUS = "/3100/12382"
IMAGE = "image_para"
ICR = "device_ICR_DSS"
# Distinct saturation and sharpness catch accidental native-order swaps.
LEVELS = {"brightness": 10, "contrast": 20, "sharpness": 30, "saturation": 40}
AUTO = {"mode": 0, "sensitivity": 2, "autoTimeBegin": "06:15", "autoTimeEnd": "18:30"}
IMAGE_FIELDS = '<Type>image_para</Type><Value>{"brightness":10,"contrast":21,"saturation":40,"sharpness":30}</Value>'
ICR_FIELDS = '<Type>device_ICR_DSS</Type><Value>{"mode": 0, "sensitivity": 3}</Value>'


async def _report(device: FakePlug, key: str, values: object) -> None:
    await _send(device, STATUS, 99, _status(key, json.dumps(values)), 1)


async def _image(server: SelfHostedServer, *, timeout: float = 2) -> None:
    await server.set_image_parameters(
        SERIAL,
        brightness=10,
        contrast=21,
        saturation=40,
        sharpness=30,
        operation_code=OP,
        timeout=timeout,
    )


async def _automatic(server: SelfHostedServer) -> None:
    await server.set_day_night_sensitivity(SERIAL, 3, operation_code=OP, timeout=2)


def test_shared_picture_route_does_not_grant_other_controls() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, _updates: list[str]) -> None:
        policy = DevicePolicy(DeviceCategory.CAMERA, {DeviceCapability.SET_IMAGE_PARAMETERS})
        await _connect(server, device, policy)
        with pytest.raises(ValueError, match="fresh"):
            await _image(server)
        await _report(device, IMAGE, LEVELS)
        await _report(device, ICR, AUTO)
        with pytest.raises(ValueError, match="set_day_night_sensitivity"):
            await _automatic(server)
        with pytest.raises(ValueError, match="set_wide_dynamic_range"):
            await server.set_wide_dynamic_range(SERIAL, True, operation_code=OP, blc_disabled=True)

        task = asyncio.create_task(_image(server))
        seq = await _command(device, ROUTE, IMAGE_FIELDS)
        await _send(device, RESULT, seq, ACK)
        await task
        assert server.state(SERIAL).reported_settings[3100, IMAGE] == LEVELS
        with pytest.raises(ValueError, match="fresh"):
            await _image(server)

    _run(scenario)


def test_picture_results_are_scoped_to_command_and_reports_to_selector() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        await _report(device, IMAGE, LEVELS)
        await _report(device, ICR, AUTO)
        updates.clear()
        task = asyncio.create_task(_image(server))
        seq = await _command(device, ROUTE, IMAGE_FIELDS)
        await _send(device, "/1001/18830", seq, ACK)
        await _send(device, RESULT, seq, ACK, 1)
        await _send(device, RESULT, seq, ANSWER)
        assert not task.done()
        await _send(device, RESULT, seq, ACK)
        await task
        assert not updates
        assert server.state(SERIAL).reported_settings[3100, IMAGE] == LEVELS
        with pytest.raises(ValueError, match="reports"):
            await _image(server)
        # The image write did not consume the day/night observation.
        task = asyncio.create_task(_automatic(server))
        other = await _command(device, ROUTE, ICR_FIELDS)
        await _send(device, RESULT, seq, ACK)
        await _report(device, IMAGE, {**LEVELS, "contrast": 21})
        await _report(device, ICR, {**AUTO, "sensitivity": 3})
        assert not task.done()
        assert updates == [SERIAL, SERIAL]
        await _send(device, RESULT, other, ACK)
        await task
        snapshot = server.state(SERIAL)
        assert snapshot.reported_settings[3100, ICR] == {**AUTO, "sensitivity": 3}
        assert snapshot.reported_settings[3100, IMAGE] == {**LEVELS, "contrast": 21}
        # A report received before the reply still counts for the next write.
        task = asyncio.create_task(server.set_day_night_sensitivity(SERIAL, 2, operation_code=OP))
        seq = await _command(device, ROUTE, ICR_FIELDS.replace(": 3", ": 2"))
        await _send(device, RESULT, seq, ACK.replace(">0<", ">-7<"))
        with pytest.raises(DeviceCommandError):
            await task
        with pytest.raises(ValueError, match="reports"):
            await _automatic(server)

    _run(scenario)


@pytest.mark.parametrize("bad", [True, False, -1, 101, 1.0, "50", None])
def test_image_checks_every_level(bad: object) -> None:
    for name in LEVELS:
        with pytest.raises(ValueError, match="image levels"):
            _settings.image_request(OP, **{**LEVELS, name: cast(int, bad)})


@pytest.mark.parametrize("bad", [True, False, 0, 4, 1.0, "2", None])
def test_day_night_requires_known_integer_level(bad: object) -> None:
    with pytest.raises(ValueError, match="sensitivity"):
        _settings.day_night_request(OP, cast(int, bad))


def test_wire_ranges_and_operation_code() -> None:
    request = _settings.image_request(OP, brightness=0, contrast=100, saturation=100, sharpness=0)
    assert '{"brightness":0,"contrast":100,"saturation":100,"sharpness":0}' in request
    assert '{"mode": 0, "sensitivity": 1}' in _settings.day_night_request(OP, 1)
    with pytest.raises(ValueError, match="operation code"):
        _settings.image_request("", **LEVELS)
    with pytest.raises(ValueError, match="operation code"):
        _settings.day_night_request("", 2)


def test_picture_preconditions_reject_unknown_manual_and_stale_reports() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        with pytest.raises(ValueError, match="reports"):
            await _image(server)
        await _report(device, IMAGE, {**LEVELS, "brightness": 101})
        with pytest.raises(ValueError, match="image levels"):
            await _image(server)
        with pytest.raises(ValueError, match="reports"):
            await _automatic(server)
        for mode in (1, 2, 3, 4):
            await _report(device, ICR, {**AUTO, "mode": mode})
            with pytest.raises(ValueError, match="automatic mode"):
                await _automatic(server)
        await _report(device, ICR, {**AUTO, "sensitivity": 0})
        with pytest.raises(ValueError, match="known level"):
            await _automatic(server)
        for name, normal, write in ((IMAGE, LEVELS, _image), (ICR, AUTO, _automatic)):
            await _report(device, name, normal)
            await _report(device, name, {})
            with pytest.raises(ValueError, match="reports"):
                await write(server)
        await _report(device, IMAGE, LEVELS)
        await _report(device, ICR, AUTO)
        replacement = FakePlug(device.lbs_port)
        try:
            replacement.auth_i_0102 = True
            await replacement.authenticate()
            assert await replacement.connect() == codec.CONNACK_ACCEPTED
            for write in (_image, _automatic):
                with pytest.raises(ValueError, match="reports"):
                    await write(server)
        finally:
            await replacement.close()

    _run(scenario)


def test_queued_picture_change_does_not_overwrite_newer_report() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        await _report(device, IMAGE, LEVELS)
        await _report(device, ICR, AUTO)
        task = asyncio.create_task(_automatic(server))
        seq = await _command(device, ROUTE, ICR_FIELDS)
        queued = asyncio.create_task(_image(server))
        await asyncio.sleep(0)
        await _report(device, IMAGE, {**LEVELS, "brightness": 15})
        await _send(device, RESULT, seq, ACK)
        await task
        with pytest.raises(ValueError, match="reports"):
            await queued
        await _report(device, IMAGE, LEVELS)
        with pytest.raises(TimeoutError):
            await _image(server, timeout=0.05)
        stale = await _command(device, ROUTE, IMAGE_FIELDS)
        await _send(device, RESULT, stale, ACK)
        with pytest.raises(ValueError, match="reports"):
            await _image(server)
        updates.clear()
        await _report(device, IMAGE, LEVELS)
        assert not updates
        task = asyncio.create_task(_image(server))
        seq = await _command(device, ROUTE, IMAGE_FIELDS)
        await _send(device, RESULT, seq, ACK)
        await task

    _run(scenario)


@pytest.mark.parametrize(
    "profile", [DeviceProfile.CS_T30, DeviceProfile.CAMERA, DeviceProfile.CAMERA_SWITCH_TRIAL]
)
def test_picture_writes_require_settings_trial(profile: DeviceProfile) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, profile)
        for write in (_image, _automatic):
            with pytest.raises(ValueError, match="settings trial"):
                await write(server)

    _run(scenario)
