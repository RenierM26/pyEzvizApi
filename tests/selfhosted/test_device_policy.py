"""Offline checks for explicit device categories and command grants."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import cast

import pytest

from pyezvizapi.constants import SoundMode
from pyezvizapi.selfhosted import (
    SWITCH_RELAY,
    SWITCH_STATUS_LED,
    DeviceCapability as Cap,
    DeviceCategory,
    DeviceNotConnected,
    DevicePolicy,
    DeviceProfile,
    MotionDetectionArea,
    SelfHostedServer,
    codec,
)

from ._camera import ACK, ANSWER, OP, _command, _connect, _send, _status, _switches
from ._peer import CODE, SERIAL, FakePlug, _read, _run

CAMERA = DeviceCategory.CAMERA
PLUG = DeviceCategory.PLUG
GRID = MotionDetectionArea(22, 18, frozenset({(0, 0)}))
WATERMARK = 702


def test_categories_are_separate_from_command_permissions() -> None:
    assert DeviceProfile.CS_T30.category is PLUG
    assert DeviceProfile.CAMERA.category is CAMERA
    assert DeviceProfile.CAMERA_SETTINGS_TRIAL.category is CAMERA
    assert DeviceProfile.CAMERA_SWITCH_TRIAL.category is CAMERA
    assert not DevicePolicy(CAMERA).capabilities
    source = {Cap.GET_MOTION_SENSITIVITY}
    policy = DevicePolicy(CAMERA, source)
    source.add(Cap.SET_MOTION_SENSITIVITY)
    assert policy.capabilities == frozenset({Cap.GET_MOTION_SENSITIVITY})
    assert isinstance(policy.capabilities, frozenset)


def test_invalid_policy_is_not_coerced_to_a_profile() -> None:
    with pytest.raises(ValueError, match="DeviceCategory"):
        DevicePolicy(cast(DeviceCategory, "camera"))
    with pytest.raises(ValueError, match="set of DeviceCapability"):
        DevicePolicy(CAMERA, "status_led")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Unsupported capability"):
        DevicePolicy(CAMERA, {cast(Cap, "status_led")})
    with pytest.raises(ValueError, match="DeviceProfile or DevicePolicy"):
        SelfHostedServer(
            {SERIAL: CODE},
            das_address="127.0.0.1",
            profiles={SERIAL: cast(DeviceProfile, "camera")},
        )


@pytest.mark.parametrize("capability", [cap for cap in Cap if cap is not Cap.STATUS_LED])
def test_cross_category_grants_are_invalid(capability: Cap) -> None:
    wrong = CAMERA if capability is Cap.RELAY else PLUG
    with pytest.raises(ValueError, match="Unsupported capability"):
        DevicePolicy(wrong, {capability})


# Valid inputs reach the disconnected-session check only when explicitly granted.
_ACTIONS: dict[Cap, Callable[[SelfHostedServer], Awaitable[object]]] = {
    Cap.GET_MOTION_SENSITIVITY: lambda s: s.get_motion_sensitivity(SERIAL, operation_code=OP),
    Cap.SET_MOTION_SENSITIVITY: lambda s: s.set_motion_sensitivity(SERIAL, 4, operation_code=OP),
    Cap.GET_MOTION_DETECTION_AREA: lambda s: s.get_motion_detection_area(SERIAL, operation_code=OP),
    Cap.SET_MOTION_DETECTION_AREA: lambda s: s.set_motion_detection_area(
        SERIAL, GRID, operation_code=OP
    ),
    Cap.SET_WIDE_DYNAMIC_RANGE: lambda s: s.set_wide_dynamic_range(
        SERIAL, True, operation_code=OP, blc_disabled=True
    ),
    Cap.SET_IMAGE_PARAMETERS: lambda s: s.set_image_parameters(
        SERIAL, brightness=50, contrast=50, saturation=50, sharpness=50, operation_code=OP
    ),
    Cap.SET_DAY_NIGHT_SENSITIVITY: lambda s: s.set_day_night_sensitivity(
        SERIAL, 2, operation_code=OP
    ),
    Cap.SET_ALARM_TONE: lambda s: s.set_alarm_tone(SERIAL, SoundMode.SOFT, operation_code=OP),
    Cap.STATUS_LED: lambda s: s.set_switch(SERIAL, SWITCH_STATUS_LED, True),
    Cap.SET_CLOUD_RECORDING_ALL_DAY: lambda s: s.set_cloud_recording_all_day(SERIAL, True),
}


@pytest.mark.parametrize("grant", [None, *_ACTIONS])
def test_each_camera_command_requires_its_own_grant(grant: Cap | None) -> None:
    async def main() -> None:
        policy = DevicePolicy(CAMERA, {grant} if grant else set())
        server = SelfHostedServer(
            {SERIAL: CODE}, das_address="127.0.0.1", profiles={SERIAL: policy}
        )
        for capability, action in _ACTIONS.items():
            if grant is capability:
                with pytest.raises(DeviceNotConnected):
                    await action(server)
            else:
                with pytest.raises(ValueError, match=capability.value):
                    await action(server)

    asyncio.run(main())


def test_report_only_camera_cannot_issue_commands_or_learn_routes() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, DevicePolicy(CAMERA))
        updates.clear()
        await _send(device, "/3100/12355", 1, _switches((WATERMARK, 1)), 1)
        await _send(device, "/3100/12382", 2, _status("display_mode", '{"mode":1}'), 1)
        state = server.state(SERIAL)
        assert state.switches_by_domain[3100, WATERMARK] is True
        assert state.reported_settings[3100, "display_mode"] == {"mode": 1}
        for action in _ACTIONS.values():
            with pytest.raises(ValueError, match="policy"):
                await action(server)
        with pytest.raises(ValueError, match="explicit route"):
            await server.set_switch(SERIAL, WATERMARK, False)
        # A ping barrier also catches any unexpected outgoing command.
        await _send(device, "/3100/12355", 3, _switches((WATERMARK, 1)), 1)
        assert updates == [SERIAL, SERIAL]

    _run(scenario)


def test_getter_only_session_survives_invalid_replacement() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        policy = DevicePolicy(CAMERA, {Cap.GET_MOTION_SENSITIVITY})
        await _connect(server, device, policy)
        updates.clear()
        with pytest.raises(ValueError, match="configured_switches"):
            server.add_device(SERIAL, CODE, profile=policy, switch_routes={WATERMARK: 3100})
        with pytest.raises(ValueError, match="set_motion_sensitivity"):
            await server.set_motion_sensitivity(SERIAL, 4, operation_code=OP)
        task = asyncio.create_task(server.get_motion_sensitivity(SERIAL, operation_code=OP))
        seq = await _command(device, "1100/18783")
        await _send(device, "/1100/18784", seq, ANSWER)
        assert await task == 5
        assert server.state(SERIAL).motion_sensitivity is None
        assert not updates

    _run(scenario)


def test_camera_switches_need_both_permission_and_exact_route() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, _updates: list[str]) -> None:
        policy = DevicePolicy(CAMERA, {Cap.CONFIGURED_SWITCHES})
        with pytest.raises(ValueError, match="status_led"):
            server.add_device(SERIAL, CODE, profile=policy, switch_routes={SWITCH_STATUS_LED: 1100})
        routes = {WATERMARK: 3100}
        server.add_device(SERIAL, CODE, profile=policy, switch_routes=routes)
        routes[SWITCH_RELAY] = 1100
        device.auth_i_0102 = True
        await device.authenticate()
        assert await device.connect() == codec.CONNACK_ACCEPTED
        with pytest.raises(ValueError, match="status_led"):
            await server.set_switch(SERIAL, SWITCH_STATUS_LED, True)
        with pytest.raises(ValueError, match="explicit route"):
            await server.set_switch(SERIAL, SWITCH_RELAY, True)
        task = asyncio.create_task(server.set_switch(SERIAL, WATERMARK, False))
        assert device.reader and device.session_key
        first, payload = await _read(device.reader)
        request = codec.decode_publish(first, payload, device.session_key)
        assert request.topic == f"/{SERIAL}/1001/18699"
        assert request.sequence is not None
        await _send(device, "/1100/18700", request.sequence, ACK)
        assert not task.done()
        await _send(device, "/3100/18700", request.sequence, ACK)
        await task
        assert not server.state(SERIAL).switches_by_domain

    _run(scenario)


def test_relay_only_plug_uses_the_existing_plug_exchange() -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        server.add_device(SERIAL, CODE, profile=DevicePolicy(PLUG, {Cap.RELAY}))
        await plug.authenticate()
        assert await plug.connect() == codec.CONNACK_ACCEPTED
        await plug.subscribe()
        plug.run()
        with pytest.raises(ValueError, match="status_led"):
            await server.set_switch(SERIAL, SWITCH_STATUS_LED, True)
        assert not plug.relay
        await server.set_switch(SERIAL, SWITCH_RELAY, True)
        assert plug.relay

    _run(scenario)


def test_mixed_devices_do_not_share_commands() -> None:
    async def main() -> None:
        server = SelfHostedServer(
            {SERIAL: CODE, "OTHER": CODE},
            das_address="127.0.0.1",
            profiles={
                SERIAL: DevicePolicy(PLUG, {Cap.RELAY}),
                "OTHER": DevicePolicy(CAMERA, {Cap.STATUS_LED}),
            },
        )
        with pytest.raises(DeviceNotConnected):
            await server.set_switch(SERIAL, SWITCH_RELAY, True)
        with pytest.raises(ValueError, match="status_led"):
            await server.set_switch(SERIAL, SWITCH_STATUS_LED, True)
        with pytest.raises(ValueError, match="Unknown plug"):
            await server.set_switch(SERIAL, WATERMARK, True)
        with pytest.raises(ValueError, match="boolean"):
            await server.set_switch(SERIAL, SWITCH_RELAY, 1)  # type: ignore[arg-type]
        with pytest.raises(DeviceNotConnected):
            await server.set_switch("OTHER", SWITCH_STATUS_LED, True)
        with pytest.raises(ValueError, match="explicit route"):
            await server.set_switch("OTHER", SWITCH_RELAY, True)
        server.add_device(SERIAL, CODE, profile=DevicePolicy(PLUG))
        with pytest.raises(ValueError, match="relay"):
            await server.set_switch(SERIAL, SWITCH_RELAY, True)

    asyncio.run(main())
