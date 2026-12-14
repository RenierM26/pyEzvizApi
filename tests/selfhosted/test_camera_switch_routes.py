"""Synthetic camera exchanges for explicit camera settings switch routes."""

from __future__ import annotations

import asyncio

import pytest

from pyezvizapi.selfhosted import (
    DeviceCommandError,
    DeviceNotConnected,
    DeviceProfile,
    SelfHostedServer,
    codec,
)

from .test_camera_reads import _switches
from .test_camera_settings import ACK, ANSWER, OP, _command, _send, _switch_command
from .test_selfhosted_server import CODE, SERIAL, FakePlug, _read, _run

PROFILE = DeviceProfile.CAMERA_SETTINGS_TRIAL
REJECT = "<Response><Result>-3</Result></Response>"
# Synthetic routes exercise the protocol, not a list of writable capabilities.
ROUTES = {1: 1100, 303: 2000, 702: 3100, 29: 3200, 25: 3600, 15: 3999}


async def _link(device: FakePlug) -> None:
    device.auth_i_0102 = True
    await device.authenticate()
    assert await device.connect() == codec.CONNACK_ACCEPTED


@pytest.mark.parametrize(("kind", "domain"), ROUTES.items())
@pytest.mark.parametrize("report_first", [True, False])
def test_switch_result_matches_only_configured_domain(
    kind: int, domain: int, report_first: bool
) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        routes = {kind: domain}
        server.add_device(SERIAL, CODE, profile=PROFILE, switch_routes=routes)
        routes.clear()
        await _link(device)
        assert device.reader and device.session_key
        updates.clear()
        for enabled in (False, True):
            before = server.state(SERIAL)
            task = asyncio.create_task(server.set_switch(SERIAL, kind, enabled))
            first, payload = await _read(device.reader)
            request = codec.decode_publish(first, payload, device.session_key)
            assert request.topic == f"/{SERIAL}/1001/18699"
            assert request.metadata["CmdVer"] == "1.7"
            expected = (
                '<?xml version="1.0" encoding="utf-8" ?><Request>'
                f"<DevSerial>{SERIAL}</DevSerial><Authorization></Authorization>"
                f'<Switch Channel="0" Enable="{int(enabled)}" Type="{kind}"/></Request>'
            )
            assert request.body == expected.encode()
            seq = request.sequence
            assert seq is not None
            topic = f"/{domain}/18700"
            for other in {*ROUTES.values(), 3300} - {domain}:
                await _send(device, f"/{other}/18700", seq, REJECT)
            await _send(device, f"/other{topic}", seq, REJECT)
            await _send(device, topic, seq + 1, REJECT)
            # A legacy no-role result is not enough for a pinned route.
            assert device.writer
            device.writer.write(codec.encode_publish(topic, device.session_key, seq, REJECT))
            await _send(device, topic, seq, REJECT, role=1)
            await _send(device, topic, seq, REJECT, role=True)
            await _send(device, topic, seq, "<Response/>")
            await _send(device, "/2000/13332", seq, REJECT)
            assert not task.done() and not updates
            report = _switches((kind, int(enabled)), special=domain == 3999)
            if report_first:
                await _send(device, f"/{domain}/12355", seq, report, 1)
                assert not task.done()
            await _send(device, topic, seq, ACK)
            await task
            if not report_first:
                assert server.state(SERIAL).switches_by_domain == before.switches_by_domain
                assert not updates
            await _send(device, f"/{domain}/12355", seq + 1, report, 1)
            await _send(device, f"/{domain}/12355", seq + 2, report, 1)
            state = server.state(SERIAL)
            assert state.switches_by_domain == {(domain, kind): enabled}
            assert state.switches == ({kind: enabled} if domain == 1100 else {})
            assert updates == [SERIAL]
            updates.clear()

    _run(scenario)


def test_constructor_routes_are_device_scoped_and_copied() -> None:
    routes = {SERIAL: {702: 3100}}
    server = SelfHostedServer(
        {SERIAL: CODE, "OTHER": CODE},
        das_address="127.0.0.1",
        profiles={SERIAL: PROFILE, "OTHER": PROFILE},
        switch_routes=routes,
    )
    routes[SERIAL][303] = 2000

    async def scenario() -> None:
        with pytest.raises(DeviceNotConnected):
            await server.set_switch(SERIAL, 702, True)
        for serial, kind in ((SERIAL, 303), ("OTHER", 702)):
            with pytest.raises(ValueError):
                await server.set_switch(serial, kind, True)
        server.add_device(SERIAL, CODE, profile=PROFILE)
        with pytest.raises(ValueError):
            await server.set_switch(SERIAL, 702, True)

    asyncio.run(scenario())


def test_bad_routes_fail_before_replacing_a_device() -> None:
    server = SelfHostedServer({SERIAL: CODE}, das_address="127.0.0.1")
    with pytest.raises(ValueError):
        SelfHostedServer({}, das_address="127.0.0.1", switch_routes={SERIAL: ROUTES})
    for profile in (DeviceProfile.CS_T30, DeviceProfile.CAMERA, DeviceProfile.CAMERA_SWITCH_TRIAL):
        with pytest.raises(ValueError):
            server.add_device(SERIAL, CODE, profile=profile, switch_routes=ROUTES)
    invalid: tuple[dict[int, int], ...] = (
        {0: 1100},
        {-1: 1100},
        {True: 1100},
        {10_000_000_000: 1100},
        {702: 3300},
        {702: False},
        {3: 3100},
    )
    for routes in invalid:
        with pytest.raises(ValueError):
            server.add_device(SERIAL, CODE, profile=PROFILE, switch_routes=routes)
    with pytest.raises(ValueError):
        server.add_device(SERIAL, CODE, profile=PROFILE, switch_routes={702: 3100.0})  # type: ignore[dict-item]
    with pytest.raises(ValueError):
        server.add_device(SERIAL, CODE, profile=PROFILE, switch_routes=[(702, 3100)])  # type: ignore[arg-type]
    assert server.subserials == [SERIAL]


def test_configured_switch_is_not_a_settings_reply_or_an_implicit_write() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        server.add_device(SERIAL, CODE, profile=PROFILE, switch_routes={702: 3100})
        await _link(device)
        updates.clear()
        await _send(device, "/2000/12355", 1, _switches((303, 1)), 1)
        with pytest.raises(ValueError):
            await server.set_switch(SERIAL, 303, False)
        with pytest.raises(ValueError):
            await server.set_switch(SERIAL, 702, 1)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            await server.set_switch(SERIAL, 702.0, True)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            server.add_device(SERIAL, CODE, profile=PROFILE, switch_routes={702: 3300})
        query = asyncio.create_task(server.get_motion_sensitivity(SERIAL, operation_code=OP))
        seq = await _command(device, "1100/18783")
        await _send(device, "/3100/18700", seq, ACK)
        assert not query.done()
        await _send(device, "/1100/18784", seq, ANSWER)
        assert await query == 5
        switch = asyncio.create_task(server.set_switch(SERIAL, 702, False))
        seq = await _switch_command(device)
        await _send(device, "/3100/18700", seq, REJECT)
        with pytest.raises(DeviceCommandError) as exc:
            await switch
        assert exc.value.result == -3
        led = asyncio.create_task(server.set_switch(SERIAL, 3, True))
        seq = await _switch_command(device)
        await _send(device, "/3100/18700", seq, REJECT)
        await _send(device, "/1100/18700", seq, ACK)
        await led
        assert updates == [SERIAL]
        assert server.state(SERIAL).switches_by_domain == {(2000, 303): True}

    _run(scenario)


def test_timed_out_write_is_not_repeated_or_used_as_state() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        server.add_device(SERIAL, CODE, profile=PROFILE, switch_routes={702: 3100})
        await _link(device)
        updates.clear()
        first = asyncio.create_task(server.set_switch(SERIAL, 702, True, timeout=0.05))
        old_seq = await _switch_command(device)
        with pytest.raises(TimeoutError):
            await first
        # The PING barrier would encounter any automatic retry.
        await _send(device, "/3100/18700", old_seq, ACK)
        second = asyncio.create_task(server.set_switch(SERIAL, 702, False))
        seq = await _switch_command(device)
        await _send(device, "/3100/18700", old_seq, ACK)
        assert not second.done()
        await _send(device, "/3100/18700", seq, ACK)
        await second
        assert not server.state(SERIAL).switches_by_domain and not updates

    _run(scenario)


def test_queued_switch_must_not_move_to_a_new_link() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        server.add_device(SERIAL, CODE, profile=PROFILE, switch_routes={702: 3100, 29: 3200})
        await _link(device)
        first = asyncio.create_task(server.set_switch(SERIAL, 702, False))
        old_seq = await _switch_command(device)
        queued = asyncio.create_task(server.set_switch(SERIAL, 29, True))
        replacement = FakePlug(device.lbs_port)
        try:
            await _link(replacement)
            for task in (first, queued):
                with pytest.raises(DeviceNotConnected):
                    await task
            current = asyncio.create_task(server.set_switch(SERIAL, 29, False))
            seq = await _switch_command(replacement)
            assert seq != old_seq
            await _send(replacement, "/3200/18700", old_seq, ACK)
            await _send(replacement, "/3100/18700", seq, ACK)
            assert not current.done()
            await _send(replacement, "/3200/18700", seq, ACK)
            await current
            assert not server.state(SERIAL).switches_by_domain
        finally:
            await replacement.close()

    _run(scenario)
