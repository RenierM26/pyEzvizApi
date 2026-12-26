"""Recording enable is an explicit per-camera operation on each proven link."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import json
import sys

import pytest

from pyezvizapi.selfhosted import (
    DeviceCapability as Cap,
    DeviceCategory,
    DevicePolicy,
    NativeRecordingHub,
    NativeRecordingServer,
    codec,
)

from . import _native_peer as wire
from ._camera import _send
from ._ecdh_peer import authenticate, connect
from ._peer import SERIAL, FakePlug, _read
from .test_native_hub import (
    SECOND,
    cameras as cameras,  # noqa: PLC0414
    contexts as contexts,  # noqa: PLC0414
    first,
    hub_for,
    running,
)
from .test_native_hub_example import (
    example,
    media_support as media_support,  # noqa: PLC0414
    multi as multi,  # noqa: PLC0414
    settings as settings,  # noqa: PLC0414
)

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")
ENABLE = DevicePolicy(
    DeviceCategory.CAMERA, {Cap.RECEIVE_NATIVE_RECORDINGS, Cap.SET_CLOUD_RECORDING_ALL_DAY}
)


def opted_in(camera):
    return replace(camera, policy=ENABLE, enable_all_day_on_connect=True)


@pytest.mark.parametrize("value", [1, 0, "true", None, True])
def test_enable_requires_boolean_and_matching_grant(cameras, value):
    with pytest.raises(ValueError):
        replace(cameras[0], enable_all_day_on_connect=value)
    if value is not True:
        with pytest.raises(ValueError):
            replace(cameras[0], policy=ENABLE, enable_all_day_on_connect=value)


async def reply(peer, seq, result=0):
    await _send(peer, "/1002/20289", seq, json.dumps({"result": result}), 2, "V2.0.0")


async def wait_status(hub, status, serial=SERIAL):
    while hub.recording_enable_status(serial) != status:
        await asyncio.sleep(0.001)


def test_enable_is_per_proven_link_not_per_request_or_key(cameras, contexts):
    changes: list[tuple[str, str | None]] = []
    hub: NativeRecordingHub = hub_for(
        contexts[1],
        [opted_in(cameras[0]), cameras[1]],
        on_update=lambda serial: changes.append((serial, hub.recording_enable_status(serial))),
    )

    async def run():
        assert hub.recording_enable_status(SERIAL) is None
        async with running(hub) as (a, b):
            seq = await wire.recording_command(a, 1)
            assert hub.recording_enable_status(SERIAL) == "pending"
            assert hub.recording_enable_status(SECOND) is None
            await reply(b, seq)
            assert hub.recording_enable_status(SERIAL) == "pending"
            await reply(a, seq)
            await wait_status(hub, "acknowledged")
            assert hub.recording_observation(SERIAL, max_age=30).reported_enabled is None
            await _send(a, "/1002/10", 92, wire.cloud_report(0, 0), 1, "V2.0.0")
            assert hub.recording_observation(SERIAL, max_age=30).reported_enabled is False
            # LBS renewal without an accepted DAS link cannot initiate a write.
            new = FakePlug(hub.lbs_port)
            await authenticate(new)
            await wire.barrier(a)
            assert hub.recording_enable_status(SERIAL) == "acknowledged"
            assert await connect(new) == 0
            try:
                new_seq = await wire.recording_command(new, 1)
                assert new_seq != seq
                await reply(new, seq)
                assert hub.recording_enable_status(SERIAL) == "pending"
                await reply(new, new_seq, 1)
                await wait_status(hub, "rejected")
                await wire.barrier(new)
                await wire.barrier(b)
            finally:
                await new.close()
            await wait_status(hub, None)
            fresh = await first(hub)
            try:
                await reply(fresh, await wire.recording_command(fresh, 1))
                await wait_status(hub, "acknowledged")
                await wire.barrier(fresh)
            finally:
                await fresh.close()
        assert hub.recording_enable_status(SERIAL) is None
        assert changes.count((SERIAL, "rejected")) == 1
        assert all(status is None for serial, status in changes if serial == SECOND)

    asyncio.run(run())


def test_both_enable_independently_even_when_replaced_or_stopped_pending(cameras, contexts):
    hub = hub_for(contexts[1], [opted_in(c) for c in cameras])

    async def run():
        async with running(hub) as (a, b):
            seq = await wire.recording_command(a, 1)
            tag, payload = await _read(b.reader)
            req = codec.decode_publish(tag, payload, b.session_key)
            assert req.topic == f"/{SECOND}/1002/20288"
            assert json.loads(req.body)["Data"]["Cloud"][0]["status"] == 1
            await reply(b, req.sequence)
            await wait_status(hub, "acknowledged", SECOND)
            assert hub.recording_enable_status(SERIAL) == "pending"
            new = await first(hub)
            try:
                assert await wire.recording_command(new, 1) != seq
                assert hub.recording_enable_status(SERIAL) == "pending"
                await wire.barrier(b)
                assert hub.recording_enable_status(SECOND) == "acknowledged"
                await asyncio.wait_for(hub.stop(), 2)
                assert not await new.reader.read(1)
            finally:
                await new.close()
        assert all(hub.recording_enable_status(c.subserial) is None for c in cameras)

    asyncio.run(run())


@pytest.mark.parametrize(
    ("error", "status"), [(TimeoutError, "timeout"), (ConnectionError, "failed")]
)
def test_error_is_bounded_to_this_link(cameras, contexts, monkeypatch, error, status):
    calls: list[str] = []

    async def fail(self, serial, enabled):
        assert enabled is True
        calls.append(serial)
        raise error("private detail")

    monkeypatch.setattr(NativeRecordingServer, "set_cloud_recording_all_day", fail)
    hub = hub_for(contexts[1], [opted_in(cameras[0]), cameras[1]])

    async def run():
        async with running(hub) as (a, b):
            await wait_status(hub, status)
            await wire.barrier(a)
            await wire.barrier(b)
            assert hub.recording_available(SERIAL)
            assert calls == [SERIAL]

    asyncio.run(run())


@pytest.mark.parametrize("value", ["1", "0", '"true"', '["true"]'])
def test_example_rejects_non_boolean_permission(multi, value):
    multi.write_text(multi.read_text() + f"enable_all_day_on_connect = {value}\n")
    with pytest.raises(ValueError):
        example.read_config(multi)


def test_example_rejects_global_permission(multi):
    multi.write_text("enable_all_day_on_connect = true\n" + multi.read_text())
    with pytest.raises(ValueError):
        example.read_config(multi)


def test_example_enable_is_per_row_and_check_does_not_start(
    multi, media_support, monkeypatch, capsys
):
    multi.write_text(multi.read_text() + "enable_all_day_on_connect = true\n")
    selected: list[str] = []

    class DryRun:
        def __init__(self, cameras, **opts):
            self.status = "pending"
            self.updated = opts["on_update"]
            for c in cameras:
                assert c.enable_all_day_on_connect == (
                    Cap.SET_CLOUD_RECORDING_ALL_DAY in c.policy.capabilities
                )
                if c.enable_all_day_on_connect:
                    selected.append(c.subserial)

        def recording_enable_status(self, serial):
            assert serial == SECOND
            return self.status

        async def start(self):
            pytest.fail("Unexpected start")

    monkeypatch.setattr(example, "NativeRecordingHub", DryRun)
    data = example.read_config(multi)
    asyncio.run(example.serve(data, enable=False, check=True))
    assert selected == [SECOND]
    text = capsys.readouterr().out
    assert "REPLACE" in text and "no listeners" in text and SECOND not in text
    hub = example.make_hub(data, error=lambda *_: None)
    hub.updated(SERIAL)
    hub.updated(SECOND)
    hub.status = "acknowledged"
    hub.updated(SECOND)
    hub.updated(SECOND)
    text = capsys.readouterr().out
    assert text.count("Camera 2: all-day enable acknowledged") == 1 and "Camera 1" not in text
    assert SERIAL not in text and SECOND not in text


def test_fast_renewal_after_ack_and_on_still_resends_enable(cameras, contexts):
    hub = hub_for(contexts[1], [opted_in(cameras[0]), cameras[1]])

    async def run():
        async with running(hub) as (a, b):
            seq = await wire.recording_command(a, 1)
            await reply(a, seq)
            await wait_status(hub, "acknowledged")
            await _send(a, "/1002/10", 91, wire.cloud_report(1, 1), 1, "V2.0.0")
            assert hub.recording_observation(SERIAL, max_age=30).reported_enabled is True
            refreshed = FakePlug(hub.lbs_port)
            refreshed.device_id, refreshed.master = a.device_id, a.master
            await refreshed.authenticate()
            assert refreshed.lbs_log == ["refresh"]
            await wire.barrier(a)
            assert await connect(refreshed) == 0
            try:
                new = await wire.recording_command(refreshed, 1)
                assert new != seq and hub.recording_enable_status(SERIAL) == "pending"
                await reply(refreshed, new)
                await wait_status(hub, "acknowledged")
                assert hub.recording_observation(SERIAL, max_age=30).reported_enabled is None
                await wire.barrier(refreshed)
                await wire.barrier(b)
            finally:
                await refreshed.close()

    asyncio.run(run())


def test_replacement_starts_a_fresh_delay_without_sending_on_old_link(cameras, contexts):
    hub = hub_for(contexts[1], [opted_in(cameras[0]), cameras[1]])

    async def run():
        async with running(hub) as (old, other):
            # The first login is still settling. Heartbeats must work during the wait.
            assert hub.recording_enable_status(SERIAL) == "pending"
            await wire.barrier(old)
            loop = asyncio.get_running_loop()
            start = loop.time()
            new = await first(hub)
            try:
                assert not await old.reader.read()
                await wire.barrier(new)
                await wire.barrier(other)
                seq = await wire.recording_command(new, 1)
                assert loop.time() - start >= 2
                await reply(new, seq)
                await wait_status(hub, "acknowledged")
                await wire.barrier(new)
            finally:
                await new.close()

    asyncio.run(run())


def test_each_camera_gets_its_own_reply_window_after_delay(cameras, contexts, monkeypatch):
    sent: dict[str, float] = {}
    send = NativeRecordingServer.set_cloud_recording_all_day

    async def short_first_timeout(self, serial, enabled):
        sent[serial] = asyncio.get_running_loop().time()
        # Shorten only A's reply deadline. B must still accept a later reply.
        if serial == SERIAL:
            await send(self, serial, enabled, timeout=0.1)
        else:
            await send(self, serial, enabled)

    monkeypatch.setattr(NativeRecordingServer, "set_cloud_recording_all_day", short_first_timeout)
    hub = hub_for(contexts[1], [opted_in(c) for c in cameras])

    async def run():
        start = asyncio.get_running_loop().time()
        async with running(hub) as (a, b):
            await wire.recording_command(a, 1)
            tag, payload = await _read(b.reader)
            req = codec.decode_publish(tag, payload, b.session_key)
            assert req.topic == f"/{SECOND}/1002/20288"
            assert min(sent.values()) - start >= 2
            await wait_status(hub, "timeout")
            assert hub.recording_enable_status(SECOND) == "pending"
            await reply(b, req.sequence)
            await wait_status(hub, "acknowledged", SECOND)
            assert hub.recording_enable_status(SERIAL) == "timeout"
            await wire.barrier(a)
            await wire.barrier(b)

    asyncio.run(run())
