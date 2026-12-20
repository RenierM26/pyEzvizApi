"""Local recording observations never poll, infer a setting or authorize an upload."""

from __future__ import annotations

import asyncio
import sys
from typing import Any

import pytest

from pyezvizapi.selfhosted import (
    DeviceCapability,
    DeviceCategory,
    DevicePolicy,
    SelfHostedServer,
    _cloud_recording as cloud,
    _native_upload as native,
)
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414

from . import _native_peer as wire
from ._camera import _connect, _send
from ._ecdh_peer import authenticate, connect
from ._peer import CODE, SERIAL, FakePlug, _run

READ = DevicePolicy(DeviceCategory.CAMERA)
WRITE = DevicePolicy(DeviceCategory.CAMERA, {DeviceCapability.SET_CLOUD_RECORDING_ALL_DAY})


@pytest.fixture
def now(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    current = [200.0]
    monkeypatch.setattr(cloud, "monotonic", lambda: current[0])
    return current


@pytest.mark.parametrize(
    "channel,limit",
    [
        (2, 1),
        (-1, 1),
        (True, 1),
        (1.0, 1),
        (1, False),
        (1, 0),
        (1, -1),
        (1, float("inf")),
        (1, float("nan")),
        (1, "30"),
    ],
)
def test_invalid_observation(channel: Any, limit: Any) -> None:
    server = SelfHostedServer({SERIAL: CODE}, das_address="127.0.0.1", profiles={SERIAL: READ})
    with pytest.raises(ValueError):
        server.recording_observation(SERIAL, channel=channel, max_age=limit)


def test_observation_is_passive_and_link_local(now: list[float]) -> None:
    async def scenario(server: SelfHostedServer, camera: FakePlug, updates: list[str]) -> None:
        def read(channel: int = 1):
            return server.recording_observation(SERIAL, channel=channel, max_age=5)

        server.add_device(SERIAL, CODE, profile=READ)
        assert not read().connected and read().reported_enabled is None
        await _connect(server, camera, READ)
        assert read().connected and read().reported_enabled is None
        updates.clear()
        body = wire.cloud_report(1, 0)
        await _send(camera, "/1002/10", 11, body, 1)
        first = read()
        assert first.reported_enabled is False and first.report_age_seconds == 0
        assert read(0).reported_enabled is True
        now[0] += 4
        await _send(camera, "/1002/10", 11, body, 1)
        await _send(camera, "/1002/10", 12, wire.cloud_report(0, 1), 2)
        await _send(camera, "/1002/10", 13, "{}", 1)
        await _send(camera, "/1002/10", 14, body, 1, "v9")
        await _send(camera, "/1002/20289", 15, '{"result":0}', 2, "V2.0.0")
        await _send(camera, "/3000/20755", 16, '{"channel":1}', 1)
        assert read().report_age_seconds == 4
        now[0] += 1
        assert read().reported_enabled is None and read().report_age_seconds is None
        assert server.state(SERIAL).cloud_recording[1] is False
        await _send(camera, "/1002/10", 17, body, 1)
        assert read().reported_enabled is False and read().report_age_seconds == 0
        assert updates == [SERIAL]
        await _send(camera, "/1002/10", 18, wire.cloud_report(1), 1)
        assert read().reported_enabled is None and read(0).reported_enabled is True
        await _send(camera, "/1002/10", 11, body, 1)
        assert read().reported_enabled is None
        await _send(camera, "/1002/10", 19, wire.cloud_report(0, 1), 1)
        assert read().reported_enabled is True
        await camera.authenticate()
        assert await camera.connect() == 0
        await wire.barrier(camera)
        assert read().connected and read().reported_enabled is None
        assert first.reported_enabled is False
        await _send(camera, "/1002/10", 19, wire.cloud_report(0, 1), 1)
        assert read().reported_enabled is True
        server.add_device(SERIAL, CODE, profile=READ)
        assert not read().connected and read().reported_enabled is None

    _run(scenario)


@pytest.mark.parametrize("timing", ["ack_only", "before_ack", "after_ack", "timeout"])
def test_write_fences_old_values_but_not_a_new_report(timing: str) -> None:
    async def scenario(server: SelfHostedServer, camera: FakePlug, updates: list[str]) -> None:
        await _connect(server, camera, WRITE)

        def value():
            return server.recording_observation(SERIAL, max_age=60).reported_enabled

        await _send(camera, "/1002/10", 1, wire.cloud_report(0, 0), 1)
        assert value() is False
        with pytest.raises(ValueError):
            await server.set_cloud_recording_all_day(SERIAL, 1)  # type: ignore[arg-type]
        assert value() is False
        task = asyncio.create_task(
            server.set_cloud_recording_all_day(
                SERIAL, True, timeout=0.25 if timing == "timeout" else 3
            )
        )
        seq = await wire.recording_command(camera, 1)
        assert value() is None
        await _send(camera, "/1002/10", 1, wire.cloud_report(0, 0), 1)
        assert value() is None
        if timing == "timeout":
            with pytest.raises(TimeoutError):
                await task
            assert value() is None
            return
        if timing == "before_ack":
            await _send(camera, "/1002/10", 2, wire.cloud_report(0, 1), 1)
        await _send(camera, "/1002/20289", seq, '{"result":0}', 2, "V2.0.0")
        await task
        if timing == "after_ack":
            assert value() is None
            await _send(camera, "/1002/10", 2, wire.cloud_report(0, 1), 1)
        assert value() is (None if timing == "ack_only" else True)

    _run(scenario)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux native receiver")
def test_only_matched_native_receipt_is_activity(tmp_path, contexts, now):
    client, tls = contexts
    tmp_path.chmod(0o700)

    async def run():
        server = wire.server_for(tls)
        camera = await wire.camera_for(server)

        def read(channel=1):
            return server.recording_observation(SERIAL, channel=channel, max_age=6)

        try:
            server.open_native_recording(tmp_path)
            reply, bucket = await wire.offer(
                server, camera, requestMode=0, feature=0, storageMode=1, sliceNum=10
            )
            assert read().confirmed_part_age_seconds is None
            window = server._window  # noqa: SLF001 - synthetic camera needs the negotiated segment
            meta = wire.metadata(window, bucket, storagemode=1)
            ticket = reply["uploadVideoUrlInfos"][0]["fields"]["ticket"]
            result = await wire.post(server, client, wire.http(wire.form(ticket, meta)))
            assert result.startswith(b"HTTP/1.1 200 ")
            await wire.send(camera, native.REPORT, wire.report(meta, requestMode=1), sequence=2)
            await wire.barrier(camera)
            assert read().confirmed_part_age_seconds is None
            valid = wire.report(meta, requestMode=0)
            await wire.send(camera, native.REPORT, valid, sequence=3)
            await wire.barrier(camera)
            assert read().reported_enabled is None and read().confirmed_part_age_seconds == 0
            assert read(0).confirmed_part_age_seconds is None
            now[0] += 4
            await wire.send(camera, native.REPORT, valid, sequence=4)
            await _send(camera, "/1002/10", 5, wire.cloud_report(1, 0), 1)
            assert read().reported_enabled is False and read().confirmed_part_age_seconds == 4
            await server.finish_native_recording()
            assert read().confirmed_part_age_seconds == 4
            now[0] += 2
            assert read().confirmed_part_age_seconds is None and read().report_age_seconds == 2
            assert server.recording_observation(SERIAL, max_age=60).confirmed_part_age_seconds == 6
            await authenticate(camera)
            assert await connect(camera) == 0
            await wire.barrier(camera)
            fresh = server.recording_observation(SERIAL, max_age=60)
            assert (
                fresh.connected
                and fresh.confirmed_part_age_seconds is None
                and fresh.reported_enabled is None
            )
        finally:
            await camera.close()
            await server.stop()
        assert not read().connected

    asyncio.run(asyncio.wait_for(run(), 10))


def test_queue_timeout_does_not_invalidate_a_report() -> None:
    async def scenario(server: SelfHostedServer, camera: FakePlug, updates: list[str]) -> None:
        await _connect(server, camera, WRITE)
        first = asyncio.create_task(server.set_cloud_recording_all_day(SERIAL, True))
        seq = await wire.recording_command(camera, 1)
        # Transitional camera state can still reflect the old value.
        await _send(camera, "/1002/10", 4, wire.cloud_report(0, 0), 1)
        assert server.recording_observation(SERIAL, max_age=60).reported_enabled is False
        with pytest.raises(TimeoutError):
            await server.set_cloud_recording_all_day(SERIAL, False, timeout=0.03)
        assert server.recording_observation(SERIAL, max_age=60).reported_enabled is False
        await _send(camera, "/1002/10", 5, wire.cloud_report(1, 1), 1)
        await _send(camera, "/1002/20289", seq, '{"result":0}', 2, "V2.0.0")
        await first
        assert server.recording_observation(SERIAL, max_age=60).reported_enabled is True

    _run(scenario)


def test_read_is_not_a_capability_grant() -> None:
    async def scenario(server: SelfHostedServer, camera: FakePlug, updates: list[str]) -> None:
        with pytest.raises(KeyError):
            server.recording_observation("unregistered", max_age=30)
        with pytest.raises(ValueError, match="camera"):
            server.recording_observation(SERIAL, max_age=30)
        await _connect(server, camera, READ)
        await _send(camera, "/1002/10", 2, wire.cloud_report(1, 1), 1)
        assert server.recording_observation(SERIAL, max_age=30).reported_enabled is True
        with pytest.raises(ValueError, match="set_cloud_recording"):
            await server.set_cloud_recording_all_day(SERIAL, False)
        await wire.barrier(camera)
        assert server.recording_observation(SERIAL, max_age=30).reported_enabled is True
        await server.stop()
        assert not server.recording_observation(SERIAL, max_age=30).connected
        assert server.recording_observation(SERIAL, max_age=30).reported_enabled is None

    _run(scenario)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux native receiver")
def test_a_write_fences_activity_and_reports_on_both_channels(tmp_path, contexts):
    client, tls = contexts
    tmp_path.chmod(0o700)

    async def run():
        policy = DevicePolicy(
            DeviceCategory.CAMERA,
            {
                DeviceCapability.RECEIVE_NATIVE_RECORDINGS,
                DeviceCapability.SET_CLOUD_RECORDING_ALL_DAY,
            },
        )
        server = wire.server_for(tls, policy=policy)
        peer = await wire.camera_for(server)
        try:
            server.open_native_recording(tmp_path)
            reply, bucket = await wire.offer(server, peer)
            meta = wire.metadata(server._window, bucket)  # noqa: SLF001 - use negotiated segment
            body = wire.form(reply["uploadVideoUrlInfos"][0]["fields"]["ticket"], meta)
            result = await wire.post(server, client, wire.http(body))
            assert result.startswith(b"HTTP/1.1 200 ")
            await wire.send(peer, native.REPORT, wire.report(meta), sequence=2)
            await _send(peer, "/1002/10", 3, wire.cloud_report(1, 1), 1)
            before = server.recording_observation(SERIAL, max_age=60)
            assert before.reported_enabled and before.confirmed_part_age_seconds is not None
            task = asyncio.create_task(server.set_cloud_recording_all_day(SERIAL, False))
            seq = await wire.recording_command(peer, 0)
            await _send(peer, "/1002/20289", seq, '{"result":0}', 2, "V2.0.0")
            await task
            for channel in (0, 1):
                current = server.recording_observation(SERIAL, channel=channel, max_age=60)
                assert current.connected and current.reported_enabled is None
                assert current.confirmed_part_age_seconds is None
            assert server.native_upload_status().confirmed_parts == 1
            assert server.state(SERIAL).cloud_recording == {0: True, 1: True}
        finally:
            await peer.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 10))


@pytest.mark.parametrize("retry", [False, True])
def test_delayed_report_retry_compares_its_own_sequence(now: list[float], retry: bool) -> None:
    evidence = cloud.RecordingEvidence()
    evidence.report(11, {1: True})
    evidence.report(12, {1: False})
    now[0] += 2
    evidence.report(11, {1: retry})
    observation = evidence.snapshot(1, 5)
    if retry:
        # A genuine delayed retry must not invalidate or refresh the later report.
        assert observation.reported_enabled is False and observation.report_age_seconds == 2
    else:
        # This conflicts with sequence 11, despite matching sequence 12.
        assert observation.reported_enabled is None and observation.report_age_seconds is None
    evidence.report(13, {1: True})
    assert evidence.snapshot(1, 5).reported_enabled is True


def test_report_history_evicts_oldest_without_promoting_a_retry(now: list[float]) -> None:
    evidence = cloud.RecordingEvidence()
    for sequence in range(32):
        evidence.report(sequence, {1: False})
    now[0] += 1
    evidence.report(0, {1: False})
    assert evidence.snapshot(1, 5).report_age_seconds == 1
    evidence.report(32, {1: False})
    evidence.invalidate()
    evidence.report(1, {1: False})
    assert evidence.snapshot(1, 5).reported_enabled is None
    evidence.report(0, {1: True})
    assert evidence.snapshot(1, 5).reported_enabled is True
