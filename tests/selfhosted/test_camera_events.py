"""Synthetic motion messages over an authenticated loopback DAS link."""

from __future__ import annotations

import asyncio
from datetime import datetime
import json
from typing import Any

import pytest

from pyezvizapi.selfhosted import (
    CameraEvent,
    DeviceCategory,
    DevicePolicy,
    DeviceProfile,
    SelfHostedServer,
    codec,
)

from ._camera import ANSWER, OP, _command, _connect, _send
from ._peer import SERIAL, FakePlug, _run

REQUEST = "/2000/4103"
REPORT = "/2000/4101"
REF = f"20261201093001-{SERIAL}-1-10002"
EARLY = {
    "devSerial": SERIAL,
    "channel": 1,
    "businessType": 1,
    "returnMode": 1,
    "picNum": 1,
    "eventType": "motiondetect",
}
ALARM = {
    "devSerial": SERIAL,
    "channel": 1,
    "channelType": 1,
    "status": 1,
    "alarmType": "motiondetect",
    "alarmId": REF,
    "timestamp": "2026-12-01T11:30:00",
    "capturePictures": [
        {"fileid": REF + "-2-1", "checksum": "private-checksum", "bucket": "private-storage"}
    ],
    "recordUrl": "private-url",
}
HINT = CameraEvent(SERIAL, 1, "motion", "upload_request")
EVENT = CameraEvent(SERIAL, 1, "motion", "alarm_report", datetime(2026, 12, 1, 11, 30), REF)


@pytest.mark.parametrize(
    "profile",
    [
        DeviceProfile.CAMERA,
        DeviceProfile.CAMERA_SWITCH_TRIAL,
        DeviceProfile.CAMERA_SETTINGS_TRIAL,
        DevicePolicy(DeviceCategory.CAMERA),
    ],
)
def test_passive_events(profile: DevicePolicy | DeviceProfile) -> None:
    seen: list[CameraEvent] = []

    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, profile)
        initial = server.state(SERIAL)
        updates.clear()
        # _send expects PINGRESP next: application replies would fail this check.
        await _send(device, REQUEST, 5, json.dumps(EARLY), 1)
        assert seen == [HINT] and seen[0].provisional
        await _send(device, REPORT, 6, json.dumps(ALARM), 1)
        assert seen == [HINT, EVENT] and not seen[1].provisional
        assert not updates and server.state(SERIAL) == initial
        assert SERIAL not in repr(seen) and "private" not in repr(seen)
        if isinstance(profile, DevicePolicy):
            with pytest.raises(ValueError, match="does not enable"):
                await server.get_motion_sensitivity(SERIAL, operation_code=OP)

    _run(scenario, on_event=seen.append)


@pytest.mark.parametrize("profile", [DeviceProfile.CS_T30, DevicePolicy(DeviceCategory.PLUG)])
def test_plugs_ignore_both_routes(profile: DevicePolicy | DeviceProfile) -> None:
    seen: list[CameraEvent] = []

    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device, profile)
        await _send(device, REQUEST, 5, json.dumps(EARLY), 1)
        await _send(device, REPORT, 6, json.dumps(ALARM), 1)

    _run(scenario, on_event=seen.append)
    assert not seen


def test_distinct_observations_not_timing() -> None:
    seen: list[CameraEvent] = []

    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        # Standalone report, same reference repeated with another sequence.
        await _send(device, REPORT, 7, json.dumps(ALARM), 1)
        await _send(device, REQUEST, 7, json.dumps(EARLY), 1)
        await _send(device, REPORT, 8, json.dumps(ALARM), 1)
        await _send(device, REQUEST, 7, json.dumps(EARLY), 1)
        assert seen == [EVENT, HINT]
        await _send(device, REQUEST, 8, json.dumps(EARLY), 1)
        await _send(device, REQUEST, 8, json.dumps(EARLY | {"channel": 2}), 1)
        assert seen == [EVENT, HINT, HINT, CameraEvent(SERIAL, 2, "motion", "upload_request")]
        # Same wall time but distinct ID.
        other = REF.replace("093001", "093002")
        await _send(device, REPORT, 8, json.dumps(ALARM | {"alarmId": other}), 1)
        assert seen[-1].alarm_ref == other
        await device.close()
        await device.authenticate()
        assert await device.connect() == codec.CONNACK_ACCEPTED
        await _send(device, REPORT, 7, json.dumps(ALARM), 1)
        assert seen[-1] == EVENT

    _run(scenario, on_event=seen.append)


def test_duplicate_window_is_bounded() -> None:
    seen: list[CameraEvent] = []

    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        for seq in range(1, 34):
            await _send(device, REQUEST, seq, json.dumps(EARLY), 1)
        await _send(device, REQUEST, 2, json.dumps(EARLY), 1)
        assert len(seen) == 33
        await _send(device, REQUEST, 1, json.dumps(EARLY), 1)
        assert len(seen) == 34

    _run(scenario, on_event=seen.append)


def test_event_does_not_answer_a_command() -> None:
    seen: list[CameraEvent] = []

    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        waiting = asyncio.create_task(server.get_motion_sensitivity(SERIAL, operation_code=OP))
        seq = await _command(device, "1100/18783")
        await _send(device, REPORT, seq, json.dumps(ALARM), 1)
        assert seen == [EVENT] and not waiting.done()
        await _send(device, "/1100/18784", seq, ANSWER)
        assert await waiting == 5

    _run(scenario, on_event=seen.append)


def test_bad_callback_does_not_log_payload_or_stop_das(caplog: pytest.LogCaptureFixture) -> None:
    seen: list[CameraEvent] = []

    def callback(event: CameraEvent) -> None:
        seen.append(event)
        raise RuntimeError("private-failure", event.alarm_ref)

    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        await _send(device, REPORT, 1, json.dumps(ALARM), 1)
        await _send(device, REQUEST, 2, json.dumps(EARLY), 1)

    _run(scenario, on_event=callback)
    assert seen == [EVENT, HINT] and "on_event callback failed" in caplog.text
    assert "private" not in caplog.text and REF not in caplog.text


@pytest.mark.parametrize(
    ("topic", "changes"),
    [
        (REQUEST, {"eventType": "other"}),
        (REQUEST, {"extra": 1}),
        (REQUEST, {"picNum": True}),
        (REQUEST, {"returnMode": 0}),
        (REQUEST, {"businessType": 1.0}),
        (REQUEST, {"devSerial": "TESTCAM02"}),
        (REPORT, {"devSerial": "TESTCAM02"}),
        (REPORT, {"channel": True}),
        (REPORT, {"channel": 2}),
        (REPORT, {"status": False}),
        (REPORT, {"channelType": True}),
        (REPORT, {"alarmType": "other"}),
        (REPORT, {"alarmType": 10002}),
        (REPORT, {"timestamp": "2026-02-31T11:30:00"}),
        (REPORT, {"timestamp": "now"}),
        (REPORT, {"alarmId": REF.replace(SERIAL, "TESTCAM02")}),
        (REPORT, {"alarmId": REF + "-2-1"}),
        (REPORT, {"alarmId": REF[:-1] + "3"}),
        (REPORT, {"alarmId": None}),
        (REPORT, {"alarmId": REF.replace("1201", "1301")}),
    ],
)
def test_event_requires_consistent_fields(topic: str, changes: dict[str, Any]) -> None:
    seen: list[CameraEvent] = []

    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        await _send(
            device, topic, 1, json.dumps((EARLY if topic == REQUEST else ALARM) | changes), 1
        )
        assert not seen

    _run(scenario, on_event=seen.append)


def test_unrelated_messages_and_malformed_inputs_are_not_events() -> None:
    seen: list[CameraEvent] = []

    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        data = json.dumps(ALARM)
        for route in (
            "/2000/4104",
            "/1100/4101",
            "/2000/04101",
            f"/{SERIAL}/2000/4101",
            REQUEST,
            "/2000/13333",
            "/1100/12336",
        ):
            await _send(device, route, 3, data, 1)
        for body in (
            "",
            "[]",
            "null",
            "[" * 1800 + "]" * 1800,
            " " * 4096 + data,
            '{"status":1,' + data[1:],
        ):
            await _send(device, REPORT, 3, body, 1)
        for role in (True, 2, "1", None):
            await _send(device, REPORT, 3, data, role)
        await _send(device, REPORT, 3, data, 1, "v2")
        await _send(device, REPORT, True, data, 1)
        assert not seen
        await _send(device, REPORT, 3, data, 1)
        assert seen == [EVENT]

    _run(scenario, on_event=seen.append)


def test_link_notifications_include_direct_replacement() -> None:
    links: list[tuple[str, bool]] = []
    events: list[CameraEvent] = []

    def changed(serial: str, connected: bool) -> None:
        links.append((serial, connected))
        raise RuntimeError("private message")

    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        await _connect(server, device)
        await _send(device, REQUEST, 5, json.dumps(EARLY), 1)
        replacement = FakePlug(device.lbs_port)
        try:
            replacement.auth_i_0102 = True
            await replacement.authenticate()
            assert await replacement.connect() == codec.CONNACK_ACCEPTED
            await _send(replacement, REQUEST, 5, json.dumps(EARLY), 1)
            await device.close()
            assert links == [(SERIAL, True), (SERIAL, True)]
            assert events == [HINT, HINT]
            server.remove_device(SERIAL)
        finally:
            await replacement.close()

    _run(scenario, on_event=events.append, on_connection=changed)
    assert links == [(SERIAL, True), (SERIAL, True), (SERIAL, False)]
