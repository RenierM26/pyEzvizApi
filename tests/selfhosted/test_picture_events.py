"""C1C provisional observations, synthetic identity/payloads and loopback only."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from pyezvizapi.selfhosted import (
    AlarmPicture,
    CameraEvent,
    DeviceCategory,
    DevicePolicy,
    DeviceProfile,
    codec,
)

from ._camera import ANSWER, OP, PICTURE_DATA, PICTURE_REQUEST, _command, _connect, _send
from ._peer import SERIAL, FakePlug, _run
from .test_alarm_pictures import _camera, _request
from .test_camera_events import EARLY, HINT, REQUEST

PICTURE_HINT = CameraEvent(SERIAL, 1, "motion", "picture_request")


@pytest.mark.parametrize(
    "profile",
    [
        DeviceProfile.CAMERA,
        DeviceProfile.CAMERA_SWITCH_TRIAL,
        DeviceProfile.CAMERA_SETTINGS_TRIAL,
        DevicePolicy(DeviceCategory.CAMERA),
    ],
)
def test_passive_picture_motion(profile) -> None:
    seen: list[CameraEvent] = []

    async def scenario(server, camera, updates):
        await _connect(server, camera, profile)
        before = server.state(SERIAL)
        updates.clear()
        # _send requires PINGRESP next: no application reply is allowed.
        await _send(camera, PICTURE_REQUEST, 7, json.dumps(PICTURE_DATA), 1)
        assert seen == [PICTURE_HINT] and seen[0].provisional
        assert seen[0].timestamp is seen[0].alarm_ref is seen[0].message_id is None
        assert not updates and server.state(SERIAL) == before
        assert not server.state(SERIAL).cloud_recording
        assert SERIAL not in repr(seen) and "cloudEnable" not in repr(seen)

    _run(scenario, on_event=seen.append)


@pytest.mark.parametrize("cloud", [0, 1, 2, 5, -1, 2**40])
def test_cloud_flag_is_an_opaque_integer_not_recording_state(cloud: int) -> None:
    seen: list[CameraEvent] = []

    async def scenario(server, camera, updates):
        await _connect(server, camera)
        await _send(
            camera, PICTURE_REQUEST, 7, json.dumps(PICTURE_DATA | {"cloudEnable": cloud}), 1
        )
        assert seen == [PICTURE_HINT]
        assert not server.state(SERIAL).cloud_recording

    _run(scenario, on_event=seen.append)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("devSerial", "OTHER0001"),
        ("devSerial", None),
        ("channel", 0),
        ("channel", 2),
        ("channel", True),
        ("channel", 1.0),
        ("channel", "1"),
        ("alarmType", "tamperdetect"),
        ("alarmType", "Motiondetect"),
        ("alarmType", 1),
        ("alarmEnable", 0),
        ("alarmEnable", True),
        ("alarmEnable", 1.0),
        ("alarmEnable", "1"),
        ("cloudEnable", True),
        ("cloudEnable", 5.0),
        ("cloudEnable", "5"),
        ("cloudEnable", None),
        ("cloudEnable", float("nan")),
        ("cloudEnable", float("inf")),
        ("unexpected", "private-value"),
    ],
)
def test_reject_wrong_or_unobserved_fields(field: str, value: Any) -> None:
    seen: list[CameraEvent] = []

    async def scenario(server, camera, updates):
        await _connect(server, camera)
        await _send(camera, PICTURE_REQUEST, 7, json.dumps(PICTURE_DATA | {field: value}), 1)

    _run(scenario, on_event=seen.append)
    assert not seen


@pytest.mark.parametrize("field", list(PICTURE_DATA))
def test_all_five_fields_are_required(field: str) -> None:
    seen: list[CameraEvent] = []

    async def scenario(server, camera, updates):
        await _connect(server, camera)
        await _send(
            camera,
            PICTURE_REQUEST,
            7,
            json.dumps({k: v for k, v in PICTURE_DATA.items() if k != field}),
            1,
        )

    _run(scenario, on_event=seen.append)
    assert not seen


def test_envelope_topic_and_body_must_all_match() -> None:
    seen: list[CameraEvent] = []

    async def scenario(server, camera, updates):
        await _connect(server, camera)
        body = json.dumps(PICTURE_DATA)
        for topic in (
            "/3000/20747",
            "/2000/020747",
            "/2000/20747/",
            f"/{SERIAL}/2000/20747",
            "/2000/20748",
            REQUEST,
        ):
            await _send(camera, topic, 7, body, 1)
        for raw in (
            "",
            "[]",
            "null",
            "{" * 2000,
            "[" * 1800 + "]" * 1800,
            " " * 4096 + body,
            body + "\0",
            body + "\0\0",
            '{"channel":2,' + body[1:],
        ):
            await _send(camera, PICTURE_REQUEST, 7, raw, 1)
        for role in (True, "1", 2, None):
            await _send(camera, PICTURE_REQUEST, 7, body, role)
        await _send(camera, PICTURE_REQUEST, 7, body, 1, "V2.0.0")
        bad_sequences: tuple[Any, ...] = (True, None, "7", 7.0)
        for sequence in bad_sequences:
            await _send(camera, PICTURE_REQUEST, sequence, body, 1)
        assert not seen
        await _send(camera, PICTURE_REQUEST, 7, body, 1)
        assert seen == [PICTURE_HINT]

    _run(scenario, on_event=seen.append)


@pytest.mark.parametrize("profile", [DeviceProfile.CS_T30, DevicePolicy(DeviceCategory.PLUG)])
def test_plugs_never_emit_picture_motion(profile) -> None:
    seen: list[CameraEvent] = []

    async def scenario(server, camera, updates):
        await _connect(server, camera, profile)
        await _send(camera, PICTURE_REQUEST, 7, json.dumps(PICTURE_DATA), 1)

    _run(scenario, on_event=seen.append)
    assert not seen


def test_sequences_are_scoped_to_each_source_and_connection() -> None:
    seen: list[CameraEvent] = []

    async def scenario(server, camera, updates):
        await _connect(server, camera)
        for seq in (7, 7, 8):
            await _send(camera, PICTURE_REQUEST, seq, json.dumps(PICTURE_DATA), 1)
        await _send(camera, PICTURE_REQUEST, 8, json.dumps(PICTURE_DATA | {"cloudEnable": 9}), 1)
        await _send(camera, REQUEST, 8, json.dumps(EARLY), 1)
        assert seen == [PICTURE_HINT, PICTURE_HINT, HINT]
        replacement = FakePlug(camera.lbs_port)
        try:
            replacement.auth_i_0102 = True
            await replacement.authenticate()
            assert await replacement.connect() == codec.CONNACK_ACCEPTED
            await _send(replacement, PICTURE_REQUEST, 8, json.dumps(PICTURE_DATA), 1)
            await camera.close()
            assert seen == [PICTURE_HINT, PICTURE_HINT, HINT, PICTURE_HINT]
        finally:
            await replacement.close()

    _run(scenario, on_event=seen.append)


def test_event_is_not_a_command_reply() -> None:
    seen: list[CameraEvent] = []

    async def scenario(server, camera, updates):
        await _connect(server, camera)
        task = asyncio.create_task(server.get_motion_sensitivity(SERIAL, operation_code=OP))
        seq = await _command(camera, "1100/18783")
        await _send(camera, PICTURE_REQUEST, seq, json.dumps(PICTURE_DATA), 1)
        assert seen == [PICTURE_HINT] and not task.done()
        await _send(camera, "/1100/18784", seq, ANSWER)
        assert await task == 5

    _run(scenario, on_event=seen.append)


@pytest.mark.parametrize("observe", [False, True])
@pytest.mark.parametrize("pending", [True, False])
def test_picture_motion_never_offers_or_replaces_a_picture_upload(
    pending: bool, observe: bool
) -> None:
    seen: list[CameraEvent] = []
    photos: list[AlarmPicture] = []

    async def scenario():
        async with _camera(photos.append, on_event=seen.append if observe else None) as (
            server,
            camera,
            _port,
        ):
            if pending:
                await _request(camera)
            session = server._sessions[SERIAL]  # noqa: SLF001 - assert no ticket is created or replaced
            connection = session.connection
            assert connection is not None
            before = connection.upload, session.last_picture_id
            await _send(camera, PICTURE_REQUEST, 17, json.dumps(PICTURE_DATA), 1)
            assert seen == (([HINT] if pending else []) + [PICTURE_HINT] if observe else [])
            assert session.connection is connection
            assert (connection.upload, session.last_picture_id) == before
            assert not photos
            if not pending:
                # The existing 4103-to-4104 path must still work.
                await _request(camera)
                assert connection.upload is not None

    asyncio.run(scenario())
