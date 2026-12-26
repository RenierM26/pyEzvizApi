"""Full H80x person metadata, using synthetic grants and generated JPEGs only."""

# ruff: noqa: SLF001 -- binding controls exercise the private parser.
from __future__ import annotations

import asyncio
import json
import ssl

import pytest

from pyezvizapi.selfhosted import AlarmPicture, CameraEvent, _pictures
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414

from . import test_h80x_person_pictures as person
from ._camera import _send
from .test_camera_events import REPORT
from .test_h80x_person_events import PERSON_UPLOAD


def extra(reference):
    """Only the observed neutral full-profile fields; recordUrl is not fetched."""
    return {
        "customFlags": 0,
        "customInfo": "",
        "customType": "",
        "describe": "SmartHumanDet",
        "location": "",
        "recordState": 0,
        "recordUrl": reference + "-2-1",
        "relationId": "",
    }


def full(reference):
    return {**person.metadata(reference), **extra(reference)}


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_full_person_profile_requires_valid_jpeg_and_current_das_report(contexts, version):
    client, tls = contexts
    client.minimum_version = client.maximum_version = version
    tls.minimum_version = tls.maximum_version = version
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with person.camera(tls, events, pictures, frozenset({"person"})) as (_, peer, port):
            token, reference, file_id = await person.offer(peer)
            # A full report before the HTTP body is not picture delivery.
            receipt = person.report(reference, file_id, **extra(reference))
            await _send(peer, REPORT, 40, json.dumps(receipt), 1)
            assert not pictures
            response = await person.post(
                port, client, token, reference, file_id, **extra(reference)
            )
            assert response.startswith(b"HTTP/1.1 200 ")
            assert not pictures
            # Wrong file, wrong full-profile reference and wrong neutral fields
            # must not consume a valid pending image.
            changes: tuple[dict[str, object], ...] = (
                {"capturePictures": []},
                {"recordUrl": "foreign-2-1"},
                {"describe": "motiondetect"},
                {"customFlags": False},
            )
            for change in changes:
                await _send(peer, REPORT, 41, json.dumps({**receipt, **change}), 1)
                assert not pictures
            await _send(peer, REPORT, 42, json.dumps(receipt), 1)
            assert len(pictures) == 1
            assert pictures[0].jpeg == person.photo.JPEG
            assert pictures[0].event == events[-1]
            assert pictures[0].event.event_type == "person"
            assert not pictures[0].event.provisional
            await _send(peer, REPORT, 43, json.dumps(receipt), 1)
            assert len(pictures) == 1

    asyncio.run(run())


@pytest.mark.parametrize(
    "change",
    [
        {"customFlags": False},
        {"customFlags": 1},
        {"customFlags": "0"},
        {"customInfo": "{}"},
        {"customType": "person"},
        {"describe": "motiondetect"},
        {"describe": None},
        {"location": "remote"},
        {"recordState": False},
        {"recordState": 1},
        {"recordUrl": "https://invalid.example/picture"},
        {"recordUrl": "foreign-2-1"},
        {"recordUrl": None},
        {"relationId": "related"},
        {"unknown": 0},
        {"capturePictures": []},
        {"devSerial": "TESTCAM02"},
        {"channel": 2},
        {"channelType": True},
        {"status": False},
        {"alarmType": "motiondetect"},
        {"alarmId": "foreign"},
        {"timestamp": "now"},
    ],
)
def test_full_profile_rejects_changes_before_decryption(contexts, monkeypatch, change):
    client, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    def forbidden(*_args, **_kwargs):
        pytest.fail("Unqualified metadata reached decryption")

    monkeypatch.setattr(_pictures, "decrypt_image_block", forbidden)

    async def run():
        async with person.camera(tls, events, pictures, frozenset({"person"})) as (_, peer, port):
            token, reference, file_id = await person.offer(peer)
            changes = {**extra(reference), **change}
            response = await person.post(port, client, token, reference, file_id, **changes)
            assert response.startswith(b"HTTP/1.1 409 ")
            assert not pictures

    asyncio.run(run())


@pytest.mark.parametrize("field", tuple(full("synthetic")))
def test_full_profile_does_not_accept_missing_fields(field):
    data = full("synthetic")
    del data[field]
    assert _pictures._picture_event(data, person.photo.SERIAL, "synthetic", "person") is None


def test_full_profile_is_not_an_unsolicited_person_alarm(contexts):
    _, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with person.camera(tls, events, pictures, frozenset({"person"})) as (_, peer, _):
            await _send(peer, REPORT, 40, json.dumps(full("foreign")), 1)
            assert not events and not pictures

    asyncio.run(run())


def test_full_profile_preserves_opt_in_and_one_use_ticket(contexts):
    client, tls = contexts
    events: list[CameraEvent] = []
    pictures: list[AlarmPicture] = []

    async def run():
        async with person.camera(tls, events, pictures, frozenset({"person"})) as (_, peer, port):
            token, reference, file_id = await person.offer(peer, PERSON_UPLOAD)
            response = await person.post(
                port, client, token, reference, file_id, **extra(reference)
            )
            assert response.startswith(b"HTTP/1.1 200 ")
            # Even valid metadata cannot reuse the spent ticket.
            response = await person.post(
                port, client, token, reference, file_id, **extra(reference)
            )
            assert not response.startswith(b"HTTP/1.1 200 ")
            assert not pictures
            await _send(
                peer,
                REPORT,
                40,
                json.dumps(person.report(reference, file_id, **extra(reference))),
                1,
            )
            assert len(pictures) == 1

    asyncio.run(run())
