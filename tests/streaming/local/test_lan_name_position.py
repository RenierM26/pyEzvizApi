"""Offline verification of camera-name coordinates in the packed legacy picture record."""

from struct import pack, pack_into

import pytest

from pyezvizapi.exceptions import PyEzvizError
from tests.streaming.local.test_lan_osd_fields import (
    camera as camera,  # noqa: PLC0414 -- pytest fixture
    picture,
)


def positioned(x, y):
    raw = bytearray(picture())
    pack_into(">HH", raw, 0x6C, x, y)
    return bytes(raw)


@pytest.mark.parametrize(("x", "y"), [(0, 0), (704, 576), (313, 151)])
def test_only_name_position_changes(camera, x, y):
    client, reads, writes = camera
    after = positioned(x, y)
    reads.extend([picture(), picture(), after, after])
    assert client.camera_name_position() == (608, 32)
    client.set_camera_name_position(x, y)
    client.set_camera_name_position(x, y)
    assert not reads
    (write,) = writes
    assert (write.command_id, write.body_tail) == (0x110011, pack(">I", 1) + after)


@pytest.mark.parametrize(("x", "y"), [(705, 0), (-1, 0), (0, 577), (0, -1), (False, 0), (0, 1.5)])
def test_invalid_arguments_rejected_before_io(camera, x, y):
    client, _, writes = camera
    with pytest.raises(PyEzvizError, match="must be an integer"):
        client.set_camera_name_position(x, y)
    assert not writes


@pytest.mark.parametrize(
    "bad", [positioned(705, 0), positioned(0, 577), picture()[:-1], picture() + b"x"]
)
def test_invalid_existing_record_prevents_write(camera, bad):
    client, reads, writes = camera
    reads.append(bad)
    with pytest.raises(PyEzvizError):
        client.set_camera_name_position(32, 64)
    assert not writes


def test_name_position_verifies_other_fields_too(camera):
    client, reads, writes = camera
    after = bytearray(positioned(32, 64))
    after[-1] ^= 1
    reads.extend([picture(), bytes(after)])
    with pytest.raises(PyEzvizError, match="read-back did not match"):
        client.set_camera_name_position(32, 64)
    assert len(writes) == 1
