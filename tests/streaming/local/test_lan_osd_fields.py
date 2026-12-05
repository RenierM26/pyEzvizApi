"""Offline verification of the packed default-channel PICCFG_V30 wire fields."""

from struct import pack, pack_into

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk.api import HcNetSdkLanEndpoint, HcNetSdkPurePythonClient
from pyezvizapi.streaming.local.hcnetsdk.protocol_types.framing import (
    HcNetSdkCommandPortControlTemplate,
)


def picture(*, name=0, x=0, y=544):
    raw = bytearray(b"\xab" * 1968)
    pack_into(">I", raw, 0, len(raw))
    raw[4:36] = b"Example".ljust(32, b"\0")
    pack_into(">IHH", raw, 104, name, 608, 32)
    pack_into(">IHH", raw, 0x78C, 1, x, y)
    return bytes(raw)


@pytest.fixture
def camera(monkeypatch):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("TEST", "192.0.2.1"), "test")
    reads: list[bytes] = []
    writes: list[HcNetSdkCommandPortControlTemplate] = []

    def read(request):
        assert (request.command, request.channel, request.structure) == (
            1002,
            1,
            "NET_DVR_PICCFG_V30",
        )
        return reads.pop(0)

    monkeypatch.setattr(client, "dvr_config", read)
    monkeypatch.setattr(client, "execute_template", writes.append)
    return client, reads, writes


@pytest.mark.parametrize("original", [False, True])
def test_camera_name_visibility_changes_only_legacy_flag(camera, original):
    client, reads, writes = camera
    before = picture(name=int(original))
    after = picture(name=int(not original))
    reads.extend([before, before, after, after])
    assert client.camera_name_visible() is original
    client.set_camera_name_visible(not original)
    client.set_camera_name_visible(not original)
    assert not reads
    (write,) = writes
    assert (write.command_id, write.body_tail) == (0x110011, pack(">I", 1) + after)


@pytest.mark.parametrize(("x", "y"), [(0, 0), (704, 576), (32, 288)])
def test_timestamp_changes_only_packed_coords(camera, x, y):
    client, reads, writes = camera
    before = picture()
    after = picture(x=x, y=y)
    reads.extend([before, before, after, after])
    assert client.timestamp_position() == (0, 544)
    client.set_timestamp_position(x, y)
    client.set_timestamp_position(x, y)
    assert not reads
    (write,) = writes
    assert (write.command_id, write.body_tail) == (0x110011, pack(">I", 1) + after)


@pytest.mark.parametrize(("x", "y"), [(-1, 0), (705, 0), (0, -1), (0, 577), (True, 0), (0, 1.0)])
def test_timestamp_invalid_arguments_no_io(camera, x, y):
    client, _, writes = camera
    with pytest.raises(PyEzvizError, match="must be an integer"):
        client.set_timestamp_position(x, y)
    assert not writes


def test_name_requires_boolean(camera):
    client, _, writes = camera
    with pytest.raises(PyEzvizError, match="must be a boolean"):
        client.set_camera_name_visible(1)
    assert not writes


@pytest.mark.parametrize(
    ("bad", "method", "args"),
    [
        (picture(name=0x100), "camera_name_visible", ()),
        (picture(name=2), "set_camera_name_visible", (True,)),
        (picture()[:-1], "set_camera_name_visible", (True,)),
        (picture() + b"\0", "set_timestamp_position", (12, 34)),
        (b"\0" * 4 + picture()[4:], "set_timestamp_position", (12, 34)),
        (picture(x=705), "timestamp_position", ()),
        (picture(y=577), "set_timestamp_position", (12, 34)),
    ],
)
def test_unsupported_record_or_field_never_written(camera, bad, method, args):
    client, reads, writes = camera
    reads.append(bad)
    with pytest.raises(PyEzvizError):
        getattr(client, method)(*args)
    assert not writes


@pytest.mark.parametrize(
    ("method", "args", "after"),
    [
        ("set_camera_name_visible", (True,), picture()),
        ("set_timestamp_position", (32, 16), picture(name=1, x=32, y=16)),
    ],
)
def test_requires_complete_matching_readback(camera, method, args, after):
    client, reads, writes = camera
    reads.extend([picture(), after])
    with pytest.raises(PyEzvizError, match="read-back did not match"):
        getattr(client, method)(*args)
    assert not reads
    assert len(writes) == 1
