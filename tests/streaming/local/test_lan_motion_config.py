"""Conformance with the SDK's packed V30 motion layout."""

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk.motion import decode_legacy_motion
from tests.streaming.local.test_lan_osd_fields import camera as camera  # noqa: PLC0414


def record() -> bytearray:
    raw = bytearray(1968)
    raw[:4] = len(raw).to_bytes(4, "big")
    return raw


def test_read_sparse_cells_without_touching_device_settings(camera):
    client, reads, writes = camera
    raw = record()
    raw[0x260:0x262] = bytes([0x81, 1])
    raw[0x26C] = 2
    raw[0x55F] = 0x80
    raw[0x560:0x563] = bytes([4, 1, 0])
    reads.append(bytes(raw))
    result = client.motion_detection_config()
    assert result.selected_cells == {(0, 0), (0, 7), (0, 8), (1, 1), (63, 95)}
    assert (result.sensitivity_code, result.handle_motion_code, result.display_motion_code) == (
        4,
        1,
        0,
    )
    assert not reads and not writes


def test_empty_grid_preserves_disabled_and_unknown_codes():
    raw = record()
    raw[0x560:0x563] = bytes([255, 2, 8])
    result = decode_legacy_motion(bytes(raw))
    assert not result.selected_cells
    assert (result.sensitivity_code, result.handle_motion_code, result.display_motion_code) == (
        255,
        2,
        8,
    )


@pytest.mark.parametrize("raw", [bytes(1968), bytes(record()[:-1]), bytes(record()) + b"x"])
def test_reject_other_layouts(raw):
    with pytest.raises(PyEzvizError, match="layout"):
        decode_legacy_motion(raw)
