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


@pytest.mark.parametrize(
    ("row", "col", "offset", "bit"), [(0, 0, 0x260, 1), (5, 13, 0x29D, 32), (17, 21, 0x32E, 32)]
)
def test_set_motion_cell_both_directions(camera, row, col, offset, bit):
    client, reads, writes = camera
    before = record()
    before[0x260] = 2
    before[0x560:0x564] = bytes([4, 1, 0, 75])
    after = before.copy()
    after[offset] |= bit
    reads.extend(bytes(r) for r in (before, after, after, after, before))
    for selected in (True, True, False):
        client.set_motion_detection_cell(row, col, selected, editor_shape=(18, 22))
    assert not reads
    assert [(w.command_id, w.body_tail) for w in writes] == [
        (0x110011, b"\0\0\0\1" + r) for r in (after, before)
    ]


@pytest.mark.parametrize(
    ("row", "col", "state", "shape"),
    [
        (-1, 0, True, (18, 22)),
        (0, 22, True, (18, 22)),
        (18, 0, True, (18, 22)),
        (True, 0, False, (18, 22)),
        (0, 1.5, True, (18, 22)),
        (0, 0, 1, (18, 22)),
        (0, 0, True, (64, 96)),
        (0, 0, True, (18.0, 22)),
    ],
)
def test_set_motion_cell_rejects_invalid_arguments_without_io(camera, row, col, state, shape):
    client, _, writes = camera
    with pytest.raises(PyEzvizError):
        client.set_motion_detection_cell(row, col, state, editor_shape=shape)
    assert not writes


@pytest.mark.parametrize("kind", ["empty", "last", "outside", "truncated", "suffix"])
def test_set_motion_cell_refuses_unknown_or_ambiguous_mask(camera, kind):
    client, reads, writes = camera
    raw = record()
    if kind != "empty":
        raw[0x260] = 1
    if kind == "outside":
        raw[0x55F] = 128
    if kind == "suffix":
        raw.append(0)
    if kind == "truncated":
        raw.pop()
    reads.append(bytes(raw))
    with pytest.raises(PyEzvizError):
        client.set_motion_detection_cell(0, 0, False, editor_shape=(18, 22))
    assert not writes


def test_set_motion_cell_verifies_unrelated_fields(camera):
    client, reads, writes = camera
    raw = record()
    raw[0x260] = 3
    after = raw.copy()
    after[0x260] = 2
    after[0x560] = 1
    reads.extend([bytes(raw), bytes(after)])
    with pytest.raises(PyEzvizError, match="read-back"):
        client.set_motion_detection_cell(0, 0, False, editor_shape=(18, 22))
    assert len(writes) == 1


def test_replace_motion_area_one_write_then_noop(camera):
    client, reads, writes = camera
    raw = record()
    raw[0x260] = 0x83
    raw[0x560:0x564] = bytes([4, 1, 0, 75])
    after = raw.copy()
    after[0x260:0x262] = b"\x81\x01"
    after[0x29D] = 32
    after[0x32E] = 32
    desired = {(0, 0), (0, 7), (0, 8), (5, 13), (17, 21)}
    reads.extend(bytes(r) for r in (raw, after, after))
    client.set_motion_detection_area(desired, editor_shape=(18, 22))
    client.set_motion_detection_area(frozenset(desired), editor_shape=(18, 22))
    assert not reads
    assert [(w.command_id, w.body_tail) for w in writes] == [(0x110011, b"\0\0\0\1" + after)]


@pytest.mark.parametrize(
    "cells", [set(), [], {1}, {(1,)}, {(0, 22)}, {(-1, 0)}, {(True, 1)}, {(1, 2.0)}]
)
def test_replace_motion_area_invalid_before_read(camera, cells):
    client, _, writes = camera
    with pytest.raises(PyEzvizError):
        client.set_motion_detection_area(cells, editor_shape=(18, 22))
    assert not writes


@pytest.mark.parametrize("kind", ["empty", "outside", "layout", "mismatch"])
def test_replace_motion_area_rejects_unexpected_record(camera, kind):
    client, reads, writes = camera
    raw = record()
    if kind != "empty":
        raw[0x260] = 1
    if kind == "outside":
        raw[0x55F] = 1
    if kind == "layout":
        raw.pop()
    reads.extend([bytes(raw)] * 2)
    with pytest.raises(PyEzvizError):
        client.set_motion_detection_area({(1, 2)}, editor_shape=(18, 22))
    assert len(writes) == int(kind == "mismatch")
