"""Stored motion configuration in the packed legacy picture record."""

from dataclasses import dataclass

from pyezvizapi.exceptions import PyEzvizError


@dataclass(frozen=True)
class EzvizLanMotionConfig:
    """Channel 1 configuration, not a motion event or the global armed state."""

    selected_cells: frozenset[tuple[int, int]]
    """Zero-based (row, column) indices in the SDK's 64 by 96 storage grid."""

    sensitivity_code: int
    """Native sensitivity byte: 0-5 are levels; 255 means disabled."""

    handle_motion_code: int
    display_motion_code: int


def _require_legacy_picture(raw: bytes) -> None:
    if len(raw) != 0x7B0 or int.from_bytes(raw[:4], "big") != len(raw):
        raise PyEzvizError("Unsupported legacy picture configuration layout")


def decode_legacy_motion(raw: bytes) -> EzvizLanMotionConfig:
    """Mirror g_fConV30PicCfg; do not apply these offsets to native V30/V40."""
    _require_legacy_picture(raw)
    mask = raw[0x260:0x560]
    cells = frozenset(
        (i // 12, (i % 12) * 8 + bit)
        for i, byte in enumerate(mask)
        if byte
        for bit in range(8)
        if byte & (1 << bit)
    )
    return EzvizLanMotionConfig(cells, raw[0x560], raw[0x561], raw[0x562])


@dataclass(frozen=True)
class EzvizLanMotionTimeSlot:
    """One stored motion arming interval; values retain the camera's encoding."""

    start_hour: int
    start_minute: int
    stop_hour: int
    stop_minute: int


def decode_legacy_motion_schedule(raw: bytes) -> tuple[tuple[EzvizLanMotionTimeSlot, ...], ...]:
    """Read seven native day rows, retaining all eight slots in each."""
    _require_legacy_picture(raw)
    return tuple(
        tuple(
            EzvizLanMotionTimeSlot(*raw[offset : offset + 4])
            for offset in range(row_start, row_start + 32, 4)
        )
        for row_start in range(0x578, 0x658, 32)
    )
