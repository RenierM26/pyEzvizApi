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


def decode_legacy_motion(raw: bytes) -> EzvizLanMotionConfig:
    """Mirror g_fConV30PicCfg; do not apply these offsets to native V30/V40."""
    if len(raw) != 0x7B0 or int.from_bytes(raw[:4], "big") != len(raw):
        raise PyEzvizError("Unsupported legacy picture configuration layout")
    mask = raw[0x260:0x560]
    cells = frozenset(
        (i // 12, (i % 12) * 8 + bit)
        for i, byte in enumerate(mask)
        if byte
        for bit in range(8)
        if byte & (1 << bit)
    )
    return EzvizLanMotionConfig(cells, raw[0x560], raw[0x561], raw[0x562])
