"""Field validation shared by Channel-99 decoding, attribution and event adapters."""

from __future__ import annotations

from collections.abc import Mapping
import re


def unsigned_code(value: object) -> int | None:
    """Accept nonnegative Android integer codes, including digit strings and zero."""
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value):
        value = int(value)
    return value if type(value) is int and 0 <= value < 2**31 else None


def serial_problem(payload: Mapping[str, object], ext: Mapping[str, object]) -> str | None:
    """An envelope serial may corroborate ext, never supply a missing identity."""
    if "device_serial" not in ext and "deviceSerial" not in ext:
        return "no_ext_serial"
    serial = ext.get("device_serial", ext.get("deviceSerial"))
    identifiers = (serial, ext.get("deviceSerial", serial), payload.get("deviceSerial", serial))
    if any(not isinstance(item, str) or not item.strip() for item in identifiers):
        return "empty_or_invalid"
    if any(item != serial for item in identifiers):
        return "conflicting_identifiers"
    return None
