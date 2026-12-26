"""Opt-in MQTT structure diagnostics. Never log untrusted text or raw bodies."""

from __future__ import annotations

from collections.abc import Mapping
import logging
import re
from threading import Lock
from typing import Any, Literal, get_args

_LOGGER = logging.getLogger("pyezvizapi.push.structure")


# Only fixed stage names, never topics, identifiers or values from the wire.
_DeliveryStage = Literal[
    "received",
    "inactive",
    "oversized",
    "invalid_envelope",
    "control",
    "direct",
    "binary",
    "unhandled",
    "invalid_control",
    "invalid_binary",
    "invalid_body",
    "decode_errors",
    "decoded",
    "no_callback",
    "callback_attempts",
    "callback_errors",
]


class DeliveryCounters:
    """Listener-local totals, shared across attempts, independent of debug logging."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._counts: dict[str, int] = dict.fromkeys(get_args(_DeliveryStage), 0)

    def increment(self, stage: _DeliveryStage) -> None:
        with self._lock:
            self._counts[stage] += 1

    def snapshot(self) -> dict[str, int]:
        """Return an independent copy; one in-flight publish may span snapshots."""
        with self._lock:
            result = self._counts.copy()
        result["envelopes"] = sum(result[k] for k in ("control", "direct", "binary", "unhandled"))
        return result


_VALUE_TYPES = {
    type(None): "null",
    bool: "boolean",
    int: "integer",
    float: "float",
    str: "string",
    dict: "object",
    list: "array",
}


def value_type(fields: Mapping[str, Any], key: str) -> str:
    """Label JSON types without echoing values or arbitrary type names."""
    return _VALUE_TYPES.get(type(fields[key]), "other") if key in fields else "missing"


def trace_envelope(domain: int, command: int, size: int) -> None:
    """Include even unhandled routes without logging the identifying topic prefix."""
    _LOGGER.debug(
        "envelope domain=%s command=%s bytes=%d",
        domain if 0 <= domain <= 65535 else "other",
        command if 0 <= command <= 65535 else "other",
        size,
    )


def trace_mobile(mobile: Mapping[str, Any]) -> None:
    """Describe validated segment boundaries, not the opaque ID or contents."""
    _LOGGER.debug(
        "mobile first_bytes=%d second_bytes=%d trailing_bytes=%d",
        len(mobile["first"]),
        len(mobile["second"]),
        len(mobile["trailing"]),
    )


def trace_notification(payload: Mapping[str, Any]) -> None:
    """Classify decoded notifications before cache and callback dispatch."""
    if not _LOGGER.isEnabledFor(logging.DEBUG):
        return
    ext = payload.get("ext")
    if not isinstance(ext, Mapping):
        _LOGGER.debug("notification family=other")
        return
    if ext.get("x-type") == "devStatus":
        key = ext.get("key")
        if (
            "domain" in ext
            or not isinstance(key, str)
            or not re.fullmatch(r"switch_[1-9][0-9]{0,3}|defence_setting", key)
        ):
            key = "other"
        value = ext.get("value")
        kind = value_type(ext, "value")
        if isinstance(value, dict):
            kinds = {_VALUE_TYPES.get(type(item), "other") for item in value.values()}
            kind += "[" + ",".join(sorted(kinds)) + "]"
        _LOGGER.debug("notification family=devStatus key=%s value_type=%s", key, kind)
        return
    family = ext.get("channel_type")
    if type(family) is int and family in (1, 14):
        _LOGGER.debug("notification family=%d", family)
    elif isinstance(family, str) and re.fullmatch(r"[0-9]{1,4}", family):
        _LOGGER.debug("notification family=%s", family)
    else:
        _LOGGER.debug("notification family=other")
