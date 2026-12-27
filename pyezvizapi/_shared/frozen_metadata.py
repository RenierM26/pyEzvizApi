"""Immutable metadata for device snapshots and alarm picture identities."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date, datetime, time, timedelta
from types import MappingProxyType
from typing import Any

from pyezvizapi.exceptions import PyEzvizError


class _FrozenList(tuple):
    """Distinguish a frozen JSON list so dictionary adapters restore its type."""


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    # Replacing a state freezes its values again; keep JSON lists distinguishable.
    if isinstance(value, (list, _FrozenList)):
        return _FrozenList(_freeze(v) for v in value)
    if isinstance(value, tuple):
        return tuple(_freeze(v) for v in value)
    if value is None or isinstance(
        value, (str, bytes, int, float, bool, date, datetime, time, timedelta)
    ):
        return value
    raise PyEzvizError("Unsupported mutable inventory property type")


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, _FrozenList):
        return [_thaw(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_thaw(v) for v in value)
    return value


def _metadata_key(value: object) -> object:
    """Compare frozen JSON without treating true, 1 and 1.0 as the same channel."""
    if isinstance(value, Mapping):
        return frozenset((k, _metadata_key(v)) for k, v in value.items())
    if isinstance(value, tuple):
        return type(value), tuple(_metadata_key(item) for item in value)
    return type(value), value
