"""Private offline inventory observations, never permission to open cloud Talk.

Only the ordinary TLS advertisement is understood. No account, codec, key,
transport or hardware qualification work is performed by this module.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
import json
import re
from typing import Literal

from pyezvizapi.streaming.cloud._tts import (
    _port,
    _relay_hostname,
    ordinary_tts_tls_capability,
)

_SERIAL = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_MAX_CHANNEL = (1 << 31) - 1
_MAX_SUPPORT_JSON = 64 * 1024


class TtsMetadataState(StrEnum):
    """Shape/selection observations, not authenticity or freshness."""

    PRESENT = "present"
    MISSING = "missing"
    INVALID = "invalid"
    AMBIGUOUS = "ambiguous"
    NOT_SUCCESSFUL = "not_successful"
    NOT_CHECKED = "not_checked"


class TtsRouteAvailability(StrEnum):
    """An advertised candidate is not a negotiated or usable route."""

    ADVERTISED_CANDIDATE = "advertised_candidate"
    NOT_ADVERTISED = "not_advertised"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class TtsPreflightReport:
    """Sanitized immutable facts; deliberately contains no binding/credentials.

    Every runtime gate stays unverified even for a perfect synthetic snapshot.
    Consumers must not pass this report as a receipt or connection permission.
    """

    inventory_metadata: TtsMetadataState
    device_metadata: TtsMetadataState = TtsMetadataState.NOT_CHECKED
    channel_metadata: TtsMetadataState = TtsMetadataState.NOT_CHECKED
    capability_metadata: TtsMetadataState = TtsMetadataState.NOT_CHECKED
    endpoint_metadata: TtsMetadataState = TtsMetadataState.NOT_CHECKED
    observed_online: bool | None = None
    ordinary_tls_advertised: bool | None = None
    route_availability: TtsRouteAvailability = TtsRouteAvailability.UNKNOWN
    route: Literal["ordinary_cloud_tls"] = field(default="ordinary_cloud_tls", init=False)
    channel_talk_support: Literal["not_established"] = field(default="not_established", init=False)
    authentication: Literal["unverified"] = field(default="unverified", init=False)
    freshness: Literal["unverified"] = field(default="unverified", init=False)
    key_binding: Literal["unverified"] = field(default="unverified", init=False)
    protected_transport: Literal["unverified"] = field(default="unverified", init=False)
    peer_authentication: Literal["unverified"] = field(default="unverified", init=False)
    media_protection: Literal["unverified"] = field(default="unverified", init=False)
    audio_dependencies: Literal["not_checked"] = field(default="not_checked", init=False)
    negotiation: Literal["unverified"] = field(default="unverified", init=False)
    codec: Literal["unverified"] = field(default="unverified", init=False)
    duplex: Literal["unverified"] = field(default="unverified", init=False)
    cleanup: Literal["unverified"] = field(default="unverified", init=False)
    live_release_status: Literal["unqualified"] = field(default="unqualified", init=False)
    connection_authorized: Literal[False] = field(default=False, init=False)


class _DuplicateMember(ValueError):
    """Internal duplicate diagnostic; no supplied text in the exception."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateMember
        result[key] = value
    return result


def _capability(support: object) -> tuple[TtsMetadataState, bool | None]:  # noqa: PLR0911
    # Decode only to distinguish missing/invalid/ambiguous diagnostics. The
    # shared ordinary Talk helper remains the authority for the actual flag.
    if support is None:
        return TtsMetadataState.MISSING, None
    advertised = ordinary_tts_tls_capability(support)
    if advertised is not None:
        return TtsMetadataState.PRESENT, advertised
    if isinstance(support, str):
        if len(support) > _MAX_SUPPORT_JSON:
            return TtsMetadataState.INVALID, None
        try:
            support = json.loads(support, object_pairs_hook=_unique_object)
        except _DuplicateMember:
            return TtsMetadataState.AMBIGUOUS, None
        except (ValueError, RecursionError):
            return TtsMetadataState.INVALID, None
    if not isinstance(support, dict):
        return TtsMetadataState.INVALID, None
    aliases = {"964", "support_tls_media"}.intersection(support)
    if not aliases:
        return TtsMetadataState.MISSING, None
    state = TtsMetadataState.AMBIGUOUS if len(aliases) > 1 else TtsMetadataState.INVALID
    return state, None


def _online(value: object) -> bool | None:
    # Keep exactly DeviceState.online semantics without importing its graph.
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    if value in (1, "1"):
        return True
    if value in (2, "2"):
        return False
    return None


def _device(
    inventory: Mapping[str, object],
    serial: str,
) -> tuple[TtsMetadataState, dict[str, object] | None]:
    rows = inventory.get("deviceInfos")
    if rows is None:
        return TtsMetadataState.MISSING, None
    if not isinstance(rows, list):
        return TtsMetadataState.INVALID, None
    matches = [row for row in rows if isinstance(row, dict) and row.get("deviceSerial") == serial]
    if not matches:
        return TtsMetadataState.MISSING, None
    if len(matches) != 1:
        return TtsMetadataState.AMBIGUOUS, None
    return TtsMetadataState.PRESENT, matches[0]


def _channel(  # noqa: PLR0911
    inventory: Mapping[str, object],
    serial: str,
    channel: int,
) -> TtsMetadataState:
    rows = inventory.get("resourceInfos")
    if rows is None:
        return TtsMetadataState.MISSING
    if not isinstance(rows, list):
        return TtsMetadataState.INVALID
    selected_rows = [
        row for row in rows if isinstance(row, dict) and row.get("deviceSerial") == serial
    ]
    if any(
        type(row.get("localIndex")) not in (int, str)
        or re.fullmatch(r"0|[1-9][0-9]*", str(row["localIndex"]), re.ASCII) is None
        for row in selected_rows
    ):
        return TtsMetadataState.INVALID
    matches = [
        row
        for row in selected_rows
        if isinstance(row, dict)
        and row.get("deviceSerial") == serial
        and type(row.get("localIndex")) in (int, str)
        and str(row["localIndex"]) == str(channel)
    ]
    if len(matches) > 1:
        return TtsMetadataState.AMBIGUOUS
    if not matches:
        return TtsMetadataState.MISSING
    resource_id = matches[0].get("resourceId")
    if resource_id is None:
        return TtsMetadataState.MISSING
    if not isinstance(resource_id, str) or not resource_id or resource_id.strip() != resource_id:
        return TtsMetadataState.INVALID
    # A resource shared by a neighboring device/channel is not a unique binding.
    if sum(isinstance(row, dict) and row.get("resourceId") == resource_id for row in rows) != 1:
        return TtsMetadataState.AMBIGUOUS
    return TtsMetadataState.PRESENT


def _endpoint(  # noqa: PLR0911
    inventory: Mapping[str, object],
    serial: str,
) -> TtsMetadataState:
    rows = inventory.get("TTS")
    if rows is None:
        return TtsMetadataState.MISSING
    if not isinstance(rows, dict):
        return TtsMetadataState.INVALID
    entry = rows.get(serial)
    if entry is None:
        return TtsMetadataState.MISSING
    if not isinstance(entry, dict):
        return TtsMetadataState.INVALID
    if "deviceSerial" in entry and entry["deviceSerial"] != serial:
        return TtsMetadataState.AMBIGUOUS
    if entry.get("domain") is None or entry.get("tlsPort") is None:
        return TtsMetadataState.MISSING
    if _relay_hostname(entry["domain"]) is None or _port(entry["tlsPort"]) is None:
        return TtsMetadataState.INVALID
    return TtsMetadataState.PRESENT


def _inventory_state(inventory: Mapping[str, object]) -> TtsMetadataState:
    meta = inventory.get("meta")
    if meta is None:
        return TtsMetadataState.MISSING
    if not isinstance(meta, dict):
        return TtsMetadataState.INVALID
    code = meta.get("code")
    if code is None:
        return TtsMetadataState.MISSING
    if not (type(code) is int or isinstance(code, str)):
        return TtsMetadataState.INVALID
    if code not in (200, "200"):
        return TtsMetadataState.NOT_SUCCESSFUL
    return TtsMetadataState.PRESENT


def inspect_tts_preflight(
    inventory: Mapping[str, object],
    *,
    serial: str,
    channel: int,
) -> TtsPreflightReport:
    """Inspect one supplied pagelist and exact positive channel, with no I/O.

    Invalid selectors raise a generic ValueError without echoing the input.
    Missing, invalid and ambiguous observations are reports, never unsupported
    Talk claims. Online is a past device observation, not a connectivity test.
    """
    if (
        not isinstance(serial, str)
        or not _SERIAL.fullmatch(serial)
        or type(channel) is not int
        or not 1 <= channel <= _MAX_CHANNEL
    ):
        raise ValueError("Invalid ordinary Talk preflight selector")
    if not isinstance(inventory, Mapping):
        return TtsPreflightReport(TtsMetadataState.INVALID)
    inventory_state = _inventory_state(inventory)
    if inventory_state != TtsMetadataState.PRESENT:
        return TtsPreflightReport(inventory_state)
    device_state, device = _device(inventory, serial)
    if device is None:
        return TtsPreflightReport(inventory_state, device_metadata=device_state)
    channel_state = _channel(inventory, serial, channel)
    capability_state, advertised = _capability(device.get("supportExt"))
    endpoint_state = _endpoint(inventory, serial)
    route = TtsRouteAvailability.UNKNOWN
    if channel_state == TtsMetadataState.PRESENT:
        if advertised is False:
            route = TtsRouteAvailability.NOT_ADVERTISED
        elif advertised is True and endpoint_state == TtsMetadataState.PRESENT:
            route = TtsRouteAvailability.ADVERTISED_CANDIDATE
    return TtsPreflightReport(
        inventory_metadata=inventory_state,
        device_metadata=device_state,
        channel_metadata=channel_state,
        capability_metadata=capability_state,
        endpoint_metadata=endpoint_state,
        observed_online=_online(device.get("status")),
        ordinary_tls_advertised=advertised,
        route_availability=route,
    )
