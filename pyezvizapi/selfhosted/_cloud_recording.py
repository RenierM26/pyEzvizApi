"""Captured C1C cloud-recording JSON, not upload admission or subscription state."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import json
import math
from time import monotonic

from ._settings import parse_camera_json

REQUEST = (1002, 20288)
REPLY = (1002, 20289)
REPORT = (1002, 10)
VERSIONS = frozenset({"V2.0.0", "v2.0.0"})


@dataclass(frozen=True, slots=True)
class RecordingObservation:
    """Fresh evidence received on one local connection, not a camera polling result.

    None means unknown, including absence or expiry. A confirmed native part
    is distinct from a reported setting, a motion match and a playable clip.
    """

    connected: bool
    reported_enabled: bool | None = None
    report_age_seconds: float | None = None
    confirmed_part_age_seconds: float | None = None


def validate_observation(channel: int, max_age: float) -> None:
    if type(channel) is not int or channel not in (0, 1):
        raise ValueError("Expected recording channel 0 or 1")
    if type(max_age) not in (int, float) or not 0 < max_age < math.inf:
        raise ValueError("Expected finite positive max_age in seconds")


class RecordingEvidence:
    """Link-local receipt times. Never advance these on commands or keepalives."""

    def __init__(self) -> None:
        self._recent: OrderedDict[int, dict[int, bool]] = OrderedDict()
        self._reported: dict[int, bool] = {}
        self._at: float | None = None
        self._confirmed: float | None = None

    def invalidate(self) -> None:
        # Preserve duplicate suppression across a write on this link.
        self._at = self._confirmed = None

    def report(self, sequence: int, channels: dict[int, bool]) -> None:
        previous = self._recent.get(sequence)
        if previous is not None:
            # A delayed retry belongs to its own sequence, not the latest report.
            if channels != previous:
                self._at = None
            return
        self._reported = channels.copy()
        self._recent[sequence] = self._reported
        if len(self._recent) > 32:
            self._recent.popitem(last=False)
        self._at = monotonic()

    def confirm_part(self) -> None:
        self._confirmed = monotonic()

    def snapshot(self, channel: int, max_age: float) -> RecordingObservation:
        now = monotonic()

        def age(received: float | None) -> float | None:
            if received is None or not 0 <= now - received < max_age:
                return None
            return now - received

        reported = age(self._at) if channel in self._reported else None
        return RecordingObservation(
            connected=True,
            reported_enabled=self._reported[channel] if reported is not None else None,
            report_age_seconds=reported,
            # The native receiver only validates channel 1.
            confirmed_part_age_seconds=age(self._confirmed) if channel == 1 else None,
        )


def all_day_request(enabled: bool) -> str:
    """Replace channel 1's recording flag AND plan with the captured all-day form."""
    if type(enabled) is not bool:
        raise ValueError("Expected a boolean recording value")
    return json.dumps(
        {
            "BusiID": 3000,
            "Data": {
                "Cloud": [
                    {
                        "recordPlan": {"items": [{"off": "00:00", "on": "00:00"}]},
                        "channel": 1,
                        "planStatus": 3,
                        "status": int(enabled),
                    }
                ],
                "TypeList": [],
            },
        },
        separators=(",", ":"),
    )


def _json(body: bytes) -> object:
    if len(body) > 4096 or body.endswith(b"\0\0"):
        raise ValueError("Invalid recording JSON length")
    return parse_camera_json(body.removesuffix(b"\0").decode("utf-8"))


def parse_reply(body: bytes) -> tuple[int, None]:
    """Only the integer result is an acknowledgement, never a state report."""
    value = _json(body)
    if (
        not isinstance(value, dict)
        or value.keys() != {"result"}
        or type(value["result"]) is not int
        or not -(2**31) <= value["result"] < 2**31
    ):
        raise ValueError("Invalid recording result")
    return value["result"], None


def parse_report(body: bytes) -> dict[int, bool] | None:
    """Return explicit channel bits, or None for another shadow's JSON object."""
    value = _json(body)
    if not isinstance(value, dict):
        raise ValueError("Invalid recording report")
    if value.get("BusiID") != 3000 or value.get("Type") != "Cloud":
        return None
    required = {"BusiID", "Type", "Flag", "Version", "Value"}
    if (
        not required <= value.keys() <= required | {"SPV"}
        or type(value["BusiID"]) is not int
        or type(value["Flag"]) is not int
        or value["Flag"] != 1
        or type(value["Version"]) is not int
        or not 0 <= value["Version"] < 2**31
        or ("SPV" in value and (type(value["SPV"]) is not int or value["SPV"] != 2))
        or not isinstance(value["Value"], list)
        or not 1 <= len(value["Value"]) <= 2
    ):
        raise ValueError("Invalid recording report")
    channels: dict[int, bool] = {}
    for item in value["Value"]:
        if (
            not isinstance(item, dict)
            or item.keys() != {"channel", "status"}
            or type(item["channel"]) is not int
            or item["channel"] not in (0, 1)
            or item["channel"] in channels
            or type(item["status"]) is not int
            or item["status"] not in (0, 1)
        ):
            raise ValueError("Invalid recording channel")
        channels[item["channel"]] = bool(item["status"])
    return channels
