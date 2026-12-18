"""Captured C1C cloud-recording JSON, not upload admission or subscription state."""

from __future__ import annotations

import json

from ._settings import parse_camera_json

REQUEST = (1002, 20288)
REPLY = (1002, 20289)
REPORT = (1002, 10)
VERSIONS = frozenset({"V2.0.0", "v2.0.0"})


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
