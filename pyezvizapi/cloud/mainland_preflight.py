"""Fixed-origin, credential-free mainland password-login preflights."""

from __future__ import annotations

from collections.abc import Callable
from email.utils import parsedate_to_datetime
from http.client import HTTPException, HTTPSConnection
import json
import re
import time

from cryptography.exceptions import UnsupportedAlgorithm

from pyezvizapi.cloud.auth import parse_login_public_key
from pyezvizapi.cloud.deadline import remaining_request_budget
from pyezvizapi.cloud.endpoints import API_ENDPOINT_LOGIN_PUBLIC_KEY
from pyezvizapi.cloud.responses import meta_code
from pyezvizapi.constants import MAINLAND_API_HOST
from pyezvizapi.exceptions import PyEzvizError

_MAX_BODY = 16 * 1024
_ROLLOUT_ID = "302634"
_ROLLOUT_PATH = f"/v3/configurations/gray/info?grayTypes={_ROLLOUT_ID}&userConfig="


def _clock_hint(date: str | None, age: str | None, now: float) -> int | None:
    # A cached response or missing timezone isn't a clock reference.
    if not date or age not in (None, "0"):
        return None
    try:
        stamp = parsedate_to_datetime(date)
        return round(now - stamp.timestamp()) if stamp.tzinfo is not None else None
    except (ValueError, OverflowError, TypeError, OSError):
        return None


def _key_result(data: bytes) -> dict[str, object]:
    body = json.loads(data)
    if not isinstance(body, dict):
        return {"status": "invalid_response"}
    code = meta_code(body)
    if code != 200:
        return {"status": "key_unavailable", "business_code": code}
    key = body.get("publicKey")
    if not isinstance(key, str):
        return {"status": "invalid_key", "business_code": code}
    try:
        bits = parse_login_public_key(key).key_size
    except (PyEzvizError, UnsupportedAlgorithm):
        return {"status": "invalid_key", "business_code": code}
    return {"status": "rsa_key_received", "rsa_bits": bits, "business_code": code}


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Ambiguous rollout response")
    return fields


def _rollout_result(data: bytes) -> dict[str, object]:
    body = json.loads(data, object_pairs_hook=_unique_fields)
    meta = body.get("meta") if isinstance(body, dict) else None
    code_value = meta.get("code") if isinstance(meta, dict) else None
    if (
        not isinstance(body, dict)
        or not isinstance(code_value, (int, str))
        or not re.fullmatch(r"[0-9]{1,10}", str(code_value))
    ):
        return {"status": "invalid_response"}
    code = int(code_value)
    if code != 200:
        return {"status": "lookup_rejected", "business_code": code}
    configs = body.get("grayConfigInfos")
    if not isinstance(configs, dict):
        return {"status": "invalid_response", "business_code": code}
    if _ROLLOUT_ID not in configs:
        return {"status": "rollout_checked", "business_code": code, "rollout": "absent"}
    entry = configs[_ROLLOUT_ID]
    value = entry.get("switchStatus") if isinstance(entry, dict) else None
    # Android consumes a signed Java int. Never interpret malformed values as "off".
    if (
        not isinstance(value, (str, int))
        or not re.fullmatch(r"[+-]?[0-9]{1,10}", str(value))
        or not -(2**31) <= int(value) < 2**31
    ):
        return {"status": "invalid_response", "business_code": code}
    return {
        "status": "rollout_checked",
        "business_code": code,
        "rollout": "zero" if int(value) == 0 else "nonzero",
    }


def _public_get(
    path: str,
    parse: Callable[[bytes], dict[str, object]],
    *,
    clock: bool = False,
    timeout: float = 8,
) -> dict[str, object]:
    # A fresh stdlib connection has no SDK session, netrc, cookies or redirect handling.
    conn = HTTPSConnection(MAINLAND_API_HOST, timeout=timeout)
    report: dict[str, object] = {}
    try:
        conn.request("GET", path, headers={"Accept": "application/json"})
        response = conn.getresponse()
        report["http_status"] = response.status
        if clock:
            report["local_minus_http_date_seconds"] = _clock_hint(
                response.getheader("Date"), response.getheader("Age"), time.time()
            )
        if response.status != 200:
            return {**report, "status": "http_rejected"}
        data = response.read(_MAX_BODY + 1)
        if len(data) > _MAX_BODY:
            return {**report, "status": "oversized_response"}
        return {**report, **parse(data)}
    except (OSError, HTTPException):
        return {**report, "status": "connection_failed"}
    except (ValueError, RecursionError):
        return {**report, "status": "invalid_response"}
    finally:
        conn.close()


def check_key() -> dict[str, object]:
    """Describe the public key, never returning the raw response."""
    return _public_get(API_ENDPOINT_LOGIN_PUBLIC_KEY, _key_result, clock=True)


def check_rollout(timeout: float = 8) -> dict[str, object]:
    """Read the account-form rollout for an empty signed-out configuration."""
    remaining = remaining_request_budget()
    limit = min(timeout, 8) if remaining is None else min(timeout, remaining, 8)
    return {
        "scope": "signed_out_empty_user_config",
        **_public_get(_ROLLOUT_PATH, _rollout_result, timeout=limit),
    }
