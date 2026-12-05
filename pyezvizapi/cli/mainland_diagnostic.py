"""Diagnose mainland password-login inputs and public prerequisites without logging in."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from email.utils import parsedate_to_datetime
from getpass import GetPassWarning, getpass
from http.client import HTTPException, HTTPSConnection
import json
import re
import sys
import time
import warnings

from cryptography.exceptions import UnsupportedAlgorithm

from pyezvizapi.cloud.auth import parse_login_public_key
from pyezvizapi.cloud.endpoints import API_ENDPOINT_LOGIN_PUBLIC_KEY
from pyezvizapi.cloud.identity import mainland_account_input
from pyezvizapi.cloud.responses import meta_code
from pyezvizapi.constants import MAINLAND_API_HOST
from pyezvizapi.exceptions import PyEzvizError

_MAX_BODY = 16 * 1024
_ROLLOUT_ID = "302634"
_ROLLOUT_PATH = f"/v3/configurations/gray/info?grayTypes={_ROLLOUT_ID}&userConfig="


def _kind(value: str) -> str:
    if re.fullmatch(r"\+86[0-9]+", value):
        return "phone_plus86"
    if re.fullmatch(r"[0-9]+", value):
        return "digits_only"
    if "@" in value:
        return "email_like"
    return "other"


def _compare(first: str, second: str) -> dict[str, object]:
    a, b = mainland_account_input(first), mainland_account_input(second)
    if not a or not b:
        return {"status": "empty_account"}
    return {
        "status": "compared_locally",
        "identical_as_entered": first == second,
        "identical_after_android_trim": a == b,
        "v3_trim_changed": a != first,
        "v4_trim_changed": b != second,
        "v3_kind": _kind(a),
        "v4_kind": _kind(b),
    }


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


def _rollout_result(data: bytes) -> dict[str, object]:
    body = json.loads(data)
    if not isinstance(body, dict) or (code := meta_code(body)) is None:
        return {"status": "invalid_response"}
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
    path: str, parse: Callable[[bytes], dict[str, object]], *, clock: bool = False
) -> dict[str, object]:
    # A fresh stdlib connection has no SDK session, netrc, cookies or redirect handling.
    conn = HTTPSConnection(MAINLAND_API_HOST, timeout=8)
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


def main(argv: list[str] | None = None) -> int:
    """Select exactly one diagnostic so the online mode never accepts an identifier."""
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument(
        "--compare-inputs", action="store_true", help="compare two hidden entries offline"
    )
    modes.add_argument("--check-key", action="store_true", help="GET the public key only; no login")
    modes.add_argument(
        "--check-rollout",
        action="store_true",
        help="check the public v4 account-form rollout only; no login",
    )
    args = parser.parse_args(argv)
    if args.check_key:
        report = _public_get(API_ENDPOINT_LOGIN_PUBLIC_KEY, _key_result, clock=True)
    elif args.check_rollout:
        report = {
            "scope": "signed_out_empty_user_config",
            **_public_get(_ROLLOUT_PATH, _rollout_result),
        }
    elif not sys.stdin.isatty():
        report = {"status": "private_terminal_required"}
    else:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", GetPassWarning)
                report = _compare(
                    getpass("Account spelling used for successful v3 (not password): "),
                    getpass("Account spelling used for failed v4 (not password): "),
                )
        except (EOFError, GetPassWarning, OSError, KeyboardInterrupt):
            report = {"status": "hidden_input_unavailable"}
    print(json.dumps(report))
    return (
        0 if report["status"] in ("compared_locally", "rsa_key_received", "rollout_checked") else 1
    )


if __name__ == "__main__":
    raise SystemExit(main())
