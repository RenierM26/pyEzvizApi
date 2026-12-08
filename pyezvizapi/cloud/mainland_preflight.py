"""Fixed-origin mainland password-login preflights and redacted diagnostics."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from email.utils import parsedate_to_datetime
import hashlib
from http.client import HTTPException, HTTPSConnection
import json
import re
import time
from typing import Literal
from urllib.parse import urlencode

from cryptography.exceptions import UnsupportedAlgorithm

from pyezvizapi.cloud.auth import parse_login_public_key
from pyezvizapi.cloud.deadline import remaining_request_budget
from pyezvizapi.cloud.endpoints import API_ENDPOINT_LOGIN_PUBLIC_KEY
from pyezvizapi.cloud.responses import meta_code
from pyezvizapi.constants import MAINLAND_API_HOST, MAINLAND_PROFILE
from pyezvizapi.exceptions import EzvizLoginError, PyEzvizError

_MAX_BODY = 16 * 1024
# Android GrayConfigType and GrayConfigHelper, com.videogo 7.9.9.261119.
_LOGIN_FLAGS = {"login_api_flag": "304", "legacy_password_flag": "340", "rollout": "302634"}
_ROLLOUT_PATH = "/v3/configurations/gray/info"
# Match the selected mainland client profile without session or installation headers.
_PUBLIC_HEADERS = {
    "Accept": "application/json",
    **{
        name: MAINLAND_PROFILE.headers[name]
        for name in ("appId", "clientNo", "clientType", "clientVersion", "customno")
    },
}
MainlandLoginRoute = Literal["v2", "v3", "v4_password_only", "v4_encrypted_account"]


def mainland_login_route(
    report: Mapping[str, object], *, pin_v4: bool = False
) -> MainlandLoginRoute:
    """Choose one password representation before submitting any credentials."""
    if report.get("status") != "rollout_checked" or report.get("rollout") != "zero":
        return "v4_encrypted_account"
    if not pin_v4:
        # 304 is inverted: nonzero disables the v3/v4 branch. 340 is true only at 1.
        if report.get("login_api_flag") in ("one", "nonzero"):
            return "v2"
        if report.get("legacy_password_flag") == "one":
            return "v3"
    return "v4_password_only"


def _usable_config(value: object) -> str:
    return (
        value
        if isinstance(value, str)
        and len(value) <= 4096
        and value.isprintable()
        and len(value.encode()) <= 4096
        else ""
    )


def _context_binding(account: str, feature_code: str, user_id: object) -> str | None:
    # This is a cache equality guard, not a substitute for protecting the token file.
    if not isinstance(user_id, str) or not user_id:
        return None
    identity = json.dumps([account, feature_code, user_id], ensure_ascii=True)
    return hashlib.sha256(identity.encode()).hexdigest()


def capture_rollout_context(
    value: object, *, account: str, feature_code: str, user_id: object
) -> dict[str, str] | None:
    """Treat userConfig as opaque and save it only for the authenticated account."""
    config = _usable_config(value)
    binding = _context_binding(account, feature_code, user_id)
    return {"value": config, "binding": binding} if config and binding else None


def saved_rollout_config(token: Mapping[str, object], account: str, feature_code: str) -> str:
    """Do not reuse stale context with a different user or installation."""
    context = token.get("mainland_rollout_context")
    if not isinstance(context, dict) or token.get("brand") != "ezviz-cn":
        return ""
    binding = _context_binding(account, feature_code, token.get("user_id"))
    if binding is None or context.get("binding") != binding:
        return ""
    return _usable_config(context.get("value"))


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
    report: dict[str, object] = {"status": "rollout_checked", "business_code": code}
    for name, flag in _LOGIN_FLAGS.items():
        if flag not in configs:
            report[name] = "absent"
            continue
        entry = configs[flag]
        value = entry.get("switchStatus") if isinstance(entry, dict) else None
        # The app uses digits-only then Integer.parseInt. Do not treat invalid or
        # null values as zero: that could select a less protected credential form.
        if (
            not isinstance(value, (str, int))
            or not re.fullmatch(r"[0-9]{1,10}", str(value))
            or int(value) >= 2**31
        ):
            return {"status": "invalid_response", "business_code": code}
        if int(value) == 0:
            report[name] = "zero"
        elif int(value) == 1 and name != "rollout":
            report[name] = "one"
        else:
            report[name] = "nonzero"
    return report


def _fixed_mainland_get(
    path: str,
    parse: Callable[[bytes], dict[str, object]],
    *,
    clock: bool = False,
    timeout: float = 8,
    headers: Mapping[str, str] | None = None,
) -> dict[str, object]:
    # No redirects, SDK session, netrc, cookies, or urllib3 URL debug logging.
    conn = HTTPSConnection(MAINLAND_API_HOST, timeout=timeout)
    # Do not inherit process-wide HTTP wire logging for the temporary query values.
    conn.set_debuglevel(0)
    report: dict[str, object] = {}
    try:
        conn.request("GET", path, headers=headers or {"Accept": "application/json"})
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
    return _fixed_mainland_get(API_ENDPOINT_LOGIN_PUBLIC_KEY, _key_result, clock=True)


def check_rollout(timeout: float = 8, *, user_config: str = "") -> dict[str, object]:
    """Check only the app batch's three login flags, without session headers."""
    config = _usable_config(user_config)
    query = urlencode({"grayTypes": ",".join(_LOGIN_FLAGS.values()), "userConfig": config})
    report = _fixed_mainland_get(
        f"{_ROLLOUT_PATH}?{query}",
        _rollout_result,
        timeout=_lookup_timeout(timeout),
        headers=_PUBLIC_HEADERS,
    )
    return {
        "scope": "saved_sdk_user_config" if config else "signed_out_empty_user_config",
        **report,
        "sdk_route": mainland_login_route(report),
    }


def _lookup_timeout(timeout: float) -> float:
    remaining = remaining_request_budget()
    return min(timeout, 8) if remaining is None else min(timeout, remaining, 8)


def _terminal_code_result(data: bytes) -> dict[str, object]:
    body = json.loads(data, object_pairs_hook=_unique_fields)
    code = meta_code(body) if isinstance(body, dict) else None
    return {"status": "request_accepted" if code == 200 else "request_rejected", "code": code}


def send_trusted_terminal_request(access_token: str, *, feature_code: str, timeout: float) -> None:
    """Make one app-confirmed request using only this temporary challenge token."""
    query = urlencode({"accessToken": access_token})
    report = _fixed_mainland_get(
        f"/v3/terminals/send/creditcode?{query}",
        _terminal_code_result,
        timeout=_lookup_timeout(timeout),
        headers={**_PUBLIC_HEADERS, "featureCode": feature_code},
    )
    if report["status"] != "request_accepted":
        code = report.get("code")
        raise EzvizLoginError(
            "Trusted-device code request was not confirmed; no request was retried.",
            reason="mainland_terminal_request_unconfirmed",
            code=code if type(code) is int else None,
        )
