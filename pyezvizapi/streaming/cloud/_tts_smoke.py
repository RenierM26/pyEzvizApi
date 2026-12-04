"""Private, control-only hardware probe for qualified ordinary cloud Talk."""

from __future__ import annotations

from collections.abc import Mapping
import re
import time

import requests

from pyezvizapi.cloud.budget import budgeted_http_call
from pyezvizapi.cloud.deadline import bounded_request_timeout, request_deadline
from pyezvizapi.cloud.responses import parse_json
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.push.longlink.profile import profile_for_token, synchronize_http_headers
from pyezvizapi.streaming.cloud._tts import (
    TtsStartParameters,
    TtsStartReply,
    device_tts_relay,
    parse_tts_single_token,
)
from pyezvizapi.streaming.cloud._tts_control import protected_tts_start_stop

_TOKEN_PATH = "/api/user/token/get"
_TOKEN_RESPONSE_LIMIT = 8 * 1024
_TOKEN_HTTP_TIMEOUT = 5.0
_ACCOUNT_API = re.compile(
    r"api(?:i(?:[a-z0-9-]{0,58}[a-z0-9])?)?\.(?:ezvizlife|ezviz)\.com", re.ASCII
)
_SESSION_ID = re.compile(r"[!-~]{1,2048}", re.ASCII)
_FEATURE_CODE = re.compile(r"[0-9a-f]{32}", re.ASCII)


def _login_destination(saved_login: Mapping[str, object]) -> tuple[str, str]:
    host, session_id = saved_login.get("api_url"), saved_login.get("session_id")
    if not isinstance(host, str) or not _ACCOUNT_API.fullmatch(host.lower()):
        raise PyEzvizError("Ordinary Talk requires a signed-in regional API origin")
    if not isinstance(session_id, str) or not _SESSION_ID.fullmatch(session_id):
        raise PyEzvizError("Ordinary Talk requires a current account session")
    return host.lower(), session_id


def _single_tts_token(
    saved_login: Mapping[str, object],
    endpoint: tuple[str, str],
    remaining: float,
) -> str:
    host, session_id = endpoint
    feature_code = saved_login.get("feature_code")
    deadline = time.monotonic() + min(remaining, _TOKEN_HTTP_TIMEOUT)
    with requests.Session() as http, request_deadline(deadline):
        http.trust_env = False
        synchronize_http_headers(
            http.headers,
            profile_for_token(saved_login),
            session_id,
            scope="profile",
            feature_code=(
                feature_code
                if isinstance(feature_code, str) and _FEATURE_CODE.fullmatch(feature_code)
                else None
            ),
        )
        with budgeted_http_call(
            http,
            "post",
            url=f"https://{host}{_TOKEN_PATH}",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            data={"count": 1},
            allow_redirects=False,
            verify=True,
            timeout=bounded_request_timeout(_TOKEN_HTTP_TIMEOUT),
            max_body_bytes=_TOKEN_RESPONSE_LIMIT,
            body_status=200,
        ) as response:
            if response.status_code != 200:
                raise PyEzvizError("Ordinary Talk token endpoint did not return HTTP 200")
            return parse_tts_single_token(parse_json(response))


def protected_device_tts_smoke(
    inventory: Mapping[str, object],
    serial: str,
    parameters: TtsStartParameters,
    *,
    saved_login: Mapping[str, object],
    timeout: float = 8.0,
) -> TtsStartReply:
    """Start/stop one exact device, requiring fresh discovery and a saved login.

    The caller supplies inventory for this signed-in account, not arbitrary relay
    metadata. Use the login only for the verified regional API token endpoint,
    after the separate relay TLS handshake. No auto-login, redirect, fallback,
    media, or remote stop acknowledgement.
    """

    relay = device_tts_relay(inventory, serial)
    if relay is None or relay.tls_candidate is None:
        raise PyEzvizError("Device does not advertise an ordinary Talk TLS route")
    # Freeze the account endpoint and header values used for this probe. They
    # cannot be changed by the relay reply or a concurrent login refresh.
    login = {
        key: saved_login.get(key)
        for key in ("api_url", "session_id", "feature_code", "push_profile", "brand")
        if key in saved_login
    }
    account = _login_destination(login)
    return protected_tts_start_stop(
        relay,
        parameters,
        token_provider=lambda remaining: _single_tts_token(login, account, remaining),
        timeout=timeout,
    )
