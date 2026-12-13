"""Shared HTTP credential refresh and isolated borrowed request transport.

Callers own the token lock and transport lifetime. A successful rotation is
persisted before discovery; storage failures must propagate to the caller.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
import re
import time
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import requests

from pyezvizapi.cloud import transport as _http_transport
from pyezvizapi.cloud.budget import budgeted_http_call
from pyezvizapi.cloud.deadline import bounded_request_timeout
from pyezvizapi.cloud.endpoints import (
    API_ENDPOINT_LOGIN_PUBLIC_KEY,
    API_ENDPOINT_REFRESH_SESSION_ID,
    API_ENDPOINT_SERVER_INFO,
)
from pyezvizapi.cloud.identity import resolve_feature_code
from pyezvizapi.cloud.region import vendor_api_host
from pyezvizapi.cloud.responses import (
    is_temporary_status,
    meta_code,
    object_section,
    parse_json,
    response_summary,
)
from pyezvizapi.cloud.token import _push_endpoint, push_user_id, validate_login_identity
from pyezvizapi.constants import (
    ANDROID_PROFILE,
    FEATURE_CODE,
    MAINLAND_CHANNEL99_PROFILE,
    TERMINAL_NAME_B64,
    WEB_PROFILE,
    Channel99Profile,
    HttpProfile,
)
from pyezvizapi.exceptions import (
    EzvizAuthTokenExpired,
    EzvizAuthVerificationCode,
    HTTPError,
    PyEzvizError,
)
from pyezvizapi.push.longlink.profile import profile_for_token, synchronize_http_headers

# Older callers and MQTT retain this helper import as the same object.
isolated_session = _http_transport.isolated_session

_BASE64_WHITESPACE_TABLE = str.maketrans("", "", " \t\r\n")


def fetch_login_public_key(session: requests.Session, api_url: str, timeout: float) -> str:
    """Return the base64 X.509 RSA key the app uses to wrap the login password."""
    response = budgeted_http_call(
        session,
        "get",
        url=f"https://{api_url}{API_ENDPOINT_LOGIN_PUBLIC_KEY}",
        allow_redirects=False,
        timeout=timeout,
    )
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        raise HTTPError from error
    if 300 <= response.status_code < 400:
        raise PyEzvizError("Login public key redirect refused")
    result = parse_json(response)
    key = result.get("publicKey")
    if meta_code(result) != 200 or not isinstance(key, str) or not key:
        raise PyEzvizError(f"Login public key unavailable: {response_summary(result)}")
    return key


def parse_login_public_key(public_key: str) -> rsa.RSAPublicKey:
    """Parse the login base64 DER key returned by the endpoint and require RSA."""
    try:
        key = serialization.load_der_public_key(
            base64.b64decode(public_key.translate(_BASE64_WHITESPACE_TABLE), validate=True)
        )
    except ValueError as error:
        raise PyEzvizError("Invalid login public key") from error
    if not isinstance(key, rsa.RSAPublicKey):
        raise PyEzvizError("Login public key is not RSA")
    return key


def _encrypt_login_text(key: rsa.RSAPublicKey, value: str) -> str:
    try:
        return base64.b64encode(key.encrypt(value.encode("utf-8"), padding.PKCS1v15())).decode()
    except ValueError as error:
        raise PyEzvizError("Unable to wrap login field with the supplied key") from error


def encrypt_login_password(
    public_key: str, password_digest: str, *, now: float | None = None
) -> str:
    """Wrap the digest and epoch seconds as required by Android password login."""
    epoch = int(time.time() if now is None else now)
    return _encrypt_login_text(parse_login_public_key(public_key), f"{password_digest},{epoch}")


def mainland_v4_fields(
    public_key: str, account: str, password_digest: str, *, encrypt_account: bool = True
) -> dict[str, str]:
    """Build one mainland v4 form. Both variants wrap the timestamped password digest."""
    key = parse_login_public_key(public_key)
    fields = {"password": _encrypt_login_text(key, f"{password_digest},{int(time.time())}")}
    if encrypt_account:
        fields.update(account=_encrypt_login_text(key, account), encrypted="1")
    else:
        fields["account"] = account
    return fields


def discover_services(
    session: requests.Session, token: dict[str, Any], timeout: int
) -> dict[str, Any]:
    """Discover endpoints using the just-refreshed isolated HTTP session."""
    response = session.get(
        f"https://{token['api_url']}{API_ENDPOINT_SERVER_INFO}",
        timeout=timeout,
        allow_redirects=False,
    )
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        raise HTTPError from error
    if 300 <= response.status_code < 400:
        raise PyEzvizError("Service discovery redirect refused")
    result = parse_json(response)
    if meta_code(result) != 200:
        raise PyEzvizError("Error getting service URLs")
    return service_urls_from_response(result, token)


def service_urls_from_response(
    result: dict[str, Any], token: Mapping[str, object]
) -> dict[str, Any]:
    """Do not persist incomplete mainland push discovery as a usable cache."""
    mainland = token.get("brand") == "ezviz-cn"
    urls = object_section(result, "systemConfigInfo", required=mainland)
    if mainland and token.get("push_profile") == MAINLAND_CHANNEL99_PROFILE.name:
        _push_endpoint(urls)
    return {**urls, "sysConf": str(urls.get("sysConf", "")).split("|")}


class RefreshRejected(PyEzvizError):
    """The server refused this refresh or did not return a usable credential pair."""


def _header_credential(value: object) -> bool:
    # Match the printable, space-free session IDs accepted by the push transport.
    # requests' InvalidHeader can include the value: validate before persisting or sending.
    return isinstance(value, str) and re.fullmatch(r"[!-~]+", value) is not None


def validate_saved_mainland_credentials(token: Mapping[str, object]) -> None:
    if token.get("brand") == "ezviz-cn":
        for field in ("session_id", "rf_session_id"):
            value = token.get(field)
            if value is not None and not _header_credential(value):
                raise PyEzvizError("Invalid saved mainland credential fields")


def mainland_terminal_challenge(*, trusted_device: bool = False) -> EzvizAuthVerificationCode:
    # Terminal verification may involve a temporary accessToken, terminal list or SMS
    # flow. None is a login credential. Never infer a recipient from the account name.
    message = (
        "Mainland terminal verification required. The SDK can explicitly request a "
        "trusted-device code for this attempt; the owner must read and enter it."
        if trusted_device
        else "Mainland terminal verification required. Use the official app for verification; "
        "if you already have a login code, retry with its matching MFA channel."
    )
    return EzvizAuthVerificationCode(
        message,
        code=6002,
        reason="security_verification_required",
        available_channels=(4,) if trusted_device else (),
    )


def _remember_registration(token: dict[str, Any], profile: HttpProfile) -> None:
    if isinstance(profile, Channel99Profile) and profile.registration_marker is not None:
        token["push_register_json"] = profile.registration_marker


def install_login_credentials(
    token: dict[str, Any], result: dict[str, Any], *, feature_code: str
) -> str:
    """Validate the entire successful login before committing it to the shared token."""

    def required(section: dict[str, Any], key: str) -> str:
        value = section.get(key)
        if not isinstance(value, str) or not value.strip():
            raise PyEzvizError(f"Missing or invalid login field: {key}")
        return value

    mainland = token.get("brand") == "ezviz-cn"
    if mainland:
        session = user = object_section(result, "sessionInfo", required=True)
        username = required(user, "userName")
        # A mainland login stays on the origin chosen before sending credentials.
        region = token["api_url"]
    else:
        session = object_section(result, "loginSession", required=True)
        user = object_section(result, "loginUser", required=True)
        area = object_section(result, "loginArea", required=True)
        username = required(user, "username")
        region = required(area, "apiDomain")
    session_id = required(session, "sessionId")
    refresh_id = required(session, "rfSessionId")
    if mainland and not all(_header_credential(value) for value in (session_id, refresh_id)):
        raise PyEzvizError("Invalid mainland login credential fields")
    profile = profile_for_token(token)
    if mainland or isinstance(profile, Channel99Profile):
        raw_id = user.get("userId")
        user_id = str(raw_id) if type(raw_id) is int else raw_id
        if isinstance(profile, Channel99Profile):
            user_id = push_user_id(user_id, profile)
            if token.get("user_id") != user_id:
                token.pop("push_state", None)
        elif not isinstance(user_id, str) or not user_id.strip():
            raise PyEzvizError("Missing or invalid login field: userId")
        token["user_id"] = user_id
    token.update(
        session_id=session_id,
        rf_session_id=refresh_id,
        username=username,
        api_url=region,
        feature_code=feature_code,
    )
    _remember_registration(token, profile)
    # Discovery must never be saved alongside a different account or region.
    token.pop("service_urls", None)
    return session_id


def _request_refresh(
    session: requests.Session,
    host: str,
    timeout: int,
    data: dict[str, Any],
    *,
    refresh_header: str | None = None,
) -> dict[str, Any]:
    options: dict[str, Any] = (
        {"headers": {"refreshSession": refresh_header}} if refresh_header is not None else {}
    )
    response = budgeted_http_call(
        session,
        "put",
        url=f"https://{host}{API_ENDPOINT_REFRESH_SESSION_ID}",
        data=data,
        **options,
        allow_redirects=False,
        timeout=bounded_request_timeout(timeout),
    )
    if response.status_code in (401, 403):
        raise EzvizAuthTokenExpired("Token expired; login with username and password required")
    try:
        response.raise_for_status()
    except requests.HTTPError as error:
        raise HTTPError from error
    if 300 <= response.status_code < 400:
        raise RefreshRejected("Credential refresh redirect refused")
    try:
        result = parse_json(response)
    except PyEzvizError:
        raise RefreshRejected("Impossible to decode refresh response") from None
    if meta_code(result) in (401, 403):
        raise EzvizAuthTokenExpired("Token expired; login with username and password required")
    return result


def _refresh_handoff(
    session: requests.Session,
    source: str,
    result: dict[str, Any],
    timeout: int,
    data: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    """Accept one app-layer handoff without following an HTTP Location."""
    area = result.get("loginArea")
    target = vendor_api_host(area.get("apiDomain")) if isinstance(area, dict) else None
    region = result.get("fromRegion")
    if (
        target is None
        or target == source
        or not isinstance(region, str)
        or not re.fullmatch(r"[!-~]{1,128}", region)
    ):
        raise RefreshRejected("Invalid credential refresh handoff")
    try:
        result = _request_refresh(session, target, timeout, {**data, "fromRegion": region})
    except EzvizAuthTokenExpired:
        # A refusal at the destination does not invalidate the source credentials.
        raise RefreshRejected("Credential refresh handoff rejected") from None
    if meta_code(result) == 1100:
        raise RefreshRejected("Credential refresh handoff limit reached")
    return target, result


def refresh_credentials(
    session: requests.Session,
    token: dict[str, Any],
    timeout: int,
    notify: Callable[[], None],
    discover: Callable[[], Any],
    *,
    feature_code: str | None = None,
) -> None:
    """Rotate an existing login; account/password fallback belongs to the caller."""
    selected = resolve_feature_code(feature_code, FEATURE_CODE)
    validate_saved_mainland_credentials(token)
    validate_login_identity(token, feature_code=selected)
    profile = profile_for_token(token)
    source = target = token.get("api_url")
    if not isinstance(source, str) or not source:
        raise RefreshRejected("Invalid refresh API host")
    mainland = token.get("brand") == "ezviz-cn"
    data = {
        "refreshSession" if mainland else "refreshSessionId": token["rf_session_id"],
        "featureCode": selected,
        "cuName": TERMINAL_NAME_B64,
        **profile.registration,
    }
    # Only the international EZVIZ profiles opt into the app's handoff.
    source_host = vendor_api_host(source)
    if (profile is ANDROID_PROFILE or profile is WEB_PROFILE) and source_host == source.lower():
        data["checkRedirect"] = "true"
    result = _request_refresh(
        session, source, timeout, data, refresh_header=token["rf_session_id"] if mainland else None
    )
    if source_host is not None and "checkRedirect" in data and meta_code(result) == 1100:
        target, result = _refresh_handoff(session, source_host, result, timeout, data)

    code = meta_code(result)
    if mainland and code == 6002:
        raise mainland_terminal_challenge()
    if code != 200:
        error_type = PyEzvizError if is_temporary_status(code) else RefreshRejected
        raise error_type(f"Error renewing login token: {response_summary(result)}")
    try:
        info = object_section(result, "sessionInfo", required=True)
    except PyEzvizError as error:
        raise RefreshRejected("Invalid refresh credential fields") from error
    session_id, refresh_id = info.get("sessionId"), info.get("refreshSessionId")
    if (
        not isinstance(session_id, str)
        or not re.fullmatch(r"[!-~]+", session_id)
        or not isinstance(refresh_id, str)
        or not refresh_id.strip()
        or (mainland and not _header_credential(refresh_id))
    ):
        raise RefreshRejected("Invalid refresh credential fields")

    if target != source:
        token["api_url"] = target
        token.pop("service_urls", None)
    elif profile is MAINLAND_CHANNEL99_PROFILE and "service_urls" in token:
        # Repair older snapshots only after a successful credential rotation.
        try:
            _push_endpoint(token["service_urls"])
        except PyEzvizError:
            token.pop("service_urls")
    token.update(session_id=session_id, rf_session_id=refresh_id, feature_code=selected)
    _remember_registration(token, profile)
    synchronize_http_headers(session.headers, profile, session_id, scope="session")
    notify()
    if not token.get("service_urls"):
        token["service_urls"] = discover()
        notify()
