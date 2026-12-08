"""Shared persisted token schema and channel-99 boundary validation.

Tokens are partial during login. Validate the fields required by each operation
at its boundary; a TypedDict alone is not runtime validation.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any, NotRequired, TypedDict

from pyezvizapi.cloud.identity import (
    Brand,
    channel99_profile,
    has_channel99_login,
    resolve_feature_code,
)
from pyezvizapi.constants import (
    ANDROID_PROFILE,
    BEANSVIEW_CHANNEL99_PROFILE,
    FEATURE_CODE,
    MAINLAND_CHANNEL99_PROFILE,
    Channel99Profile,
)
from pyezvizapi.exceptions import EzvizAuthTokenExpired, EzvizPushFatalError, PyEzvizError


class ServiceUrls(TypedDict):
    """Service URLs present in the EZVIZ auth token.

    Attributes:
        pushAddr: Legacy hostname retained for token compatibility.
        pushDasDomain: Channel-99 LBS hostname.
        pushDasPort: Channel-99 LBS port.
    """

    pushAddr: NotRequired[str]
    pushDasDomain: NotRequired[str]
    pushDasPort: NotRequired[int | str]


class ClientToken(TypedDict):
    """Typed shape for the Ezviz client token."""

    session_id: NotRequired[str | None]
    rf_session_id: NotRequired[str | None]
    username: NotRequired[str | None]
    api_url: str
    brand: NotRequired[Brand]
    feature_code: NotRequired[str]
    hardware_code: NotRequired[str]
    push_profile: NotRequired[str]
    push_register_json: NotRequired[str]
    push_state: NotRequired[dict[str, Any]]
    user_id: NotRequired[str]
    service_urls: NotRequired[dict[str, Any]]
    mainland_rollout_context: NotRequired[dict[str, str]]


def _hostname(value: Any) -> str:
    """Validate saved DNS names/IP literals without attempting network access."""
    if not isinstance(value, str) or not value or any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise PyEzvizError("Invalid channel-99 hostname")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        encoded = value.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise PyEzvizError("Invalid channel-99 hostname") from error
    labels = encoded.removesuffix(".").split(".")
    if len(encoded.removesuffix(".")) > 253 or any(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) is None
        for label in labels
    ):
        raise PyEzvizError("Invalid channel-99 hostname")
    return encoded


def _push_endpoint(urls: Any) -> tuple[str, int]:
    """Reject malformed saved discovery before starting a background worker."""
    if not isinstance(urls, dict):
        raise PyEzvizError("Invalid channel-99 service discovery")
    host = _hostname(urls.get("pushDasDomain"))
    value = urls.get("pushDasPort", 8666)
    if type(value) not in (int, str):
        raise PyEzvizError("Invalid channel-99 service port")
    try:
        port = int(value)
    except ValueError as error:
        raise PyEzvizError("Invalid channel-99 service port") from error
    if not 1 <= port <= 65535:
        raise PyEzvizError("Invalid channel-99 service port")
    return host, port


def push_user_id(value: object, profile: Channel99Profile) -> str:
    """Require an account ID representable in this Android app's native namespace."""
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9_.-]+", value) is None:
        raise PyEzvizError("Invalid channel-99 user ID")
    if profile in (BEANSVIEW_CHANNEL99_PROFILE, MAINLAND_CHANNEL99_PROFILE) and len(value) > 32:
        raise PyEzvizError("User ID exceeds the native field limit for this profile")
    return value


def _push_serial(
    user_id: Any, profile: Channel99Profile = ANDROID_PROFILE, *, feature_code: str | None = None
) -> bytes:
    """Validate the account component and native subserial length bound."""
    user_id = push_user_id(user_id, profile)
    selected = resolve_feature_code(feature_code, FEATURE_CODE)
    serial = f"MOBILE:{profile.app_type}:{user_id}:{selected}".encode("ascii")
    if len(serial) > 127:
        raise PyEzvizError("Channel-99 user ID exceeds protocol limit")
    return serial


def validate_feature_code(token: dict[str, Any], *, feature_code: str | None = None) -> None:
    """Reject saved channel-99 credentials bound to a different selected identity."""
    expected = resolve_feature_code(feature_code, FEATURE_CODE)
    if has_channel99_login(token) and token.get("feature_code") != expected:
        raise EzvizAuthTokenExpired(
            "Channel-99 host feature code changed or is missing; "
            "create a fresh login without the old token or push state"
        )


def validate_push_token(token: dict[str, Any], *, feature_code: str | None = None) -> None:
    """Require a complete saved push token, including its discovered endpoint."""
    validated_push_serial(token, channel99_profile(token), feature_code=feature_code)


def validated_push_serial(
    token: dict[str, Any],
    profile: Channel99Profile,
    *,
    feature_code: str | None = None,
    require_discovery: bool = True,
) -> bytes:
    """Validate saved state before network I/O; return the exact native subserial."""
    if channel99_profile(token) is not profile or token.get("push_profile") != profile.name:
        raise EzvizAuthTokenExpired(
            "Push identity changed; migrate with EzvizClient.enable_channel99()"
        )
    validate_login_identity(token, feature_code=feature_code)
    if not all(token.get(key) for key in ("user_id", "feature_code", "session_id", "api_url")):
        raise PyEzvizError("Channel-99 login metadata is incomplete; migrate the login first")
    if require_discovery or "service_urls" in token:
        _push_endpoint(token.get("service_urls", {}))
    if ":" in _hostname(token["api_url"]):
        raise PyEzvizError("IPv6 API hosts are not supported")
    if (
        not isinstance(token["session_id"], str)
        or re.fullmatch(r"[!-~]+", token["session_id"]) is None
    ):
        raise PyEzvizError("Invalid channel-99 session ID")
    return _push_serial(token["user_id"], profile, feature_code=feature_code)


def validate_login_identity(token: dict[str, Any], *, feature_code: str | None = None) -> None:
    """Check saved keys before login/refresh without requiring cached discovery."""
    validate_feature_code(token, feature_code=feature_code)
    if not has_channel99_login(token):
        return
    profile = channel99_profile(token)
    state = token.get("push_state", {})
    if not isinstance(state, dict):
        raise PyEzvizError("Invalid saved push state")
    if state and profile is MAINLAND_CHANNEL99_PROFILE and "account_brand" not in state:
        raise EzvizPushFatalError(
            "Saved push state belongs to a different or unknown account brand"
        )
    # Branded profiles have no legacy key records. Never try keys copied from EZVIZ,
    # another account or installation (or keys without their binding).
    if state and (
        profile in (BEANSVIEW_CHANNEL99_PROFILE, MAINLAND_CHANNEL99_PROFILE) or "identity" in state
    ):
        serial = _push_serial(token.get("user_id"), profile, feature_code=feature_code)
        if state.get("identity") != hashlib.sha256(serial).hexdigest():
            raise EzvizPushFatalError("Saved push state belongs to a different or unknown identity")
