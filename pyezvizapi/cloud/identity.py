"""Validate application-owned identities without changing process-wide defaults."""

from collections.abc import Mapping
import re
from typing import Literal, NamedTuple, TypedDict

from pyezvizapi.constants import (
    ANDROID_PROFILE,
    BEANSVIEW_CHANNEL99_PROFILE,
    BEANSVIEW_PROFILE,
    FEATURE_CODE,
    MAINLAND_API_HOST,
    MAINLAND_CHANNEL99_PROFILE,
    MAINLAND_PROFILE,
    WEB_PROFILE,
    Channel99Profile,
    HttpProfile,
)
from pyezvizapi.exceptions import EzvizPushFatalError, PyEzvizError

Brand = Literal["ezviz", "beansview", "ezviz-cn"]
LoginApi = Literal["v3", "v4", "v5", "v6"]
_SelectedLoginApi = Literal["auto", "v3", "v4", "v5", "v6"]


class _BrandProfiles(NamedTuple):
    http: HttpProfile
    push: Channel99Profile


_PROFILES: dict[Brand, _BrandProfiles] = {
    "ezviz": _BrandProfiles(WEB_PROFILE, ANDROID_PROFILE),
    "beansview": _BrandProfiles(BEANSVIEW_PROFILE, BEANSVIEW_CHANNEL99_PROFILE),
    "ezviz-cn": _BrandProfiles(MAINLAND_PROFILE, MAINLAND_CHANNEL99_PROFILE),
}


_JAVA_TRIM = "".join(map(chr, range(0x21)))


def mainland_account_input(account: str) -> str:
    """Mirror Java String.trim() in the mainland Android password screen."""
    return account.strip(_JAVA_TRIM)


def resolve_brand(token: Mapping[str, object], requested: Brand | None = None) -> Brand:
    """Bind a fresh login to a preset; never relabel an existing token."""
    saved = token.get("brand", "ezviz")
    if saved not in ("ezviz", "beansview", "ezviz-cn") or (
        requested is not None and requested not in ("ezviz", "beansview", "ezviz-cn")
    ):
        raise PyEzvizError("Unknown account brand; expected ezviz, beansview or ezviz-cn")
    if token and requested is not None and saved != requested:
        raise PyEzvizError("Token belongs to a different brand; start a fresh login without it")
    brand: Brand = requested or saved
    # A tagged record is never legacy web state, even if the outer markers were lost.
    state = token.get("push_state")
    if isinstance(state, dict) and "account_brand" in state and state["account_brand"] != brand:
        raise EzvizPushFatalError(
            "Saved push state belongs to a different or unknown account brand"
        )
    marker = token.get("push_profile")
    if brand == "ezviz-cn" and token and token.get("api_url") != MAINLAND_API_HOST:
        raise PyEzvizError("Mainland credentials require api.ys7.com")
    if marker != _PROFILES[brand].push.name and (
        (brand != "ezviz" and (marker is not None or state is not None))
        or marker in (BEANSVIEW_CHANNEL99_PROFILE.name, MAINLAND_CHANNEL99_PROFILE.name)
    ):
        raise PyEzvizError("Channel-99 profile does not match the account brand")
    return brand


def login_api_for_brand(brand: Brand, requested: LoginApi | None) -> _SelectedLoginApi:
    """Never infer a weaker password route from a network or verification failure."""
    if brand == "ezviz-cn":
        if requested is not None and requested not in ("v3", "v4"):
            raise PyEzvizError("Mainland login_api must be v4 or explicitly v3")
        return requested or "auto"
    if requested is not None and requested not in ("v5", "v6"):
        raise PyEzvizError("login_api must be v5 or v6")
    return requested or "v6"


def channel99_profile(token: Mapping[str, object]) -> Channel99Profile:
    """Select only the push contract traced for this account's brand."""
    return _PROFILES[resolve_brand(token)].push


def profile_for_token(token: Mapping[str, object]) -> HttpProfile:
    """Select the ordinary or push-enabled HTTP identity for this account."""
    profiles = _PROFILES[resolve_brand(token)]
    return profiles.push if token.get("push_profile") == profiles.push.name else profiles.http


def has_channel99_login(token: Mapping[str, object]) -> bool:
    """An ordinary HTTP login, even a branded one, has not registered for push."""
    return token.get("push_profile") == channel99_profile(token).name


def resolve_feature_code(feature_code: str | None, default: str) -> str:
    """Select a validated explicit installation identity or the legacy host code."""
    if feature_code is None:
        return default
    if not isinstance(feature_code, str) or re.fullmatch(r"[0-9a-f]{32}", feature_code) is None:
        raise PyEzvizError("Client feature code must be 32 lowercase hexadecimal characters")
    return feature_code


class IdentityOptions(TypedDict, total=False):
    """Optional identity keyword shared by SDK-owned child transports."""

    feature_code: str


def feature_code_options(feature_code: str | None) -> IdentityOptions:
    """Forward non-default identities without changing legacy factory call shapes."""
    return (
        {}
        if feature_code is None or feature_code == FEATURE_CODE
        else {"feature_code": feature_code}
    )
