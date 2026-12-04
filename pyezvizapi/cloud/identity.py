"""Validate application-owned identities without changing process-wide defaults."""

from collections.abc import Mapping
import re
from typing import Literal, TypedDict

from pyezvizapi.constants import (
    ANDROID_PROFILE,
    BEANSVIEW_CHANNEL99_PROFILE,
    FEATURE_CODE,
    Channel99Profile,
)
from pyezvizapi.exceptions import PyEzvizError

Brand = Literal["ezviz", "beansview"]


def resolve_brand(token: Mapping[str, object], requested: Brand | None = None) -> Brand:
    """Bind a fresh login to a preset; never relabel an existing token."""
    saved = token.get("brand", "ezviz")
    if saved not in ("ezviz", "beansview") or requested not in (None, "ezviz", "beansview"):
        raise PyEzvizError("Unknown account brand; expected ezviz or beansview")
    if token and requested is not None and saved != requested:
        raise PyEzvizError("Token belongs to a different brand; start a fresh login without it")
    marker = token.get("push_profile")
    if requested == "beansview" or saved == "beansview":
        if marker != BEANSVIEW_CHANNEL99_PROFILE.name and (
            marker is not None or token.get("push_state") is not None
        ):
            raise PyEzvizError("Beans View push state requires the Beans View channel-99 profile")
        return "beansview"
    if marker == BEANSVIEW_CHANNEL99_PROFILE.name:
        raise PyEzvizError("Beans View channel-99 login requires the Beans View account brand")
    return "ezviz"


def channel99_profile(token: Mapping[str, object]) -> Channel99Profile:
    """Select only the push contract traced for this account's brand."""
    return BEANSVIEW_CHANNEL99_PROFILE if resolve_brand(token) == "beansview" else ANDROID_PROFILE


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
