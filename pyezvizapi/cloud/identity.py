"""Validate application-owned identities without changing process-wide defaults."""

from collections.abc import Mapping
import re
from typing import Literal, TypedDict

from pyezvizapi.constants import FEATURE_CODE
from pyezvizapi.exceptions import PyEzvizError

Brand = Literal["ezviz", "beansview"]


def resolve_brand(token: Mapping[str, object], requested: Brand | None = None) -> Brand:
    """Bind a fresh login to a preset; never relabel an existing token."""
    saved = token.get("brand", "ezviz")
    if saved not in ("ezviz", "beansview") or requested not in (None, "ezviz", "beansview"):
        raise PyEzvizError("Unknown account brand; expected ezviz or beansview")
    if token and requested is not None and saved != requested:
        raise PyEzvizError("Token belongs to a different brand; start a fresh login without it")
    if requested == "beansview" or saved == "beansview":
        if token.get("push_profile") is not None or token.get("push_state") is not None:
            raise PyEzvizError("Beans View tokens cannot carry EZVIZ channel-99 push state")
        return "beansview"
    return "ezviz"


def require_ezviz_push(token: Mapping[str, object]) -> None:
    """The traced channel-99 registration and native identity are EZVIZ-only."""
    if resolve_brand(token) != "ezviz":
        raise PyEzvizError("Channel-99 push is not supported for Beans View accounts")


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
