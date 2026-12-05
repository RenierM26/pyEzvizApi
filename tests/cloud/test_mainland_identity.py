"""Offline checks for the mainland account and its saved push identity."""

from copy import deepcopy
import hashlib

import pytest
import requests

from pyezvizapi.client import EzvizClient
from pyezvizapi.cloud.token import push_user_id, validated_push_serial
from pyezvizapi.constants import MAINLAND_CHANNEL99_PROFILE, WEB_PROFILE
from pyezvizapi.exceptions import EzvizPushFatalError, PyEzvizError
from pyezvizapi.push.longlink.profile import synchronize_http_headers

FEATURE = "34" * 16
SERIAL = f"MOBILE:ys7:user:{FEATURE}".encode()
STATE = {"identity": hashlib.sha256(SERIAL).hexdigest(), "account_brand": "ezviz-cn"}
SAVED = {
    "brand": "ezviz-cn",
    "api_url": "api.ys7.com",
    "push_profile": MAINLAND_CHANNEL99_PROFILE.name,
    "session_id": "synthetic",
    "feature_code": FEATURE,
    "service_urls": {"pushDasDomain": "broker.example.invalid"},
    "user_id": "user",
    "push_state": STATE,
}


def test_mainland_default_and_restored_profile_without_changing_international_default():
    assert EzvizClient(brand="ezviz-cn").export_token()["api_url"] == "api.ys7.com"
    assert EzvizClient().export_token()["api_url"] == "apiieu.ezvizlife.com"
    restored = EzvizClient(token=deepcopy(SAVED), feature_code=FEATURE).export_token()
    assert (
        validated_push_serial(restored, MAINLAND_CHANNEL99_PROFILE, feature_code=FEATURE) == SERIAL
    )


@pytest.mark.parametrize(
    "options",
    [
        {"brand": "ezviz-cn", "url": "eu"},
        {"brand": "ezviz-cn", "url": "api.ys7.com.example.invalid"},
        {"brand": "ezviz-cn", "token": {"api_url": "api.ys7.com"}},
        {"brand": "ezviz-cn", "login_api": "v6"},
        {"brand": "ezviz", "login_api": "v3"},
        {"token": {**SAVED, "brand": "ezviz"}},
        {"token": {**SAVED, "api_url": "example.invalid"}},
        {"token": {**SAVED, "push_profile": "android-channel99"}},
    ],
)
def test_wrong_host_login_version_or_token_profile_fails_before_transport(monkeypatch, options):
    monkeypatch.setattr(requests, "session", lambda: pytest.fail("created HTTP transport"))
    with pytest.raises(PyEzvizError):
        EzvizClient(feature_code=FEATURE, **options)


@pytest.mark.parametrize(
    "changes",
    [
        {"push_state": {"identity": STATE["identity"]}},
        {"push_state": {**STATE, "identity": "wrong"}},
        {"brand": "ezviz", "push_profile": "android-channel99"},
    ],
)
def test_native_ys7_serial_match_alone_does_not_authorize_cross_profile_keys(changes):
    with pytest.raises(EzvizPushFatalError):
        EzvizClient(token={**SAVED, **changes}, feature_code=FEATURE)


def test_mainland_native_user_id_boundary():
    assert push_user_id("a" * 32, MAINLAND_CHANNEL99_PROFILE) == "a" * 32
    with pytest.raises(PyEzvizError, match="native field limit"):
        push_user_id("a" * 33, MAINLAND_CHANNEL99_PROFILE)


def test_orphaned_mainland_state_does_not_downgrade_to_an_unmarked_web_token(monkeypatch):
    token = {k: v for k, v in SAVED.items() if k not in ("brand", "push_profile")}
    monkeypatch.setattr(requests, "session", lambda: pytest.fail("created HTTP transport"))
    with pytest.raises(EzvizPushFatalError, match="brand"):
        EzvizClient(token=token, feature_code=FEATURE)


def test_repurposed_session_drops_mainland_only_headers():
    session = requests.Session()
    synchronize_http_headers(session.headers, MAINLAND_CHANNEL99_PROFILE, scope="profile")
    session.headers["X-Endpoint"] = "keep"
    synchronize_http_headers(session.headers, WEB_PROFILE, scope="profile")
    assert "clientName" not in session.headers
    assert session.headers["X-Endpoint"] == "keep"
