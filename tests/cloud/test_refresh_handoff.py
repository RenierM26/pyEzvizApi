"""International saved-session routing, expiry, and persistence."""

from copy import deepcopy
from typing import Any
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from pyezvizapi.client import EzvizClient
from pyezvizapi.cloud.auth import RefreshRejected
from pyezvizapi.cloud.deadline import request_deadline
from pyezvizapi.cloud.endpoints import API_ENDPOINT_REFRESH_SESSION_ID, API_ENDPOINT_SERVER_INFO
from pyezvizapi.constants import FEATURE_CODE
from pyezvizapi.exceptions import HTTPError, PyEzvizError
from tests.cloud.test_auth import _response

SOURCE = "apiieu.ezvizlife.com"
DESTINATION = "apiivn.ezvizlife.com"
SUCCESS = {
    "meta": {"code": 200},
    "sessionInfo": {"sessionId": "new-session", "refreshSessionId": "new-refresh"},
}


def saved_token(*, channel99=False, host=SOURCE) -> dict[str, Any]:
    saved: dict[str, Any] = {
        "session_id": "old-session",
        "rf_session_id": "old-refresh",
        "feature_code": FEATURE_CODE,
        "api_url": host,
        "service_urls": {"pushDasDomain": "old-lbs.invalid"},
    }
    if channel99:
        saved.update(
            push_profile="android-channel99",
            username="synthetic-alias",
            user_id="synthetic-id",
            push_state={"device_id": "00" * 32},
        )
    return saved


def handoff(*, domain: Any = DESTINATION, region: Any = "eu") -> dict[str, Any]:
    # Credentials in a 1100 envelope must not be installed from the old region.
    return {
        "meta": {"code": "1100"},
        "fromRegion": region,
        "loginArea": {"apiDomain": domain},
        "sessionInfo": {"sessionId": "ignore-session", "refreshSessionId": "ignore-refresh"},
    }


@pytest.mark.parametrize("channel99", [False, True])
@pytest.mark.parametrize("discovery_status", [200, 401])
def test_handoff_persists_target_credentials_before_discovery(
    monkeypatch, channel99, discovery_status
):
    calls = []
    snapshots: list[dict[str, Any]] = []
    saved = saved_token(channel99=channel99)

    def send(_session, request, **kwargs):
        url = urlsplit(request.url)
        assert kwargs["allow_redirects"] is False
        calls.append((request.method, url.hostname, url.path))
        if request.method == "GET":
            assert len(snapshots) == 1
            assert snapshots[0]["api_url"] == DESTINATION and "service_urls" not in snapshots[0]
            assert request.headers["sessionId"] == "new-session"
            return _response(
                {"meta": {"code": 200}, "systemConfigInfo": {"pushDasDomain": "new-lbs.invalid"}},
                status_code=discovery_status,
            )
        assert request.method == "PUT"
        assert not snapshots
        form = {
            "refreshSessionId": ["old-refresh"],
            "featureCode": [FEATURE_CODE],
            "cuName": ["SGFzc2lv"],
            "checkRedirect": ["true"],
        }
        if channel99:
            form.update(
                pushRegisterJson=['[{"channel":99}]'],
                pushExtJson=['{"language":"","protoVer":"2"}'],
            )
        if url.hostname != SOURCE:
            form["fromRegion"] = ["eu"]
        assert parse_qs(request.body) == form
        assert request.headers["sessionId"] == "old-session"
        if len(calls) == 1:
            return _response(handoff(domain=f"https://{DESTINATION.upper()}/"))
        assert len(calls) == 2
        return _response(SUCCESS)

    monkeypatch.setattr(requests.Session, "send", send)
    client = EzvizClient(token=saved, on_token_updated=snapshots.append)
    if discovery_status == 200:
        assert client.login()["service_urls"]["pushDasDomain"] == "new-lbs.invalid"
        assert len(snapshots) == 2
    else:
        with pytest.raises(HTTPError):
            client.login()
        assert len(snapshots) == 1  # Discovery may fail, but must not cause another login.
        assert "service_urls" not in client.export_token()

    assert calls == [
        ("PUT", SOURCE, API_ENDPOINT_REFRESH_SESSION_ID),
        ("PUT", DESTINATION, API_ENDPOINT_REFRESH_SESSION_ID),
        ("GET", DESTINATION, API_ENDPOINT_SERVER_INFO),
    ]
    assert snapshots[0]["session_id"] == "new-session"
    assert snapshots[0]["rf_session_id"] == "new-refresh"
    if channel99:
        assert snapshots[0]["push_state"] == saved["push_state"]
        assert snapshots[0]["push_register_json"] == '[{"channel":99}]'


def test_direct_discovery_keeps_saved_session_refresh_on_http_401(monkeypatch):
    calls = []

    def send(_session, request, **kwargs):
        path = urlsplit(request.url).path
        calls.append((request.method, path, request.headers["sessionId"]))
        assert kwargs["allow_redirects"] is False
        if len(calls) == 1:
            return _response({}, status_code=401)
        if request.method == "PUT":
            return _response(SUCCESS)
        return _response(
            {"meta": {"code": 200}, "systemConfigInfo": {"pushDasDomain": "new-lbs.invalid"}}
        )

    monkeypatch.setattr(requests.Session, "send", send)
    client = EzvizClient(token=saved_token())
    assert client.get_service_urls()["pushDasDomain"] == "new-lbs.invalid"
    assert calls == [
        ("GET", API_ENDPOINT_SERVER_INFO, "old-session"),
        ("PUT", API_ENDPOINT_REFRESH_SESSION_ID, "old-session"),
        ("GET", API_ENDPOINT_SERVER_INFO, "new-session"),
    ]


@pytest.mark.parametrize(
    "domain,region",
    [
        ("evil.invalid", "eu"),
        ("apiivn.ezvizlife.com.evil.invalid", "eu"),
        ("https://apiivn.ezvizlife.com@evil.invalid", "eu"),
        ("http://apiivn.ezvizlife.com", "eu"),
        ("apiivn.ezvizlife.com:443", "eu"),
        ("https://apiivn.ezvizlife.com/path", "eu"),
        ("https://apiivn.ezvizlife.com/?id=1", "eu"),
        (SOURCE, "eu"),
        (None, "eu"),
        (DESTINATION, None),
        (DESTINATION, ""),
        (DESTINATION, "eu\r\n"),
    ],
)
def test_never_sends_credentials_to_invalid_handoff(monkeypatch, domain, region):
    response = _response(handoff(domain=domain, region=region))
    send = Mock(return_value=response)
    monkeypatch.setattr(requests.Session, "send", send)
    persist = Mock()
    client = EzvizClient("user", "password", token=saved_token(), on_token_updated=persist)
    before = client.export_token()

    with pytest.raises(RefreshRejected, match="Invalid credential refresh handoff"):
        client.login()

    assert send.call_count == 1
    persist.assert_not_called()
    assert client.export_token() == before


@pytest.mark.parametrize(
    "profile",
    [{"brand": "beansview"}, {"api_url": "private-proxy.invalid"}],
)
def test_handoff_not_enabled_for_untraced_profile_or_custom_origin(monkeypatch, profile):
    send = Mock(return_value=_response(handoff()))
    monkeypatch.setattr(requests.Session, "send", send)
    client = EzvizClient(token={**saved_token(), **profile})
    before = client.export_token()

    with pytest.raises(RefreshRejected):
        client.login()

    assert send.call_count == 1
    assert parse_qs(send.call_args.args[0].body)["cuName"] == ["SGFzc2lv"]
    assert "checkRedirect" not in parse_qs(send.call_args.args[0].body)
    assert client.export_token() == before


@pytest.mark.parametrize(
    "status,body,error",
    [
        (200, handoff(domain="apiius.ezvizlife.com"), RefreshRejected),
        (200, {"meta": {"code": 401}}, RefreshRejected),
        (403, {}, RefreshRejected),
        (503, SUCCESS, HTTPError),
        (200, {"meta": {"code": 429}}, PyEzvizError),
        (200, {"meta": {"code": 200}}, RefreshRejected),
        (
            200,
            {**SUCCESS, "sessionInfo": {"sessionId": "bad\nsession", "refreshSessionId": "rf"}},
            RefreshRejected,
        ),
        (307, handoff(domain="apiius.ezvizlife.com"), RefreshRejected),
    ],
)
def test_failed_target_handoff_does_not_commit_or_fall_back(monkeypatch, status, body, error):
    result = _response(body, status_code=status)
    result.headers["Location"] = "https://location.invalid/"
    send = Mock(side_effect=[_response(handoff()), result])
    monkeypatch.setattr(requests.Session, "send", send)
    persist = Mock()
    client = EzvizClient(
        "user", "password", token=saved_token(channel99=True), on_token_updated=persist
    )
    before = deepcopy(client.export_token())

    with pytest.raises(error):
        client.login()

    assert send.call_count == 2
    assert all(call.kwargs["allow_redirects"] is False for call in send.call_args_list)
    persist.assert_not_called()
    assert client.export_token() == before


def test_first_hop_http_redirect_does_not_trigger_business_handoff(monkeypatch):
    response = _response(handoff(), status_code=307)
    response.headers["Location"] = f"https://{DESTINATION}/"
    send = Mock(return_value=response)
    monkeypatch.setattr(requests.Session, "send", send)
    with pytest.raises(RefreshRejected, match="redirect refused"):
        EzvizClient(token=saved_token()).login()
    assert send.call_count == 1
    assert send.call_args.kwargs["allow_redirects"] is False


def test_handoff_obeys_remaining_bootstrap_deadline(monkeypatch):
    clock = [1.0]
    seen = []

    def send(_session, request, **kwargs):
        assert request.method == "PUT"
        seen.append(kwargs["timeout"].total)
        clock[0] += 2
        return _response(handoff() if len(seen) == 1 else SUCCESS)

    monkeypatch.setattr(requests.Session, "send", send)
    client = EzvizClient(token=saved_token(), on_token_updated=Mock())
    with pytest.raises(TimeoutError), request_deadline(4, lambda: clock[0]):
        client.login()

    assert seen == [3, 1]
    # The target response arrived, so persist it before discovery checks the deadline.
    assert client.export_token()["api_url"] == DESTINATION
