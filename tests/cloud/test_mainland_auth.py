"""Mainland credential requests and response boundaries, without a cloud account."""

import hashlib
import json
from typing import Any
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from pyezvizapi.client import EzvizClient
from pyezvizapi.cloud import mainland_preflight
from pyezvizapi.cloud.auth import discover_services, fetch_login_public_key
from pyezvizapi.exceptions import (
    EzvizAuthVerificationCode,
    EzvizLoginError,
    HTTPError,
    PyEzvizError,
)
from tests.conftest import LOGIN_PUBLIC_KEY, decrypt_login_password

HOST = "api.ys7.com"
FEATURE = "a1" * 16
KEY = {"meta": {"code": 200}, "publicKey": LOGIN_PUBLIC_KEY}
INFO = {"sessionId": "first", "rfSessionId": "rf1", "userId": "user", "userName": "username"}
OK = {"meta": {"code": 200}, "sessionInfo": INFO}
SERVICES = {"meta": {"code": 200}, "systemConfigInfo": {"sysConf": "one|two"}}
ROTATED_INFO = {"sessionId": "second", "refreshSessionId": "rf2"}
ROTATED = {"meta": {"code": 200}, "sessionInfo": ROTATED_INFO}
DIGEST = hashlib.md5(b"password", usedforsecurity=False).hexdigest()


@pytest.fixture
def wire(monkeypatch):
    monkeypatch.setattr("pyezvizapi.client.fetch_login_public_key", fetch_login_public_key)
    sent: list[requests.PreparedRequest] = []
    replies: list[Any] = []

    def send(_session, request, **kwargs):
        assert urlsplit(request.url).hostname == HOST
        assert kwargs.get("allow_redirects") is False
        sent.append(request)
        assert replies, "unexpected HTTP request"
        payload = replies.pop(0)
        response = requests.Response()
        response.status_code, payload = payload if isinstance(payload, tuple) else (200, payload)
        response._content = json.dumps(payload).encode()  # noqa: SLF001
        response.url = request.url
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    return sent, replies


def paths(sent):
    return [(r.method, urlsplit(r.url).path) for r in sent]


@pytest.mark.parametrize("push", [True, False], ids=["channel99", "ordinary"])
def test_mainland_login_and_restart_rotate_on_same_origin(wire, push, monkeypatch):
    sent, replies = wire
    snapshots: list[dict[str, Any]] = []
    client = EzvizClient(
        "account",
        "password",
        brand="ezviz-cn",
        feature_code=FEATURE,
        on_token_updated=snapshots.append,
    )
    replies.extend([KEY, {**OK, "redirectInfos": {"domain": "other.invalid"}}, SERVICES])
    token = client.enable_channel99() if push else client.login()
    assert paths(sent) == [
        ("GET", "/v3/users/publickey"),
        ("POST", "/v3/users/login/v4"),
        ("GET", "/v3/configurations/system/info"),
    ]
    form = parse_qs(sent[1].body)
    digest, epoch = decrypt_login_password(form.pop("password")[0]).split(",")
    assert digest == DIGEST and epoch.isdigit()
    registration = {"pushRegisterJson": ['[{"channel":"99"}]']} if push else {}
    account = form.pop("account")[0]
    assert decrypt_login_password(account) == "account"
    assert form == {
        "encrypted": ["1"],
        "featureCode": [FEATURE],
        "msgType": ["1"],
        "cuName": ["SGFzc2lv"],
        **registration,
    }
    assert all(r.headers["appId"] == "ys7" and not urlsplit(r.url).query for r in sent)
    assert len(snapshots) == 2 and "service_urls" not in snapshots[0]
    assert token["brand"] == "ezviz-cn" and token["api_url"] == HOST
    assert token["user_id"] == "user" and token["username"] == "username"
    assert token["session_id"] == "first" and token["rf_session_id"] == "rf1"
    assert sent[2].headers["sessionId"] == "first"
    if push:
        assert token["push_register_json"] == registration["pushRegisterJson"][0]
    else:
        assert "push_register_json" not in token and "push_profile" not in token

    monkeypatch.setattr(
        "pyezvizapi.client.check_rollout", lambda **_: pytest.fail("refresh rollout")
    )
    restored = EzvizClient(token=json.loads(json.dumps(token)), feature_code=FEATURE)
    replies.append(ROTATED)
    rotated = restored.login()
    assert paths(sent)[3:] == [("PUT", "/v3/apigateway/login")]
    assert sent[-1].headers["refreshSession"] == "rf1"
    assert parse_qs(sent[-1].body) == {
        "refreshSession": ["rf1"],
        "cuName": ["SGFzc2lv"],
        "featureCode": [FEATURE],
        **registration,
    }
    assert rotated["session_id"] == "second" and rotated["rf_session_id"] == "rf2"
    replies.append(SERVICES)
    restored.get_service_urls()
    assert "refreshSession" not in sent[-1].headers
    assert sent[-1].headers["sessionId"] == "second"


@pytest.mark.parametrize("version", ["v3", "v4"])
@pytest.mark.parametrize("account", ["13800000000", "+8613800000000", "example@invalid.test"])
def test_mainland_account_matches_android_trim_only(wire, version, account):
    sent, replies = wire
    replies.extend(([KEY] if version == "v4" else []) + [{"meta": {"code": 1226}}])
    client = EzvizClient(f" \t{account}\r\n", " password ", brand="ezviz-cn", login_api=version)
    with pytest.raises(EzvizLoginError) as exc:
        client.enable_channel99()
    assert exc.value.code == 1226
    assert paths(sent) == (
        ([("GET", "/v3/users/publickey")] if version == "v4" else [])
        + [("POST", f"/v3/users/login/{version}")]
    )
    form = parse_qs(sent[-1].body)
    digest = hashlib.md5(b" password ", usedforsecurity=False).hexdigest()
    if version == "v4":
        assert decrypt_login_password(form["account"][0]) == account
        assert decrypt_login_password(form["password"][0]).split(",")[0] == digest
    else:
        assert form["account"] == [account]
        assert form["password"] == [digest]
    assert not client.export_token()["session_id"]


def test_explicit_mainland_v3_is_one_digest_request_without_public_key(wire, monkeypatch):
    monkeypatch.setattr("pyezvizapi.client.check_rollout", lambda **_: pytest.fail("v3 rollout"))
    sent, replies = wire
    replies.extend([OK, SERVICES])
    client = EzvizClient("account", "password", brand="ezviz-cn", login_api="v3")
    client.login()
    assert paths(sent) == [
        ("POST", "/v3/users/login/v3"),
        ("GET", "/v3/configurations/system/info"),
    ]
    assert parse_qs(sent[0].body)["password"] == [DIGEST]


@pytest.mark.parametrize(
    ("replies", "expected_error", "attempts"),
    [
        ([(404, {})], HTTPError, 1),
        ([{"meta": {"code": 200}, "publicKey": "not a key"}], PyEzvizError, 1),
        ([(302, KEY)], PyEzvizError, 1),
        ([KEY, (404, {})], HTTPError, 2),
        ([KEY, (307, OK)], EzvizLoginError, 2),
        (
            [KEY, {"meta": {"code": 1100}, "loginArea": {"apiDomain": "other.invalid"}}],
            EzvizLoginError,
            2,
        ),
        (
            [KEY, {"meta": {"code": 1302}, "redirectInfos": {"domain": "other.invalid"}}],
            EzvizLoginError,
            2,
        ),
    ],
)
def test_refuse_redirect_or_downgrade_after_failure(wire, replies, expected_error, attempts):
    sent, queue = wire
    queue.extend(replies)
    client = EzvizClient("account", "password", brand="ezviz-cn")
    with pytest.raises(expected_error):
        client.login()
    assert len(sent) == attempts and paths(sent)[-1][1] in (
        "/v3/users/publickey",
        "/v3/users/login/v4",
    )
    assert not client.export_token()["session_id"] and client.export_token()["api_url"] == HOST


def test_mainland_terminal_challenge_does_not_install_temporary_session_or_guess_recipient(wire):
    sent, replies = wire
    snapshots: list[dict[str, Any]] = []
    client = EzvizClient("account", "password", brand="ezviz-cn", on_token_updated=snapshots.append)
    replies.extend(
        [
            KEY,
            {
                **OK,
                "meta": {"code": 6002},
                "accessToken": "temporary-secret",
                "terminalData": {"needTerminalValidate": True, "tempId": "temporary-id"},
            },
        ]
    )
    before = client.export_token()
    with pytest.raises(EzvizAuthVerificationCode) as caught:
        client.login()
    assert caught.value.code == 6002 and not caught.value.code_sent
    assert caught.value.reason == "security_verification_required"
    assert "temporary" not in str(caught.value)
    assert client.export_token() == before and not snapshots and len(sent) == 2
    with pytest.raises(EzvizAuthVerificationCode):
        client.send_mfa_code()
    assert len(sent) == 2
    replies.extend([KEY, OK, SERVICES])
    client.login("001234", mfa_channel=1)
    fields = parse_qs(sent[3].body)
    assert fields["smsCode"] == ["001234"] and fields["msgType"] == ["1"]
    assert fields["bizType"] == ["TERMINAL_BIND"]


@pytest.mark.parametrize("missing", ["userName", "userId", "sessionId", "rfSessionId"])
def test_mainland_malformed_success_never_partially_installs_credentials(wire, missing):
    sent, replies = wire
    snapshot: list[dict[str, Any]] = []
    client = EzvizClient("account", "password", brand="ezviz-cn", on_token_updated=snapshot.append)
    before = client.export_token()
    replies.extend([KEY, {**OK, "sessionInfo": {k: v for k, v in INFO.items() if k != missing}}])
    with pytest.raises(PyEzvizError):
        client.login()
    assert len(sent) == 2 and not snapshot and client.export_token() == before


def test_refresh_challenge_neither_persists_temporary_pair_nor_retries_password(wire):
    sent, replies = wire
    saved = {"api_url": HOST, "brand": "ezviz-cn", "session_id": "old", "rf_session_id": "refresh"}
    client = EzvizClient("account", "password", token=saved)
    replies.append({**ROTATED, "meta": {"code": 6002}})
    with pytest.raises(EzvizAuthVerificationCode) as caught:
        client.login()
    assert caught.value.code == 6002 and not caught.value.code_sent
    assert paths(sent) == [("PUT", "/v3/apigateway/login")]
    assert client.export_token() == saved


def test_unwrappable_account_fails_before_post_without_plaintext_fallback(wire):
    sent, replies = wire
    replies.append(KEY)
    client = EzvizClient("a" * 1024, "password", brand="ezviz-cn")
    with pytest.raises(PyEzvizError, match="wrap login field"):
        client.enable_channel99()
    assert paths(sent) == [("GET", "/v3/users/publickey")]


def test_answering_refresh_challenge_posts_supplied_code_to_login(wire):
    sent, replies = wire
    saved = {"api_url": HOST, "brand": "ezviz-cn", "session_id": "old", "rf_session_id": "refresh"}
    client = EzvizClient("account", "password", token=saved)
    replies.extend([{**ROTATED, "meta": {"code": 6002}}, KEY, OK, SERVICES])
    with pytest.raises(EzvizAuthVerificationCode):
        client.login()
    client.login("001234")
    assert paths(sent) == [
        ("PUT", "/v3/apigateway/login"),
        ("GET", "/v3/users/publickey"),
        ("POST", "/v3/users/login/v4"),
        ("GET", "/v3/configurations/system/info"),
    ]
    fields = parse_qs(sent[2].body)
    assert fields["smsCode"] == ["001234"] and fields["msgType"] == ["1"]


@pytest.mark.parametrize("operation", ["login", "refresh"])
@pytest.mark.parametrize("field", ["session", "refresh"])
def test_mainland_bad_header_credential_rejected_before_install(wire, operation, field):
    sent, replies = wire
    snapshots: list[dict[str, Any]] = []
    if operation == "login":
        key = "sessionId" if field == "session" else "rfSessionId"
        client = EzvizClient(
            "account", "password", brand="ezviz-cn", on_token_updated=snapshots.append
        )
        replies.extend([KEY, {**OK, "sessionInfo": {**INFO, key: "secret\nmarker"}}])
    else:
        key = "sessionId" if field == "session" else "refreshSessionId"
        saved = {"api_url": HOST, "brand": "ezviz-cn", "session_id": "old", "rf_session_id": "rf"}
        client = EzvizClient(token=saved, on_token_updated=snapshots.append)
        replies.append({**ROTATED, "sessionInfo": {**ROTATED_INFO, key: "secret\nmarker"}})
    before = client.export_token()
    with pytest.raises(PyEzvizError, match="credential fields") as caught:
        client.login()
    assert "secret" not in str(caught.value)
    assert client.export_token() == before and not snapshots
    assert len(sent) == (2 if operation == "login" else 1)


@pytest.mark.parametrize("key", ["session_id", "rf_session_id"])
def test_bad_saved_header_credential_rejected_locally(wire, key):
    saved = {"api_url": HOST, "brand": "ezviz-cn", "session_id": "sid", "rf_session_id": "rf"}
    with pytest.raises(PyEzvizError, match="credential fields") as caught:
        EzvizClient(token={**saved, key: " secret"}).login()
    assert "secret" not in str(caught.value)
    assert not wire[0]


def test_discovery_401_does_not_recursively_refresh(wire):
    sent, replies = wire
    snapshots: list[dict[str, Any]] = []
    client = EzvizClient("account", "password", brand="ezviz-cn", on_token_updated=snapshots.append)
    replies.extend([KEY, OK, (401, {})])
    with pytest.raises(HTTPError):
        client.login()
    assert len(sent) == 3 and len(snapshots) == 1
    assert snapshots[0]["session_id"] == "first" and "service_urls" not in snapshots[0]


@pytest.mark.parametrize("payload", [(302, SERVICES), {"meta": {"code": 200}}])
def test_worker_discovery_refuses_redirect_and_missing_config(wire, payload):
    sent, replies = wire
    replies.append(payload)
    with requests.Session() as session, pytest.raises(PyEzvizError):
        discover_services(session, {"api_url": HOST, "brand": "ezviz-cn"}, 1)
    assert paths(sent) == [("GET", "/v3/configurations/system/info")]


def test_missing_discovery_configuration_is_not_persisted_as_success(wire):
    _sent, replies = wire
    snapshots: list[dict[str, Any]] = []
    client = EzvizClient("account", "password", brand="ezviz-cn", on_token_updated=snapshots.append)
    replies.extend([KEY, OK, {"meta": {"code": 200}}])
    with pytest.raises(PyEzvizError, match="systemConfigInfo"):
        client.login()
    assert len(snapshots) == 1 and "service_urls" not in client.export_token()


@pytest.mark.parametrize(
    ("response", "wrapped"),
    [
        ('{"meta":{"code":200},"grayConfigInfos":{"302634":{"switchStatus":"0"}}}', False),
        ('{"meta":{"code":200},"grayConfigInfos":{"302634":{"switchStatus":2}}}', True),
        ('{"meta":{"code":200},"grayConfigInfos":{}}', True),
        ('{"meta":{"code":200},"grayConfigInfos":{"302634":{"switchStatus":false}}}', True),
        (
            '{"meta":{"code":200},"grayConfigInfos":{"302634":{"switchStatus":1,"switchStatus":0}}}',
            True,
        ),
        (None, True),
    ],
)
def test_v4_automatically_selects_one_form(monkeypatch, wire, response, wrapped):
    monkeypatch.setattr("pyezvizapi.client.check_rollout", mainland_preflight.check_rollout)
    factory = Mock()
    conn = factory.return_value
    reply = conn.getresponse.return_value
    if response is None:
        conn.request.side_effect = TimeoutError
    else:
        reply.status = 200
        reply.read.return_value = response.encode()
    monkeypatch.setattr(mainland_preflight, "HTTPSConnection", factory)
    sent, replies = wire
    replies.extend([KEY, {"meta": {"code": 1226}}])
    client = EzvizClient(" account ", "password", brand="ezviz-cn", timeout=2)
    with pytest.raises(EzvizLoginError) as exc:
        client.enable_channel99()
    assert exc.value.code == 1226
    factory.assert_called_once_with(HOST, timeout=2)
    conn.request.assert_called_once_with(
        "GET",
        "/v3/configurations/gray/info?grayTypes=302634&userConfig=",
        headers={"Accept": "application/json"},
    )
    conn.close.assert_called_once_with()
    assert paths(sent) == [("GET", "/v3/users/publickey"), ("POST", "/v3/users/login/v4")]
    form = parse_qs(sent[-1].body)
    if wrapped:
        assert decrypt_login_password(form["account"][0]) == "account"
        assert form["encrypted"] == ["1"]
    else:
        assert form["account"] == ["account"] and "encrypted" not in form
    digest, epoch = decrypt_login_password(form["password"][0]).split(",")
    assert digest == DIGEST and epoch.isdigit()
    assert "pushRegisterJson" in form
