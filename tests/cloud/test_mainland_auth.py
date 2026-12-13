"""Mainland credential requests and response boundaries, without a cloud account."""

import hashlib
import json
import time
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
SERVICES = {
    "meta": {"code": 200},
    "systemConfigInfo": {"sysConf": "one|two", "pushDasDomain": "lbs.invalid", "pushDasPort": 8666},
}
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


def assert_mainland_login_headers(request, *, push):
    headers = request.headers
    for name in ("customno", "language", "lang", "ssid"):
        assert name not in headers
    assert headers["clientType"] == "3"
    assert headers["clientNo"] == "web_site"
    assert headers["clientVersion"] == "7.9.9.261119"
    assert headers["appId"] == "ys7"
    assert headers["featureCode"] == FEATURE
    if push:
        assert "sessionId" not in headers
    else:
        assert headers["sessionId"] == ""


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
    assert_mainland_login_headers(sent[1], push=push)
    form = parse_qs(sent[1].body, keep_blank_values=True)
    digest, epoch = decrypt_login_password(form.pop("password")[0]).split(",")
    assert digest == DIGEST and epoch.isdigit()
    registration = {"pushRegisterJson": ['[{"channel":99}]']} if push else {}
    account = form.pop("account")[0]
    assert decrypt_login_password(account) == "account"
    assert form == {
        "encrypted": ["1"],
        "bizType": [""],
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


@pytest.mark.parametrize("push", [False, True], ids=["ordinary", "channel99"])
def test_explicit_mainland_v3_is_one_digest_request_without_public_key(wire, monkeypatch, push):
    monkeypatch.setattr("pyezvizapi.client.check_rollout", lambda **_: pytest.fail("v3 rollout"))
    sent, replies = wire
    replies.extend([OK, SERVICES])
    client = EzvizClient(
        "account", "password", brand="ezviz-cn", login_api="v3", feature_code=FEATURE
    )
    if push:
        client.enable_channel99()
    else:
        client.login()
    assert paths(sent) == [
        ("POST", "/v3/users/login/v3"),
        ("GET", "/v3/configurations/system/info"),
    ]
    assert_mainland_login_headers(sent[0], push=push)
    assert parse_qs(sent[0].body, keep_blank_values=True) == {
        "account": ["account"],
        "password": [DIGEST],
        "featureCode": [FEATURE],
        "msgType": ["1"],
        "bizType": [""],
        "cuName": ["SGFzc2lv"],
        **({"pushRegisterJson": ['[{"channel":99}]']} if push else {}),
    }
    # Only the login POST should omit inherited headers, not the next call.
    assert sent[1].headers["sessionId"] == "first"
    for name in ("customno", "language", "lang", "ssid"):
        assert name in sent[1].headers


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


@pytest.mark.parametrize("push", [False, True])
@pytest.mark.parametrize("value", [123, True, None, ""])
def test_mainland_user_id_is_consistent_across_profiles(wire, push, value):
    _sent, replies = wire
    snapshots: list[dict[str, Any]] = []
    client = EzvizClient(
        "account", "password", brand="ezviz-cn", login_api="v3", on_token_updated=snapshots.append
    )
    replies.extend([{**OK, "sessionInfo": {**INFO, "userId": value}}, SERVICES])
    login = client.enable_channel99 if push else client.login
    if type(value) is int:
        token = login()
        assert token["user_id"] == "123"
        assert [s["user_id"] for s in snapshots] == ["123", "123"]
    else:
        with pytest.raises(PyEzvizError):
            login()
        assert not snapshots


@pytest.mark.parametrize("bad", [{}, {"pushDasDomain": "lbs.invalid", "pushDasPort": 0}])
def test_mainland_bad_push_discovery_keeps_credentials_and_recovers_on_restart(wire, bad):
    sent, replies = wire
    snapshots: list[dict[str, Any]] = []
    client = EzvizClient(
        "account", "password", brand="ezviz-cn", login_api="v3", on_token_updated=snapshots.append
    )
    invalid = {"meta": {"code": 200}, "systemConfigInfo": bad}
    replies.extend([OK, invalid])
    with pytest.raises(PyEzvizError, match="channel-99"):
        client.enable_channel99()
    assert len(snapshots) == 1 and "service_urls" not in snapshots[0]
    assert snapshots[0]["session_id"] == "first"

    # A previous release may already have persisted a bad endpoint.
    saved = {**snapshots[0], "service_urls": {**bad, "sysConf": [""]}}
    restored = EzvizClient(token=saved, on_token_updated=snapshots.append)
    replies.extend([ROTATED, SERVICES])
    token = restored.enable_channel99()
    assert paths(sent) == [
        ("POST", "/v3/users/login/v3"),
        ("GET", "/v3/configurations/system/info"),
        ("PUT", "/v3/apigateway/login"),
        ("GET", "/v3/configurations/system/info"),
    ]
    assert len(snapshots) == 3 and "service_urls" not in snapshots[1]
    assert snapshots[1]["session_id"] == "second"
    assert token["service_urls"]["pushDasDomain"] == "lbs.invalid"
    assert snapshots[2] == token


def test_mainland_ordinary_discovery_does_not_require_push(wire):
    _sent, replies = wire
    client = EzvizClient("account", "password", brand="ezviz-cn", login_api="v3")
    replies.extend([OK, {"meta": {"code": 200}, "systemConfigInfo": {"sysConf": "one|two"}}])
    token = client.login()
    assert token["service_urls"] == {"sysConf": ["one", "two"]}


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
    conn.request.assert_called_once()
    method, target = conn.request.call_args.args
    assert (method, urlsplit(target).path) == ("GET", "/v3/configurations/gray/info")
    assert parse_qs(urlsplit(target).query, keep_blank_values=True) == {
        "grayTypes": ["304,340,302634"],
        "userConfig": [""],
    }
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


@pytest.mark.parametrize(
    ("flags", "pin", "version", "wrapped"),
    [
        ({"302634": 0, "304": 1, "340": 1}, None, "v2", False),
        ({"302634": 0, "304": 0, "340": 1}, None, "v3", False),
        ({"302634": 0, "340": 1}, None, "v3", False),
        ({"302634": 0, "304": 0, "340": 2}, None, "v4", False),
        ({"302634": 0, "304": 1, "340": 1}, "v4", "v4", False),
        ({"302634": 1, "304": 1, "340": 1}, None, "v4", True),
        ({"304": 1, "340": 1}, None, "v4", True),
        ({"302634": 0, "304": False, "340": 1}, None, "v4", True),
        ({"302634": 0, "304": 0, "340": "unknown"}, None, "v4", True),
    ],
)
def test_mainland_route_precedence_from_one_batch(monkeypatch, wire, flags, pin, version, wrapped):
    monkeypatch.setattr("pyezvizapi.client.check_rollout", mainland_preflight.check_rollout)
    conn = Mock()
    conn.getresponse.return_value.status = 200
    conn.getresponse.return_value.read.return_value = json.dumps(
        {
            "meta": {"code": 200},
            "grayConfigInfos": {k: {"switchStatus": v} for k, v in flags.items()},
        }
    ).encode()
    monkeypatch.setattr(mainland_preflight, "HTTPSConnection", Mock(return_value=conn))

    sent, queue = wire
    queue.extend(([KEY] if version == "v4" else []) + [{"meta": {"code": 1226}}])
    client = EzvizClient("account", "password", brand="ezviz-cn", login_api=pin)
    with pytest.raises(EzvizLoginError, match="does not identify") as caught:
        client.login()
    assert caught.value.code == 1226 and caught.value.reason == "incorrect_credentials"
    assert paths(sent) == (
        ([("GET", "/v3/users/publickey")] if version == "v4" else [])
        + [("POST", f"/v3/users/login/{version}")]
    )
    for name in ("customno", "language", "lang", "ssid"):
        assert name not in sent[-1].headers
    form = parse_qs(sent[-1].body, keep_blank_values=True)
    assert form["bizType"] == [""] and "smsCode" not in form
    if wrapped:
        assert decrypt_login_password(form["account"][0]) == "account"
        assert form["encrypted"] == ["1"]
    else:
        assert form["account"] == ["account"] and "encrypted" not in form
    if version == "v4":
        assert decrypt_login_password(form["password"][0]).split(",")[0] == DIGEST
    else:
        assert form["password"] == [DIGEST]
    conn.request.assert_called_once()
    assert not any(queue)


@pytest.mark.parametrize(
    ("login_account", "feature", "user", "expected"),
    [
        (" account ", FEATURE, "user", "opaque +/=&? context"),
        ("other", FEATURE, "user", ""),
        ("account", "b3" * 16, "user", ""),
        ("account", FEATURE, "other-user", ""),
    ],
)
def test_rollout_context_is_persisted_only_for_the_matching_account_and_identity(
    monkeypatch,
    wire,
    login_account,
    feature,
    user,
    expected,
):
    sent, queue = wire
    lookup = Mock(return_value={"status": "rollout_checked", "rollout": "absent"})
    monkeypatch.setattr("pyezvizapi.client.check_rollout", lookup)
    stored: list[dict[str, Any]] = []
    client = EzvizClient(
        "account",
        "password",
        brand="ezviz-cn",
        feature_code=FEATURE,
        on_token_updated=stored.append,
    )
    queue.extend([KEY, {**OK, "userConfig": "opaque +/=&? context"}, SERVICES])
    client.login()
    assert stored[0]["mainland_rollout_context"]["value"] == "opaque +/=&? context"
    assert "service_urls" not in stored[0]
    assert lookup.call_args.kwargs["user_config"] == ""

    saved = json.loads(json.dumps(stored[-1]))
    saved["user_id"] = user
    lookup.reset_mock()
    # A rejected refresh triggers one caller-authorized password login. A newly
    # successful response without userConfig must not retain the old cache.
    queue.extend([(401, {}), KEY, OK, SERVICES])
    restarted = EzvizClient(login_account, "password", token=saved, feature_code=feature)
    restarted.login()
    lookup.assert_called_once()
    assert lookup.call_args.kwargs["user_config"] == expected
    assert "mainland_rollout_context" not in restarted.export_token()
    assert paths(sent)[3:] == [
        ("PUT", "/v3/apigateway/login"),
        ("GET", "/v3/users/publickey"),
        ("POST", "/v3/users/login/v4"),
        ("GET", "/v3/configurations/system/info"),
    ]


def test_cached_rollout_context_only_in_fixed_origin_query_not_in_report(monkeypatch):
    factory = Mock()
    conn = factory.return_value
    response = conn.getresponse.return_value
    response.status = 200
    response.read.return_value = b'{"meta":{"code":200},"grayConfigInfos":{}}'
    monkeypatch.setattr(mainland_preflight, "HTTPSConnection", factory)
    context = "do not print this+/&%="
    report = mainland_preflight.check_rollout(user_config=context)
    factory.assert_called_once_with(HOST, timeout=8)
    method, target = conn.request.call_args.args
    assert method == "GET"
    assert parse_qs(urlsplit(target).query) == {
        "grayTypes": ["304,340,302634"],
        "userConfig": [context],
    }
    assert report["scope"] == "saved_sdk_user_config"
    assert context not in repr(report)


@pytest.mark.parametrize(
    ("account", "feature", "user", "use_context"),
    [
        (" account ", FEATURE, "user", True),
        ("different", FEATURE, "user", False),
        ("account", "b3" * 16, "user", False),
        ("account", FEATURE, "different-user", False),
    ],
)
def test_channel99_migration_selects_login_with_only_matching_rollout_context(
    monkeypatch, wire, account, feature, user, use_context
):
    sent, queue = wire
    config = "opaque rollout context"
    lookup = Mock(
        side_effect=lambda *, timeout, user_config: {
            "status": "rollout_checked",
            "rollout": "zero" if user_config == config else "nonzero",
            "login_api_flag": "zero",
            "legacy_password_flag": "one",
        }
    )
    monkeypatch.setattr("pyezvizapi.client.check_rollout", lookup)
    # Capture the binding through an ordinary login.
    ordinary = EzvizClient("account", "password", brand="ezviz-cn", feature_code=FEATURE)
    queue.extend([KEY, {**OK, "userConfig": config}, SERVICES])
    ordinary.login()
    saved = ordinary.export_token()
    saved["user_id"] = user
    lookup.reset_mock()
    sent.clear()

    snapshots: list[dict[str, Any]] = []
    client = EzvizClient(
        account, "password", token=saved, feature_code=feature, on_token_updated=snapshots.append
    )
    if not use_context:
        queue.append(KEY)
    queue.extend([OK, SERVICES])
    client.enable_channel99()

    lookup.assert_called_once()
    assert lookup.call_args.kwargs["user_config"] == (config if use_context else "")
    expected_login = (
        [("POST", "/v3/users/login/v3")]
        if use_context
        else [("GET", "/v3/users/publickey"), ("POST", "/v3/users/login/v4")]
    )
    assert paths(sent) == [*expected_login, ("GET", "/v3/configurations/system/info")]
    assert all("sessionId" not in r.headers for r in sent[:-1])
    assert parse_qs(sent[-2].body)["pushRegisterJson"] == ['[{"channel":99}]']
    assert len(snapshots) == 2
    assert all("mainland_rollout_context" not in snapshot for snapshot in snapshots)


@pytest.mark.parametrize("changed_account", [False, True])
def test_channel99_migration_keeps_bound_rollout_through_explicit_code_retry(
    monkeypatch, wire, changed_account
):
    sent, queue = wire
    config = "opaque rollout context"
    lookup = Mock(return_value={})
    monkeypatch.setattr("pyezvizapi.client.check_rollout", lookup)
    ordinary = EzvizClient("account", "password", brand="ezviz-cn", feature_code=FEATURE)
    queue.extend([KEY, {**OK, "userConfig": config}, SERVICES])
    ordinary.login()
    lookup.reset_mock()
    sent.clear()

    snapshots: list[dict[str, Any]] = []
    client = EzvizClient(
        "account",
        "password",
        token=ordinary.export_token(),
        feature_code=FEATURE,
        on_token_updated=snapshots.append,
    )
    queue.extend([KEY, {"meta": {"code": 6002}}])
    with pytest.raises(EzvizAuthVerificationCode):
        client.enable_channel99()
    assert not snapshots
    pending = client.export_token()
    assert pending["session_id"] is None and pending["rf_session_id"] is None
    assert not {"service_urls", "user_id", "username", "mainland_rollout_context"}.intersection(
        pending
    )

    if changed_account:
        client.account = "different"
    queue.extend([KEY, OK, SERVICES])
    client.enable_channel99("001234", mfa_channel=1)
    assert [call.kwargs["user_config"] for call in lookup.call_args_list] == [
        config,
        "" if changed_account else config,
    ]
    assert paths(sent) == [
        ("GET", "/v3/users/publickey"),
        ("POST", "/v3/users/login/v4"),
        ("GET", "/v3/users/publickey"),
        ("POST", "/v3/users/login/v4"),
        ("GET", "/v3/configurations/system/info"),
    ]
    fields = parse_qs(sent[3].body)
    assert fields["smsCode"] == ["001234"] and fields["pushRegisterJson"] == ['[{"channel":99}]']
    assert all("sessionId" not in r.headers for r in sent[:-1])

    # A later rejected refresh must use only the new login's saved context.
    queue.extend([(401, {}), KEY, OK, SERVICES])
    lookup.reset_mock()
    client.login()
    lookup.assert_called_once()
    assert lookup.call_args.kwargs["user_config"] == ""


@pytest.mark.parametrize("push", [False, True], ids=["ordinary", "channel99"])
def test_trusted_terminal_requires_explicit_dispatch_and_human_code(wire, monkeypatch, push):
    conn = Mock()
    response = conn.getresponse.return_value
    response.status = 200
    response.read.return_value = b'{"meta":{"code":200,"message":"private"}}'
    factory = Mock(return_value=conn)
    monkeypatch.setattr(mainland_preflight, "HTTPSConnection", factory)
    rollout = Mock(
        return_value={
            "status": "rollout_checked",
            "rollout": "zero",
            "login_api_flag": "zero",
            "legacy_password_flag": "one",
        }
    )
    monkeypatch.setattr("pyezvizapi.client.check_rollout", rollout)
    sent, queue = wire
    snapshots: list[dict[str, Any]] = []
    client = EzvizClient(
        "account",
        "password",
        brand="ezviz-cn",
        feature_code=FEATURE,
        on_token_updated=snapshots.append,
    )
    challenge_token = "temporary+/=&%?token"
    queue.append(
        {
            **OK,
            "meta": {"code": 6002},
            "accessToken": challenge_token,
            "terminalData": {"phone": "private", "tempId": "do-not-use-this"},
        }
    )
    with pytest.raises(EzvizAuthVerificationCode) as refused:
        (client.enable_channel99 if push else client.login)()
    assert refused.value.code == 6002 and refused.value.available_channels == (4,)
    assert not refused.value.code_sent and challenge_token not in repr(refused.value)
    factory.assert_not_called()
    assert not snapshots
    assert not client.export_token()["session_id"]
    with pytest.raises(EzvizLoginError, match="No matching"):
        client.complete_mainland_terminal_login("001234")

    client.request_mainland_terminal_code()
    factory.assert_called_once()
    assert factory.call_args.args == (HOST,)
    conn.set_debuglevel.assert_called_once_with(0)
    conn.request.assert_called_once()
    method, path = conn.request.call_args.args
    assert (method, urlsplit(path).path) == ("GET", "/v3/terminals/send/creditcode")
    assert parse_qs(urlsplit(path).query) == {"accessToken": [challenge_token]}
    headers = conn.request.call_args.kwargs["headers"]
    assert headers["featureCode"] == FEATURE
    assert "sessionId" not in headers and "Authorization" not in headers
    assert not snapshots
    with pytest.raises(EzvizLoginError, match="No matching"):
        client.request_mainland_terminal_code()
    assert len(sent) == 1
    queue.extend([OK, SERVICES])
    token = client.complete_mainland_terminal_login("001234")
    assert token["session_id"] == "first"
    assert paths(sent) == [
        ("POST", "/v3/users/login/v3"),
        ("POST", "/v3/users/login/v3"),
        ("GET", "/v3/configurations/system/info"),
    ]
    field_before, field_after = (parse_qs(r.body, keep_blank_values=True) for r in sent[:2])
    assert field_before["msgType"] == ["1"]
    assert field_after == {
        **field_before,
        "msgType": ["4"],
        "bizType": ["TERMINAL_BIND"],
        "smsCode": ["001234"],
    }
    assert ("pushRegisterJson" in field_after) is push
    assert challenge_token not in repr(snapshots)
    rollout.assert_called_once()
    with pytest.raises(EzvizLoginError, match="No matching"):
        client.complete_mainland_terminal_login("001234")
    assert len(sent) == 3


@pytest.mark.parametrize(
    ("status", "body", "transport_error"),
    [
        (307, b'{"meta":{"code":200}}', None),
        (200, b'{"meta":{"code":1041,"message":"temporary-secret"}}', None),
        (200, b'{"meta":{"code":200,"code":403}}', None),
        (None, b"", TimeoutError("temporary-secret")),
    ],
)
def test_trusted_terminal_dispatch_fails_closed_and_does_not_resend(
    wire,
    monkeypatch,
    status,
    body,
    transport_error,
):
    conn = Mock()
    conn.getresponse.return_value.status = status
    conn.getresponse.return_value.read.return_value = body
    conn.request.side_effect = transport_error
    factory = Mock(return_value=conn)
    monkeypatch.setattr(mainland_preflight, "HTTPSConnection", factory)
    sent, queue = wire
    client = EzvizClient("account", "password", brand="ezviz-cn", login_api="v3")
    queue.append({"meta": {"code": 6002}, "accessToken": "temporary-secret"})
    with pytest.raises(EzvizAuthVerificationCode):
        client.login()

    with pytest.raises(EzvizLoginError, match="not confirmed") as caught:
        client.request_mainland_terminal_code()
    assert "temporary-secret" not in repr(caught.value) and caught.value.__cause__ is None
    if status == 307:
        conn.getresponse.return_value.read.assert_not_called()
    conn.close.assert_called_once_with()
    with pytest.raises(EzvizLoginError, match="No matching"):
        client.request_mainland_terminal_code()
    with pytest.raises(EzvizLoginError, match="No matching"):
        client.complete_mainland_terminal_login("001234")
    factory.assert_called_once()
    assert len(sent) == 1


@pytest.mark.parametrize("change", ["account", "close", "expiry", "invalid_token", "refresh_only"])
def test_trusted_terminal_requires_corresponding_current_password_challenge(
    wire,
    monkeypatch,
    change,
):
    factory = Mock(side_effect=AssertionError)
    monkeypatch.setattr(mainland_preflight, "HTTPSConnection", factory)
    sent, queue = wire
    if change == "refresh_only":
        client = EzvizClient(
            "account",
            "password",
            login_api="v3",
            token={
                "brand": "ezviz-cn",
                "api_url": HOST,
                "session_id": "old",
                "rf_session_id": "rf",
            },
        )
    else:
        client = EzvizClient("account", "password", brand="ezviz-cn", login_api="v3")
    token = "temporary\nsecret" if change == "invalid_token" else "temporary-secret"
    queue.append({"meta": {"code": 6002}, "accessToken": token})
    with pytest.raises(EzvizAuthVerificationCode) as caught:
        client.login()
    if change in ("invalid_token", "refresh_only"):
        assert caught.value.available_channels == ()
    elif change == "account":
        client.account = "different"
    elif change == "close":
        client.close_session()
    else:
        expired = time.monotonic() + 360
        monkeypatch.setattr(time, "monotonic", lambda: expired)
    with pytest.raises(EzvizLoginError, match="No matching"):
        client.request_mainland_terminal_code()
    assert len(sent) == 1
    factory.assert_not_called()


def test_trusted_terminal_failed_code_does_not_silently_request_or_resubmit(wire, monkeypatch):
    dispatch = Mock()
    monkeypatch.setattr("pyezvizapi.client.send_trusted_terminal_request", dispatch)
    sent, queue = wire
    queue.extend(
        [
            {"meta": {"code": 6002}, "accessToken": "first-challenge"},
            {"meta": {"code": 6002}, "accessToken": "another-challenge"},
        ]
    )
    client = EzvizClient("account", "password", brand="ezviz-cn", login_api="v3")
    with pytest.raises(EzvizAuthVerificationCode):
        client.login()
    client.request_mainland_terminal_code()
    with pytest.raises(EzvizAuthVerificationCode) as refused:
        client.complete_mainland_terminal_login("001234")
    assert refused.value.available_channels == ()
    with pytest.raises(EzvizLoginError, match="No matching"):
        client.complete_mainland_terminal_login("001234")
    with pytest.raises(EzvizLoginError, match="No matching"):
        client.request_mainland_terminal_code()
    dispatch.assert_called_once()
    assert len(sent) == 2
