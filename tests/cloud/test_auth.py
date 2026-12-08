from __future__ import annotations

from hashlib import md5
from typing import Any

import pytest
import requests

from pyezvizapi.client import EzvizClient
from pyezvizapi.cloud.auth import encrypt_login_password, fetch_login_public_key
from pyezvizapi.constants import FEATURE_CODE, REQUEST_HEADER
from pyezvizapi.exceptions import EzvizAuthTokenExpired, EzvizAuthVerificationCode, PyEzvizError
from tests.conftest import LOGIN_PUBLIC_KEY, decrypt_login_password


def _response(payload: dict[str, Any], *, status_code: int = 200) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp._content = __import__("json").dumps(payload).encode()
    resp.url = "https://api.example.test/path"
    return resp


def test_client_init_with_token_sets_session_header() -> None:
    client = EzvizClient(token={"session_id": "session-id", "api_url": "apiieu.ezvizlife.com"})

    assert client._session.headers["sessionId"] == "session-id"
    assert client.export_token() == {"session_id": "session-id", "api_url": "apiieu.ezvizlife.com"}


def test_export_token_returns_independent_snapshot() -> None:
    client = EzvizClient(token={"session_id": "session-id", "api_url": "apiieu.ezvizlife.com"})

    client._token["push_state"] = {"device": {"id": "original"}}
    exported = client.export_token()
    exported["session_id"] = "changed"
    exported["push_state"]["device"]["id"] = "changed"

    assert client.export_token()["session_id"] == "session-id"
    assert client.export_token()["push_state"]["device"]["id"] == "original"


def test_close_session_resets_requests_session_and_default_headers() -> None:
    client = EzvizClient(token={"session_id": "session-id", "api_url": "apiieu.ezvizlife.com"})

    client.close_session()

    assert client._session.headers["sessionId"] == REQUEST_HEADER["sessionId"]
    assert client._session.headers["clientType"] == REQUEST_HEADER["clientType"]


def test_login_refreshes_existing_token(monkeypatch) -> None:
    client = EzvizClient(
        token={
            "session_id": "old-session",
            "rf_session_id": "old-refresh",
            "api_url": "apiieu.ezvizlife.com",
        }
    )
    captured: dict[str, Any] = {}

    def fake_put(**kwargs: Any) -> requests.Response:
        captured.update(kwargs)
        return _response(
            {
                "meta": {"code": 200},
                "sessionInfo": {
                    "sessionId": "new-session",
                    "refreshSessionId": "new-refresh",
                },
            }
        )

    monkeypatch.setattr(client._session, "put", fake_put)
    monkeypatch.setattr(client, "_get_service_urls", lambda: {"pushAddr": "push.example.test"})

    token = client.login()

    assert captured["data"] == {
        "refreshSessionId": "old-refresh",
        "featureCode": FEATURE_CODE,
        "cuName": "SGFzc2lv",
        "checkRedirect": "true",
    }
    assert token["session_id"] == "new-session"
    assert token["rf_session_id"] == "new-refresh"
    assert token["feature_code"] == FEATURE_CODE
    assert token["service_urls"] == {"pushAddr": "push.example.test"}
    assert client._session.headers["sessionId"] == "new-session"


def test_login_refresh_uses_existing_service_urls(monkeypatch) -> None:
    client = EzvizClient(
        token={
            "session_id": "old-session",
            "rf_session_id": "old-refresh",
            "api_url": "apiieu.ezvizlife.com",
            "service_urls": {"pushAddr": "existing.example.test"},
        }
    )

    def fake_put(**kwargs: Any) -> requests.Response:
        return _response(
            {
                "meta": {"code": 200},
                "sessionInfo": {
                    "sessionId": "new-session",
                    "refreshSessionId": "new-refresh",
                },
            }
        )

    monkeypatch.setattr(client._session, "put", fake_put)
    monkeypatch.setattr(
        client,
        "_get_service_urls",
        lambda: pytest.fail("service URLs should not be fetched when already present"),
    )

    assert client.login()["service_urls"] == {"pushAddr": "existing.example.test"}


@pytest.mark.parametrize("status", [401, 403])
@pytest.mark.parametrize("http_status", [False, True])
def test_login_refresh_expired_without_credentials_raises(monkeypatch, status, http_status) -> None:
    client = EzvizClient(
        token={
            "session_id": "old-session",
            "rf_session_id": "old-refresh",
            "api_url": "apiieu.ezvizlife.com",
        }
    )
    refusal = (
        _response({}, status_code=status) if http_status else _response({"meta": {"code": status}})
    )
    monkeypatch.setattr(client._session, "put", lambda **kwargs: refusal)

    with pytest.raises(EzvizAuthTokenExpired):
        client.login()


@pytest.mark.parametrize("http_status,code", [(200, 401), (200, 403), (401, None), (403, None)])
def test_login_refresh_fallback_keeps_mfa_code(monkeypatch, http_status, code) -> None:
    client = EzvizClient(
        account="user@example.test",
        password="secret",
        token={
            "session_id": "old-session",
            "rf_session_id": "old-refresh",
            "api_url": "apiieu.ezvizlife.com",
        },
    )
    monkeypatch.setattr(
        client._session,
        "put",
        lambda **kwargs: _response({"meta": {"code": code}}, status_code=http_status),
    )
    captured: dict[str, Any] = {}

    def fake_post(**kwargs: Any) -> requests.Response:
        captured.update(kwargs)
        return _response(
            {
                "meta": {"code": 200},
                "loginSession": {
                    "sessionId": "session-id",
                    "rfSessionId": "refresh-id",
                },
                "loginUser": {"username": "internal-user"},
                "loginArea": {"apiDomain": "apiieu.ezvizlife.com"},
            }
        )

    monkeypatch.setattr(client._session, "post", fake_post)
    monkeypatch.setattr(client, "get_service_urls", lambda: {})

    client.login(sms_code=123456)

    assert captured["data"]["msgType"] == "3"
    assert captured["data"]["smsCode"] == "123456"


def test_login_with_credentials_posts_hashed_password_and_stores_token(monkeypatch) -> None:
    client = EzvizClient(account="user@example.test", password="secret", url="eu")
    captured: dict[str, Any] = {}

    def fake_post(**kwargs: Any) -> requests.Response:
        captured.update(kwargs)
        return _response(
            {
                "meta": {"code": 200},
                "loginSession": {
                    "sessionId": "session-id",
                    "rfSessionId": "refresh-id",
                },
                "loginUser": {"username": "internal-user"},
                "loginArea": {"apiDomain": "apiieu.ezvizlife.com"},
            }
        )

    monkeypatch.setattr(client._session, "post", fake_post)
    monkeypatch.setattr(client, "get_service_urls", lambda: {"pushAddr": "push.example.test"})

    token = client.login()

    assert captured["url"] == "https://apiieu.ezvizlife.com/v3/users/login/v6"
    assert captured["data"]["account"] == "user@example.test"
    digest, epoch = decrypt_login_password(captured["data"]["password"]).split(",")
    assert digest == md5(b"secret").hexdigest()
    assert epoch.isdigit()
    assert captured["data"]["msgType"] == "0"
    assert token == {
        "session_id": "session-id",
        "rf_session_id": "refresh-id",
        "username": "internal-user",
        "api_url": "apiieu.ezvizlife.com",
        "feature_code": FEATURE_CODE,
        "service_urls": {"pushAddr": "push.example.test"},
    }


def test_login_with_sms_code_sets_mfa_payload(monkeypatch) -> None:
    client = EzvizClient(account="user@example.test", password="secret")
    captured: dict[str, Any] = {}

    def fake_post(**kwargs: Any) -> requests.Response:
        captured.update(kwargs)
        return _response(
            {
                "meta": {"code": 200},
                "loginSession": {
                    "sessionId": "session-id",
                    "rfSessionId": "refresh-id",
                },
                "loginUser": {"username": "internal-user"},
                "loginArea": {"apiDomain": "apiieu.ezvizlife.com"},
            }
        )

    monkeypatch.setattr(client._session, "post", fake_post)
    monkeypatch.setattr(client, "get_service_urls", lambda: {})

    client.login(sms_code=123456)

    assert captured["data"]["msgType"] == "3"
    assert captured["data"]["bizType"] == "TERMINAL_BIND"
    assert captured["data"]["smsCode"] == "123456"


def test_login_with_sms_code_keeps_code_after_region_redirect(monkeypatch) -> None:
    client = EzvizClient(account="user@example.test", password="secret", url="eu")
    posts: list[dict[str, Any]] = []

    def fake_post(**kwargs: Any) -> requests.Response:
        posts.append(kwargs)
        if len(posts) == 1:
            return _response(
                {"meta": {"code": 1100}, "loginArea": {"apiDomain": "apiisgp.ezvizlife.com"}}
            )
        return _response(
            {
                "meta": {"code": 200},
                "loginSession": {
                    "sessionId": "session-id",
                    "rfSessionId": "refresh-id",
                },
                "loginUser": {"username": "internal-user"},
                "loginArea": {"apiDomain": "apiisgp.ezvizlife.com"},
            }
        )

    monkeypatch.setattr(client._session, "post", fake_post)
    monkeypatch.setattr(client, "get_service_urls", lambda: {})
    monkeypatch.setattr(client, "send_mfa_code", lambda: pytest.fail("must not request a new code"))

    client.login(sms_code=123456)

    assert len(posts) == 2
    assert posts[1]["url"] == "https://apiisgp.ezvizlife.com/v3/users/login/v6"
    assert posts[1]["data"]["msgType"] == "3"
    assert posts[1]["data"]["smsCode"] == "123456"


def test_login_mfa_required_sends_code_and_raises(monkeypatch) -> None:
    client = EzvizClient(account="user@example.test", password="secret")
    send_calls = 0

    monkeypatch.setattr(client._session, "post", lambda **kwargs: _response({"meta": {"code": 6002}}))

    def fake_send_mfa_code() -> bool:
        nonlocal send_calls
        send_calls += 1
        return True

    monkeypatch.setattr(client, "send_mfa_code", fake_send_mfa_code)

    with pytest.raises(EzvizAuthVerificationCode):
        client.login()

    assert send_calls == 1


def test_send_mfa_code_success_and_failure(monkeypatch) -> None:
    client = EzvizClient(account="user@example.test", password="secret")
    calls: list[dict[str, Any]] = []

    def fake_post(**kwargs: Any) -> requests.Response:
        calls.append(kwargs)
        return _response({"meta": {"code": 200}})

    monkeypatch.setattr(requests.Session, "post", lambda _session, **kwargs: fake_post(**kwargs))

    assert client.send_mfa_code() is True
    assert calls[0]["data"] == {"from": "user@example.test", "bizType": "TERMINAL_BIND"}
    assert calls[0]["allow_redirects"] is False

    monkeypatch.setattr(requests.Session, "post", lambda _session, **kwargs: _response({"meta": {"code": 500}}))

    with pytest.raises(PyEzvizError, match="Could not request MFA code"):
        client.send_mfa_code()


def test_logout_deletes_session_and_closes_local_session(monkeypatch) -> None:
    client = EzvizClient(token={"session_id": "session-id", "api_url": "apiieu.ezvizlife.com"})
    captured: dict[str, Any] = {}
    closed = False

    def fake_delete(**kwargs: Any) -> requests.Response:
        captured.update(kwargs)
        return _response({"meta": {"code": 200}})

    def fake_close_session() -> None:
        nonlocal closed
        closed = True

    monkeypatch.setattr(client._session, "delete", fake_delete)
    monkeypatch.setattr(client, "close_session", fake_close_session)

    assert client.logout() is True
    assert captured["url"] == "https://apiieu.ezvizlife.com/v3/users/logout/v2"
    assert captured["timeout"] == 25
    assert closed is True


def test_mainland_logout_refuses_redirect_without_treating_its_body_as_success(monkeypatch):
    client = EzvizClient(token={"brand": "ezviz-cn", "session_id": "test", "api_url": "api.ys7.com"})
    calls = []

    def fake_delete(**kwargs):
        calls.append(kwargs)
        return _response({"meta": {"code": 200}}, status_code=307)

    monkeypatch.setattr(client._session, "delete", fake_delete)
    with pytest.raises(PyEzvizError, match="redirect"):
        client.logout()
    assert [(call["url"], call["allow_redirects"]) for call in calls] == [
        ("https://api.ys7.com/v3/users/logout/v2", False),
    ]


def test_logout_returns_false_for_non_ok_meta_and_still_closes(monkeypatch) -> None:
    client = EzvizClient(token={"session_id": "session-id", "api_url": "apiieu.ezvizlife.com"})
    closed = False

    def fake_delete(**kwargs: Any) -> requests.Response:
        return _response({"meta": {"code": 500}})

    def fake_close_session() -> None:
        nonlocal closed
        closed = True

    monkeypatch.setattr(client._session, "delete", fake_delete)
    monkeypatch.setattr(client, "close_session", fake_close_session)

    assert client.logout() is False
    assert closed is True


def test_logout_treats_401_as_already_invalid(monkeypatch) -> None:
    client = EzvizClient(token={"session_id": "session-id", "api_url": "apiieu.ezvizlife.com"})

    def fake_delete(**kwargs: Any) -> requests.Response:
        return _response({"meta": {"code": 401}}, status_code=401)

    monkeypatch.setattr(client._session, "delete", fake_delete)
    monkeypatch.setattr(client, "close_session", lambda: pytest.fail("401 logout should not close again"))

    assert client.logout() is True


def test_logout_wraps_invalid_json(monkeypatch) -> None:
    client = EzvizClient(token={"session_id": "session-id", "api_url": "apiieu.ezvizlife.com"})
    resp = requests.Response()
    resp.status_code = 200
    resp._content = b"not-json"
    resp.url = "https://api.example.test/logout"

    monkeypatch.setattr(client._session, "delete", lambda **kwargs: resp)

    with pytest.raises(PyEzvizError, match="Impossible to decode response"):
        client.logout()


def test_prepared_request_uses_rotated_header_on_retry(monkeypatch):
    client = EzvizClient(token={"session_id": "old", "api_url": "api.example.test"})
    prepared = client._session.prepare_request(requests.Request("GET", "https://api.example.test/path"))
    sent = []

    def send(request, **kwargs):
        sent.append(request.headers["sessionId"])
        return _response({}, status_code=401 if len(sent) == 1 else 200)

    def login():
        client._session.headers["sessionId"] = "rotated"

    monkeypatch.setattr(client._session, "send", send)
    monkeypatch.setattr(client, "login", login)
    assert client._send_prepared(prepared).status_code == 200
    assert sent == ["old", "rotated"]


def test_polling_retry_uses_refreshed_region_and_headers(monkeypatch):
    client = EzvizClient(token={"session_id": "old", "api_url": "old.invalid"})
    sent = []

    def request(**kwargs):
        sent.append((kwargs["url"], client._session.headers["sessionId"]))
        return _response({"meta": {"code": 200}}, status_code=401 if len(sent) == 1 else 200)

    def login():
        client._token["api_url"] = "new.invalid"
        client._token["session_id"] = "rotated"
        client._session.headers["sessionId"] = "rotated"

    monkeypatch.setattr(client._session, "request", request)
    monkeypatch.setattr(client, "login", login)
    client._request_json("GET", "/path?raw=%2F")
    assert sent == [("https://old.invalid/path?raw=%2F", "old"),
                    ("https://new.invalid/path?raw=%2F", "rotated")]


def _login_ok() -> requests.Response:
    return _response(
        {
            "meta": {"code": 200},
            "loginSession": {"sessionId": "session-id", "rfSessionId": "refresh-id"},
            "loginUser": {"username": "internal-user"},
            "loginArea": {"apiDomain": "apiieu.ezvizlife.com"},
        }
    )


def test_encrypt_login_password_wraps_digest_and_epoch() -> None:
    wrapped = encrypt_login_password(LOGIN_PUBLIC_KEY, "0123abcd", now=1_794_937_000.9)

    assert decrypt_login_password(wrapped) == "0123abcd,1794937000"
    assert "\n" not in wrapped


def test_encrypt_login_password_rejects_invalid_key() -> None:
    with pytest.raises(PyEzvizError, match="Invalid login public key"):
        encrypt_login_password("not-a-key", "0123abcd")


def test_fetch_login_public_key_reads_key_and_rejects_errors(monkeypatch) -> None:
    session = requests.Session()
    calls: list[dict[str, Any]] = []

    def fake_get(**kwargs: Any) -> requests.Response:
        calls.append(kwargs)
        return _response({"meta": {"code": 200}, "publicKey": "a2V5"})

    monkeypatch.setattr(session, "get", fake_get)
    assert fetch_login_public_key(session, "apiieu.ezvizlife.com", 5) == "a2V5"
    assert calls[0]["url"] == "https://apiieu.ezvizlife.com/v3/users/publickey"

    monkeypatch.setattr(session, "get", lambda **kwargs: _response({"meta": {"code": 500}}))
    with pytest.raises(PyEzvizError, match="Login public key unavailable"):
        fetch_login_public_key(session, "apiieu.ezvizlife.com", 5)


def test_login_explicit_v5_does_not_fetch_public_key(monkeypatch) -> None:
    client = EzvizClient(account="user@example.test", password="secret", url="eu", login_api="v5")
    captured: dict[str, Any] = {}

    def no_key(*args: Any, **kwargs: Any) -> str:
        raise requests.ConnectionError("offline")

    def fake_post(**kwargs: Any) -> requests.Response:
        captured.update(kwargs)
        return _login_ok()

    monkeypatch.setattr("pyezvizapi.client.fetch_login_public_key", no_key)
    monkeypatch.setattr(client._session, "post", fake_post)
    monkeypatch.setattr(client, "get_service_urls", lambda: {})

    client.login()

    assert captured["url"] == "https://apiieu.ezvizlife.com/v3/users/login/v5"
    assert captured["data"]["password"] == md5(b"secret").hexdigest()


def test_login_reports_v6_credential_rejection(monkeypatch) -> None:
    client = EzvizClient(account="user@example.test", password="secret")
    monkeypatch.setattr(
        client._session,
        "post",
        lambda **kwargs: _response({"meta": {"code": 1226, "message": "rejected"}}),
    )

    with pytest.raises(PyEzvizError, match="Incorrect username or password"):
        client.login()
