"""Credential-free diagnostics keep both input strings and response bodies private."""

import json
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest

from pyezvizapi.cli import mainland_diagnostic as diag
from pyezvizapi.cloud import mainland_preflight as preflight
from tests.conftest import LOGIN_PUBLIC_KEY


@pytest.mark.parametrize(
    ("left", "right", "trim_equal", "kinds"),
    [
        (" padded@invalid.test ", "padded@invalid.test", True, ("email_like", "email_like")),
        ("012345", "+86012345", False, ("digits_only", "phone_plus86")),
        ("name", "\u00a0name", False, ("other", "other")),
    ],
)
def test_offline_report(monkeypatch, capsys, left, right, trim_equal, kinds):
    monkeypatch.setattr(preflight, "HTTPSConnection", Mock(side_effect=AssertionError))
    monkeypatch.setattr(diag.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(diag, "getpass", Mock(side_effect=[left, right]))
    assert diag.main(["--compare-inputs"]) == 0
    text = capsys.readouterr().out
    assert left not in text and right not in text
    result = json.loads(text)
    assert result["identical_after_android_trim"] is trim_equal
    assert result["identical_as_entered"] is False
    assert (result["v3_kind"], result["v4_kind"]) == kinds


def test_no_echo_fallback(monkeypatch, capsys):
    monkeypatch.setattr(diag.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(diag, "getpass", Mock(side_effect=diag.GetPassWarning("private")))
    assert diag.main(["--compare-inputs"]) == 1
    assert json.loads(capsys.readouterr().out) == {"status": "hidden_input_unavailable"}


@pytest.mark.parametrize(
    ("http", "body", "status"),
    [
        (
            200,
            json.dumps({"publicKey": LOGIN_PUBLIC_KEY, "meta": {"code": 200}}).encode(),
            "rsa_key_received",
        ),
        (200, b'{"publicKey":"private","meta":{"code":200}}', "invalid_key"),
        (200, b'{"message":"private","meta":{"code":1226}}', "key_unavailable"),
        (200, b"private", "invalid_response"),
        (200, b"x" * 16385, "oversized_response"),
        (302, b"private", "http_rejected"),
    ],
)
def test_online_report(monkeypatch, capsys, http, body, status):
    factory = Mock()
    conn = factory.return_value
    response = conn.getresponse.return_value
    response.status = http
    response.getheader.side_effect = {"Age": None, "Date": "Thu, 01 Jan 1970 00:00:01 GMT"}.get
    response.read.return_value = body
    monkeypatch.setattr(preflight, "HTTPSConnection", factory)
    monkeypatch.setattr(diag, "getpass", Mock(side_effect=AssertionError))
    monkeypatch.setattr(preflight.time, "time", lambda: 7)
    assert diag.main(["--check-key"]) == (0 if status == "rsa_key_received" else 1)
    factory.assert_called_once_with("api.ys7.com", timeout=8)
    conn.request.assert_called_once_with(
        "GET", "/v3/users/publickey", headers={"Accept": "application/json"}
    )
    conn.close.assert_called_once_with()
    if http == 200:
        response.read.assert_called_once_with(16385)
    else:
        response.read.assert_not_called()
    output = capsys.readouterr().out
    assert "private" not in output and LOGIN_PUBLIC_KEY not in output
    result = json.loads(output)
    assert result["status"] == status and result["local_minus_http_date_seconds"] == 6
    if status == "rsa_key_received":
        assert result["rsa_bits"] > 0


@pytest.mark.parametrize(
    ("date", "age"), [(None, None), ("invalid", None), ("Thu, 01 Jan 1970 00:00:01 GMT", "62")]
)
def test_no_clock_claim_without_fresh_date(date, age):
    assert preflight._clock_hint(date, age, 0) is None  # noqa: SLF001


@pytest.mark.parametrize(
    ("body", "status", "rollout"),
    [
        ({"grayConfigInfos": {"302634": {"switchStatus": "0"}}}, "rollout_checked", "zero"),
        ({"grayConfigInfos": {"302634": {"switchStatus": 2}}}, "rollout_checked", "nonzero"),
        ({"grayConfigInfos": {"302634": {"switchStatus": "-1"}}}, "invalid_response", None),
        ({"grayConfigInfos": {}}, "rollout_checked", "absent"),
        ({"grayConfigInfos": {"123": {"switchStatus": "private"}}}, "rollout_checked", "absent"),
        ({"grayConfigInfos": []}, "invalid_response", None),
        ({}, "invalid_response", None),
        ({"grayConfigInfos": {"302634": None}}, "invalid_response", None),
        ({"grayConfigInfos": {"302634": {}}}, "invalid_response", None),
        ({"grayConfigInfos": {"302634": {"switchStatus": "private"}}}, "invalid_response", None),
        ({"grayConfigInfos": {"302634": {"switchStatus": True}}}, "invalid_response", None),
        ({"grayConfigInfos": {"302634": {"switchStatus": 2147483648}}}, "invalid_response", None),
        ({"meta": {"code": 1226}}, "lookup_rejected", None),
        ({"meta": {}}, "invalid_response", None),
    ],
)
def test_rollout_is_anonymous_and_redacted(monkeypatch, capsys, body, status, rollout):
    factory = Mock()
    conn = factory.return_value
    response = conn.getresponse.return_value
    response.status = 200
    response.read.return_value = json.dumps(
        {"meta": {"code": 200}, "unrelated": "private", **body}
    ).encode()
    monkeypatch.setattr(preflight, "HTTPSConnection", factory)
    monkeypatch.setattr(diag, "getpass", Mock(side_effect=AssertionError))
    assert diag.main(["--check-rollout"]) == (0 if rollout else 1)
    factory.assert_called_once_with("api.ys7.com", timeout=8)
    conn.request.assert_called_once()
    method, path = conn.request.call_args.args
    assert method == "GET" and urlsplit(path).path == "/v3/configurations/gray/info"
    assert parse_qs(urlsplit(path).query, keep_blank_values=True) == {
        "grayTypes": ["304,340,302634"],
        "userConfig": [""],
    }
    headers = conn.request.call_args.kwargs["headers"]
    assert headers["appId"] == "ys7" and headers["clientNo"] == "web_site"
    assert not {"sessionid", "cookie", "authorization", "featurecode"} & set(
        map(str.lower, headers)
    )
    conn.close.assert_called_once_with()
    response.read.assert_called_once_with(16385)
    output = capsys.readouterr().out
    assert "private" not in output and "unrelated" not in output
    report = json.loads(output)
    assert report["scope"] == "signed_out_empty_user_config"
    assert report["status"] == status and report.get("rollout") == rollout
    assert report["sdk_route"] == (
        "v4_password_only" if rollout == "zero" else "v4_encrypted_account"
    )
    if status == "rollout_checked":
        assert report["login_api_flag"] == report["legacy_password_flag"] == "absent"
    assert set(report) <= {
        "scope",
        "status",
        "http_status",
        "business_code",
        "rollout",
        "login_api_flag",
        "legacy_password_flag",
        "sdk_route",
    }


@pytest.mark.parametrize(
    ("http", "data", "status"),
    [
        (302, b"", "http_rejected"),
        (200, b"{", "invalid_response"),
        (200, b"x" * 16385, "oversized_response"),
    ],
)
def test_failed_rollout_distinguishes_sdk_default_from_an_observation(
    monkeypatch, capsys, http, data, status
):
    conn = Mock()
    response = conn.getresponse.return_value
    response.status = http
    response.read.return_value = data
    monkeypatch.setattr(preflight, "HTTPSConnection", Mock(return_value=conn))
    assert diag.main(["--check-rollout"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == status and "rollout" not in report
    assert report["sdk_route"] == "v4_encrypted_account"
    conn.request.assert_called_once()
    conn.close.assert_called_once_with()
