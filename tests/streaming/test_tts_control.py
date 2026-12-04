"""Exercise ordinary Talk control with toy tokens and real, loopback-only TLS."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import socket
import ssl
import struct
import time
from unittest.mock import Mock

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
import pytest
import requests

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud import _tts_control
from pyezvizapi.streaming.cloud._tts import TtsRelay, TtsStartParameters, TtsStartReply
from pyezvizapi.streaming.cloud._tts_control import protected_tts_start_stop
from pyezvizapi.streaming.cloud._tts_smoke import protected_device_tts_smoke

_HOST = "tts-fixture.ezvizlife.com"
_PARAMETERS = TtsStartParameters(1, 0, 3, 1700000000, "synthetic-uuid")
_HEADER = struct.Struct("!IIII")
_TOKEN = "fixture-token"


@pytest.fixture(scope="module")
def tls_contexts(tmp_path_factory: pytest.TempPathFactory) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    path: Path = tmp_path_factory.mktemp("tts-tls")
    signing_key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _HOST)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(signing_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(_HOST)]), critical=False)
        .sign(signing_key, algorithm=None)
    )
    cert_path, key_path = path / "cert.pem", path / "key.pem"
    pem = cert.public_bytes(serialization.Encoding.PEM)
    cert_path.write_bytes(pem)
    key_path.write_bytes(
        signing_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # Avoid an unsolicited TLS 1.3 ticket write when a client immediately closes.
    server.num_tickets = 0
    server.load_cert_chain(cert_path, key_path)
    return ssl.create_default_context(cadata=pem.decode("ascii")), server


@contextmanager
def _local_relay[T](
    monkeypatch: pytest.MonkeyPatch,
    tls_contexts: tuple[ssl.SSLContext, ssl.SSLContext],
    handle: Callable[[ssl.SSLSocket], T],
    *,
    expect_failed_certificate: bool = False,
) -> Iterator[tuple[TtsRelay, Future[T | None]]]:
    client_context, server_context = tls_contexts
    monkeypatch.setattr(ssl, "create_default_context", lambda: client_context)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(4)
        port = listener.getsockname()[1]

        def resolve(addr_host: str, addr_port: int) -> list[tuple[int, tuple[str, int]]]:
            assert addr_host in {_HOST, "wrong.ezvizlife.com"}
            assert addr_port == port
            return [(socket.AF_INET, ("127.0.0.1", port))]

        # Only the verified-address boundary is substituted for loopback.
        monkeypatch.setattr("pyezvizapi.streaming.cloud._tts_control._resolve_relay", resolve)

        def serve() -> T | None:
            with listener.accept()[0] as raw:
                raw.settimeout(4)
                try:
                    with server_context.wrap_socket(raw, server_side=True) as connection:
                        return handle(connection)
                except ssl.SSLError:
                    if not expect_failed_certificate:
                        raise
            return None

        with ThreadPoolExecutor(max_workers=1) as pool:
            yield TtsRelay(_HOST, 8664, port, True, "CAM-FIXTURE"), pool.submit(serve)


def _frame(connection: ssl.SSLSocket) -> tuple[tuple[int, int, int], bytes]:
    with connection.makefile("rb", buffering=0) as stream:
        header = bytearray()
        while len(header) < _HEADER.size:
            part = stream.read(_HEADER.size - len(header))
            assert part
            header.extend(part)
        kind, selector, status, size = _HEADER.unpack(header)
        assert size < 2048
        body = bytearray()
        while len(body) < size:
            part = stream.read(size - len(body))
            assert part
            body.extend(part)
    return (kind, selector, status), bytes(body)


def _not_called(_remaining: float) -> str:
    pytest.fail("The token provider must not be called")


@pytest.mark.parametrize("failure_type", [KeyboardInterrupt, SystemExit, RuntimeError])
def test_interrupted_connect_closes_without_trying_another_address(monkeypatch, failure_type):
    failure = failure_type("synthetic interruption")
    connection = Mock(spec=socket.socket)
    connection.connect.side_effect = failure
    factory = Mock(return_value=connection)
    monkeypatch.setattr(socket, "socket", factory)
    monkeypatch.setattr(
        _tts_control,
        "_resolve_relay",
        lambda *_: [(socket.AF_INET, ("192.0.2.1", 9000)), (socket.AF_INET, ("192.0.2.2", 9000))],
    )
    with pytest.raises(failure_type) as caught:
        _tts_control._connect_relay(_HOST, 9000, time.monotonic() + 1)  # noqa: SLF001 - interrupt boundary
    assert caught.value is failure
    factory.assert_called_once()
    connection.close.assert_called_once()


def test_verified_tls_sends_one_start_and_stop_only(
    monkeypatch: pytest.MonkeyPatch, tls_contexts: tuple[ssl.SSLContext, ssl.SSLContext]
) -> None:
    def relay_exchange(connection: ssl.SSLSocket) -> int:
        kind, payload = _frame(connection)
        assert kind == (1, 4, 0)
        url = f"tts://{_HOST}:{connection.getsockname()[1]}/talk?dev=CAM-FIXTURE&chann=1"
        url += f"&encodetype=0&authssn={_TOKEN}&cln=1&talktype=3"
        assert json.loads(payload) == {
            "url": url,
            "timestamp": "1700000000",
            "uuid": "synthetic-uuid",
        }
        reply = _HEADER.pack(2, 1, 0, 3) + b"ack"
        for offset in range(0, len(reply), 3):
            connection.sendall(reply[offset : offset + 3])
        assert _frame(connection) == ((1, 2, 0), url.encode("ascii"))
        assert not connection.recv(1)
        return 2

    budgets: list[float] = []

    def token(remaining: float) -> str:
        budgets.append(remaining)
        return _TOKEN

    with _local_relay(monkeypatch, tls_contexts, relay_exchange) as (relay, peer):
        assert protected_tts_start_stop(relay, _PARAMETERS, token_provider=token) == (
            TtsStartReply(2, 1, 0, b"ack")
        )
        assert peer.result(4) == 2
    assert len(budgets) == 1 and 0 < budgets[0] <= 8


@pytest.mark.parametrize(
    ("reply", "error"),
    [
        (_HEADER.pack(2, 1, 6, 7) + b"private", "redirect refused"),
        (_HEADER.pack(2, 1, 5, 0), "start was not accepted"),
        (_HEADER.pack(4, 1, 0, 0), "Unexpected ordinary Talk TLS start reply"),
        (_HEADER.pack(2, 3, 0, 0), "Unexpected ordinary Talk TLS start reply"),
        (_HEADER.pack(2, 1, 0, 2**32 - 1), "size limit"),
    ],
)
def test_no_stop_duplicate_or_redirect_after_refused_start(
    monkeypatch: pytest.MonkeyPatch,
    tls_contexts: tuple[ssl.SSLContext, ssl.SSLContext],
    reply: bytes,
    error: str,
) -> None:
    def relay_exchange(connection: ssl.SSLSocket) -> bytes:
        assert _frame(connection)[0] == (1, 4, 0)
        connection.sendall(reply)
        return connection.recv(1)

    with _local_relay(monkeypatch, tls_contexts, relay_exchange) as (relay, peer):
        with pytest.raises(PyEzvizError, match=error) as exc:
            protected_tts_start_stop(relay, _PARAMETERS, token_provider=lambda _: _TOKEN)
        assert "private" not in str(exc.value)
        assert not peer.result(4)


def test_certificate_must_match_before_token_or_application_data(
    monkeypatch: pytest.MonkeyPatch, tls_contexts: tuple[ssl.SSLContext, ssl.SSLContext]
) -> None:
    def unexpected_peer(_connection: ssl.SSLSocket) -> None:
        pytest.fail("Mismatched certificate must abort the handshake")

    with _local_relay(monkeypatch, tls_contexts, unexpected_peer, expect_failed_certificate=True) as (
        relay,
        peer,
    ):
        with pytest.raises(PyEzvizError, match="certificate did not verify"):
            protected_tts_start_stop(
                replace(relay, hostname="wrong.ezvizlife.com"), _PARAMETERS, token_provider=_not_called
            )
        assert peer.result(4) is None


def test_timeout_closes_without_stop_if_start_was_not_acknowledged(
    monkeypatch: pytest.MonkeyPatch, tls_contexts: tuple[ssl.SSLContext, ssl.SSLContext]
) -> None:
    def no_reply(connection: ssl.SSLSocket) -> bytes:
        assert _frame(connection)[0] == (1, 4, 0)
        return connection.recv(1)

    with _local_relay(monkeypatch, tls_contexts, no_reply) as (relay, peer):
        with pytest.raises(PyEzvizError, match="timed out"):
            protected_tts_start_stop(relay, _PARAMETERS, token_provider=lambda _: _TOKEN, timeout=1)
        assert not peer.result(4)


def test_provider_failure_closes_before_any_application_write(
    monkeypatch: pytest.MonkeyPatch, tls_contexts: tuple[ssl.SSLContext, ssl.SSLContext]
) -> None:
    def bad_provider(_remaining: float) -> str:
        raise RuntimeError("private credential material")

    with _local_relay(monkeypatch, tls_contexts, lambda connection: connection.recv(1)) as (
        relay,
        peer,
    ):
        with pytest.raises(PyEzvizError, match="token provider failed") as exc:
            protected_tts_start_stop(relay, _PARAMETERS, token_provider=bad_provider)
        assert exc.value.__suppress_context__
        assert "private" not in str(exc.value)
        assert not peer.result(4)


def test_missing_tls_capability_never_resolves_or_fetches_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("An ineligible route must not resolve")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected)
    relay = TtsRelay(_HOST, 8664, 8663, False, "CAM-FIXTURE")
    with pytest.raises(PyEzvizError, match="does not advertise"):
        protected_tts_start_stop(relay, _PARAMETERS, token_provider=_not_called)


@pytest.mark.parametrize("nonpublic", ["127.0.0.1", "192.168.1.1", "169.254.169.254", "239.1.2.3"])
def test_mixed_dns_answers_fail_closed_before_connect(
    monkeypatch: pytest.MonkeyPatch, nonpublic: str
) -> None:
    def resolution(hostname: str, port: int, **_kwargs: object) -> list[tuple]:
        assert hostname == _HOST
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
            for ip in ["1.1.1.1", nonpublic]
        ]

    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Must not connect if any DNS answer is ineligible")

    monkeypatch.setattr(socket, "getaddrinfo", resolution)
    monkeypatch.setattr(socket, "socket", unexpected)
    relay = TtsRelay(_HOST, 8664, 8663, True, "CAM-FIXTURE")
    with pytest.raises(PyEzvizError, match="public unicast"):
        protected_tts_start_stop(relay, _PARAMETERS, token_provider=_not_called)


_SMOKE_LOGIN = {
    "api_url": "apiieu.ezvizlife.com",
    "session_id": "fixture-account-session",
    "feature_code": "0" * 32,
    "push_profile": "android-channel99",
}


def _smoke_inventory(relay: TtsRelay, *, mode: str = "3") -> dict[str, object]:
    return {
        "meta": {"code": 200},
        "deviceInfos": [{"deviceSerial": relay.serial, "supportExt": {"964": mode}}],
        "TTS": {relay.serial: {"domain": relay.hostname, "port": 8664, "tlsPort": relay.tls_port}},
    }


def _mock_token_http(
    monkeypatch: pytest.MonkeyPatch, *, status: int = 200, body: bytes | None = None,
) -> list[requests.PreparedRequest]:
    calls: list[requests.PreparedRequest] = []

    def send(
        adapter: requests.adapters.HTTPAdapter,
        request: requests.PreparedRequest,
        **options: object,
    ) -> requests.Response:
        calls.append(request)
        assert adapter.max_retries.total == 0
        assert request.method == "POST"
        assert request.url == "https://apiieu.ezvizlife.com/api/user/token/get"
        assert request.headers["sessionId"] == _SMOKE_LOGIN["session_id"]
        assert request.headers["featureCode"] == _SMOKE_LOGIN["feature_code"]
        assert request.headers["Content-Type"] == "application/x-www-form-urlencoded"
        assert request.body == "count=1"
        assert options["verify"] is True and not options["proxies"] and options["stream"]
        reply = requests.Response()
        reply.status_code = status
        reply.request = request
        reply.url = request.url
        if status == 307:
            reply.headers["Location"] = "https://unused.example.invalid/"
        reply._content = (  # noqa: SLF001
            json.dumps({"resultCode": 0, "tokenArray": [_TOKEN]}).encode() if body is None else body
        )
        # Requests exposes this runtime attribute, but its stubs omit it.
        monkeypatch.setattr(reply, "_content_consumed", True)
        return reply

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    return calls


@pytest.mark.parametrize("beansview", [False, True])
def test_exact_device_smoke_separates_account_session_and_relay_token(
    beansview: bool, monkeypatch: pytest.MonkeyPatch, tls_contexts: tuple[ssl.SSLContext, ssl.SSLContext],
) -> None:
    calls = _mock_token_http(monkeypatch)
    login = dict(_SMOKE_LOGIN)
    if beansview:
        del login["push_profile"]
        login["brand"] = "beansview"

    def exchange(connection: ssl.SSLSocket) -> None:
        header, start = _frame(connection)
        assert header == (1, 4, 0)
        assert len(calls) == 1
        url = json.loads(start)["url"]
        assert f"authssn={_TOKEN}&" in url
        assert _SMOKE_LOGIN["session_id"] not in url
        connection.sendall(_HEADER.pack(2, 1, 0, 3) + b"ack")
        assert _frame(connection) == ((1, 2, 0), url.encode("ascii"))
        assert not connection.recv(1)

    with _local_relay(monkeypatch, tls_contexts, exchange) as (relay, peer):
        reply = protected_device_tts_smoke(
            _smoke_inventory(relay), relay.serial, _PARAMETERS, saved_login=login,
        )
        assert reply.status == 0
        assert peer.result(4) is None
    assert len(calls) == 1
    assert calls[0].headers["appId"] == ("NB" if beansview else "ys7")


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (307, None), (401, None), (403, None),
        (200, b'{"resultCode":401,"message":"private account text"}'),
        (200, b'{"resultCode":0,"tokenArray":["a","b"]}'),
        (200, b"private " * 2048),
    ],
)
def test_exact_device_smoke_never_retries_or_writes_if_token_request_fails(
    monkeypatch: pytest.MonkeyPatch,
    tls_contexts: tuple[ssl.SSLContext, ssl.SSLContext],
    status: int,
    body: bytes | None,
) -> None:
    calls = _mock_token_http(monkeypatch, status=status, body=body)

    with _local_relay(monkeypatch, tls_contexts, lambda connection: connection.recv(1)) as (
        relay, peer,
    ):
        with pytest.raises(PyEzvizError, match="token provider failed") as error:
            protected_device_tts_smoke(
                _smoke_inventory(relay), relay.serial, _PARAMETERS, saved_login=_SMOKE_LOGIN,
            )
        assert "private" not in str(error.value)
        assert not peer.result(4)
    assert len(calls) == 1


def test_smoke_never_contacts_account_on_relay_certificate_mismatch(
    monkeypatch: pytest.MonkeyPatch, tls_contexts: tuple[ssl.SSLContext, ssl.SSLContext],
) -> None:
    calls = _mock_token_http(monkeypatch)

    def unexpected_peer(_connection: ssl.SSLSocket) -> None:
        pytest.fail("Mismatched certificate must abort the handshake")

    with _local_relay(monkeypatch, tls_contexts, unexpected_peer, expect_failed_certificate=True) as (
        relay, peer,
    ):
        with pytest.raises(PyEzvizError, match="certificate did not verify"):
            protected_device_tts_smoke(
                _smoke_inventory(replace(relay, hostname="wrong.ezvizlife.com")),
                relay.serial,
                _PARAMETERS,
                saved_login=_SMOKE_LOGIN,
            )
        assert peer.result(4) is None
    assert not calls


@pytest.mark.parametrize(
    ("mode", "serial", "login", "error"),
    [
        ("6", "CAM-FIXTURE", _SMOKE_LOGIN, "does not advertise"),
        ("3", "NEIGHBOR", _SMOKE_LOGIN, "does not advertise"),
        ("3", "CAM-FIXTURE", {**_SMOKE_LOGIN, "api_url": "other.ezvizlife.com"}, "API origin"),
        ("3", "CAM-FIXTURE", {**_SMOKE_LOGIN, "api_url": "apiieu.ezvizlife.com@"}, "API origin"),
        ("3", "CAM-FIXTURE", {**_SMOKE_LOGIN, "session_id": ""}, "current account session"),
        ("3", "CAM-FIXTURE", {**_SMOKE_LOGIN, "session_id": "fixture\r\nline"}, "current account session"),
    ],
)
def test_smoke_preflight_stops_before_any_network(
    monkeypatch: pytest.MonkeyPatch, mode: str, serial: str, login: dict[str, str], error: str,
) -> None:
    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail("Ineligible smoke preflight must not use network")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected)
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", unexpected)
    relay = TtsRelay(_HOST, 8664, 8663, True, "CAM-FIXTURE")
    with pytest.raises(PyEzvizError, match=error):
        protected_device_tts_smoke(
            _smoke_inventory(relay, mode=mode), serial, _PARAMETERS, saved_login=login,
        )
