"""Real TLS, synthetic certificates and loopback TCP only; no Talk credentials."""

# Synthetic wire assertions intentionally use literal bytes.
# ruff: noqa: PLR2004

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager, suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
import selectors
import socket
import ssl
import struct
import sys
from threading import Event, Timer
import time
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud import _tts_tls_io
from pyezvizapi.streaming.cloud._tts import TtsStartParameters
from pyezvizapi.streaming.cloud._tts_session import TtsSession, TtsSessionCancelled, TtsSessionIO
from pyezvizapi.streaming.cloud._tts_tls_io import adopt_verified_tts_tls

_HOST = "relay.fixture.invalid"
_SECRET = "synthetic-authssn=do-not-leak"
_BUDGET = 3.0


@pytest.fixture
def contexts(tmp_path: Path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """Issue a short-lived server leaf from a test-only CA."""
    root_key, leaf_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic test CA")])
    now = datetime.now(UTC)
    root = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False
        )
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .sign(root_key, None)
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _HOST)]))
        .issuer_name(root_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(_HOST)]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(root_key, None)
    )
    cert_path, key_path = tmp_path / "leaf.pem", tmp_path / "leaf-key.pem"
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.num_tickets = 0
    server.load_cert_chain(cert_path, key_path)
    client = ssl.create_default_context(
        cadata=root.public_bytes(serialization.Encoding.PEM).decode("ascii")
    )
    return client, server


@pytest.fixture
def trusted(
    monkeypatch: pytest.MonkeyPatch, contexts: tuple[ssl.SSLContext, ssl.SSLContext]
) -> ssl.SSLContext:
    client, server = contexts
    monkeypatch.setattr(ssl, "create_default_context", lambda: client)
    return server


@contextmanager
def peer[T](
    server: ssl.SSLContext | None,
    handle: Callable[[socket.socket, Event], T],
    *,
    reject_certificate: bool = False,
) -> Iterator[tuple[socket.socket, Future[T | None]]]:
    """One bounded loopback peer; finish wakes silent handlers on test exit."""
    finish = Event()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(_BUDGET)

        def serve() -> T | None:
            with listener.accept()[0] as raw:
                raw.settimeout(_BUDGET)
                if server is None:
                    return handle(raw, finish)
                try:
                    connection = server.wrap_socket(raw, server_side=True)
                except ssl.SSLError:
                    if not reject_certificate:
                        raise
                    return None
                with connection:
                    return handle(connection, finish)

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(serve)
            with socket.socket() as tcp:
                tcp.connect(listener.getsockname())
                try:
                    yield tcp, future
                finally:
                    finish.set()
            future.result(timeout=_BUDGET)


def silent(_connection: socket.socket, finish: Event) -> None:
    assert finish.wait(_BUDGET)


def deadline(seconds: float = _BUDGET) -> float:
    return time.monotonic() + seconds


def read_exact(connection: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        part = connection.recv(size - len(result))
        assert part
        result.extend(part)
    return bytes(result)


def test_verified_fragmented_io_and_buffered_read(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    names: list[str | None] = []
    trusted.set_servername_callback(lambda _sock, name, _context: names.append(name))

    def exchange(connection: socket.socket, _finish: Event) -> bytes:
        connection.sendall(b"ab")
        assert read_exact(connection, 1) == b"!"
        connection.sendall(b"cdef")
        return read_exact(connection, 50_000)

    with peer(trusted, exchange) as (tcp, result):
        # No dialing or resolving is permitted inside adoption or I/O.
        def forbidden(*_args: object, **_kwargs: object) -> None:
            pytest.fail("TLS adapter tried to dial or resolve")

        monkeypatch.setattr(socket, "getaddrinfo", forbidden)
        monkeypatch.setattr(socket.socket, "connect", forbidden)
        io: TtsSessionIO = adopt_verified_tts_tls(
            tcp, _HOST, deadline=deadline(), cancelled=Event()
        )
        try:
            assert tcp.fileno() == -1  # wrap_socket transfers the descriptor
            end, cancel = deadline(), Event()
            assert io.recv(1, end, cancel) == b"a"
            assert io.recv(1, end, cancel) == b"b"  # SSL buffer, no new wire data
            io.sendall(b"!", end, cancel)
            assert io.recv(4, end, cancel) == b"cdef"
            io.sendall(b"x" * 50_000, end, cancel)
            assert result.result(timeout=_BUDGET) == b"x" * 50_000
            assert names == [_HOST]
        finally:
            io.close(deadline(-1))
        io.close(deadline(-1))


@pytest.mark.parametrize("trusted_ca,hostname", [(False, _HOST), (True, "wrong.fixture.invalid")])
def test_certificate_failures(
    contexts: tuple[ssl.SSLContext, ssl.SSLContext],
    monkeypatch: pytest.MonkeyPatch,
    trusted_ca: bool,
    hostname: str,
) -> None:
    client, server = contexts
    if trusted_ca:
        monkeypatch.setattr(ssl, "create_default_context", lambda: client)
    with peer(server, silent, reject_certificate=True) as (tcp, result):
        with pytest.raises(PyEzvizError, match="certificate did not verify") as caught:
            adopt_verified_tts_tls(tcp, hostname, deadline=deadline(), cancelled=Event())
        assert hostname not in str(caught.value)
        assert caught.value.__suppress_context__
        assert tcp.fileno() == -1
        assert result.result(timeout=_BUDGET) is None


@pytest.mark.parametrize(
    "minimum",
    [ssl.TLSVersion.MINIMUM_SUPPORTED, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3],
)
def test_secure_context_policy(
    contexts: tuple[ssl.SSLContext, ssl.SSLContext],
    monkeypatch: pytest.MonkeyPatch,
    minimum: ssl.TLSVersion,
) -> None:
    client, server = contexts
    # Test-only context substitution cannot weaken the adapter's requirements.
    client.check_hostname = False
    client.verify_mode = ssl.CERT_NONE
    client.minimum_version = minimum
    monkeypatch.setattr(ssl, "create_default_context", lambda: client)
    with peer(server, silent) as (tcp, _result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        assert client.check_hostname
        assert client.verify_mode == ssl.CERT_REQUIRED
        assert client.minimum_version == max(minimum, ssl.TLSVersion.TLSv1_2)
        io.close(deadline())


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1])
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_legacy_only_tls_peer_is_rejected(
    contexts: tuple[ssl.SSLContext, ssl.SSLContext],
    monkeypatch: pytest.MonkeyPatch,
    version: ssl.TLSVersion,
) -> None:
    client, server = contexts
    # Deliberately weak test-only peer: an adapter must reject its protocol
    # before certificate or application-data processing can take place.
    server.minimum_version = version
    server.maximum_version = version
    server.set_ciphers("ALL:@SECLEVEL=0")
    client.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    client.set_ciphers("ALL:@SECLEVEL=0")
    monkeypatch.setattr(ssl, "create_default_context", lambda: client)
    errors: list[str] = []
    wrap = server.wrap_socket

    def record_handshake(*args, **kwargs):
        try:
            return wrap(*args, **kwargs)
        except ssl.SSLError as error:
            errors.append(error.reason)
            raise

    monkeypatch.setattr(server, "wrap_socket", record_handshake)
    with peer(server, silent, reject_certificate=True) as (tcp, result):
        with pytest.raises(PyEzvizError, match="TLS transport failed"):
            adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        assert tcp.fileno() == -1
        server_result = result.result(timeout=_BUDGET)
        assert server_result is None
    assert errors == ["UNSUPPORTED_PROTOCOL"]
    assert client.minimum_version == ssl.TLSVersion.TLSv1_2


@pytest.mark.parametrize("cancel", [False, True])
def test_stalled_handshake_is_bounded(cancel: bool) -> None:
    cancelled = Event()
    with peer(None, silent) as (tcp, _result):
        timer = Timer(0.06, cancelled.set)
        if cancel:
            timer.start()
        started = time.monotonic()
        try:
            with pytest.raises(TtsSessionCancelled if cancel else TimeoutError):
                adopt_verified_tts_tls(
                    tcp, _HOST, deadline=deadline(1 if cancel else 0.06), cancelled=cancelled
                )
            assert time.monotonic() - started < 1
            assert tcp.fileno() == -1
        finally:
            timer.cancel()
            if cancel:
                timer.join()


@pytest.mark.parametrize("end", [float("nan"), float("inf"), float("-inf"), True, -1.0])
def test_invalid_or_expired_handshake_deadline_releases_socket(end: float) -> None:
    with peer(None, silent) as (tcp, _result):
        with pytest.raises((PyEzvizError, TimeoutError)):
            adopt_verified_tts_tls(tcp, _HOST, deadline=end, cancelled=Event())
        assert tcp.fileno() == -1


@pytest.mark.parametrize(
    "hostname",
    [
        "",
        "https://relay.fixture.invalid",
        "*.fixture.invalid",
        "bad\x00host",
        "relay.fixture.invalid:443",
        "name.",
        "é.invalid",
    ],
)
def test_invalid_hostname_releases_socket(hostname: str) -> None:
    with peer(None, silent) as (tcp, _result):
        with pytest.raises(PyEzvizError):
            adopt_verified_tts_tls(tcp, hostname, deadline=deadline(), cancelled=Event())
        assert tcp.fileno() == -1


@pytest.mark.parametrize("cancel", [False, True])
def test_read_timeout_and_cancellation_invalidate(trusted: ssl.SSLContext, cancel: bool) -> None:
    with peer(trusted, silent) as (tcp, _result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        cancelled = Event()
        timer = Timer(0.06, cancelled.set)
        if cancel:
            timer.start()
        started = time.monotonic()
        try:
            with pytest.raises(TtsSessionCancelled if cancel else TimeoutError):
                io.recv(1, deadline(1 if cancel else 0.06), cancelled)
            assert time.monotonic() - started < 1
            with pytest.raises(PyEzvizError, match="closed"):
                io.sendall(b"STOP", deadline(), Event())
            io.close(deadline(-1))
        finally:
            timer.cancel()
            if cancel:
                timer.join()


@pytest.mark.parametrize("cancel", [False, True])
def test_backpressured_write_is_bounded(trusted: ssl.SSLContext, cancel: bool) -> None:
    with peer(trusted, silent) as (tcp, _result):
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        cancelled = Event()
        timer = Timer(0.06, cancelled.set)
        if cancel:
            timer.start()
        started = time.monotonic()
        try:
            with pytest.raises(TtsSessionCancelled if cancel else TimeoutError):
                io.sendall(b"x" * (8 * 1024 * 1024), deadline(1 if cancel else 0.06), cancelled)
            assert time.monotonic() - started < 1
            with pytest.raises(PyEzvizError, match="closed"):
                io.sendall(b"STOP", deadline(), Event())
            io.close(deadline(-1))
        finally:
            timer.cancel()
            if cancel:
                timer.join()


def test_partial_write_error_is_sanitized_and_cannot_resume(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = 0
    real_send = ssl.SSLSocket.send

    def partial_send(connection: ssl.SSLSocket, data: bytes, flags: int = 0) -> int:
        nonlocal calls
        if connection.server_hostname == _HOST:
            calls += 1
            if calls == 1:
                return real_send(connection, data[:3], flags)
            raise OSError(_SECRET)
        return real_send(connection, data, flags)

    with peer(trusted, lambda conn, _finish: read_exact(conn, 3)) as (tcp, result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        monkeypatch.setattr(ssl.SSLSocket, "send", partial_send)
        with pytest.raises(PyEzvizError, match="transport failed") as caught:
            io.sendall(b"partial payload", deadline(), Event())
        assert _SECRET not in str(caught.value)
        assert caught.value.__suppress_context__
        assert result.result(timeout=_BUDGET) == b"par"
        with pytest.raises(PyEzvizError, match="closed"):
            io.sendall(b"STOP", deadline(), Event())
        assert calls == 2
        io.close(deadline(-1))


def test_close_does_not_wait_for_peer_or_expired_deadline(trusted: ssl.SSLContext) -> None:
    with peer(trusted, silent) as (tcp, _result):
        tcp.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_LINGER,
            struct.pack("HH" if sys.platform == "win32" else "ii", 1, 3),
        )
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        started = time.monotonic()
        io.close(deadline(-1))
        io.close(deadline(-1))
        assert time.monotonic() - started < 0.5


def test_clean_eof_closes_but_abrupt_eof_errors(trusted: ssl.SSLContext) -> None:
    def clean(connection: socket.socket, _finish: Event) -> None:
        assert isinstance(connection, ssl.SSLSocket)
        # Send close_notify; the adapter deliberately does not wait/unwrap.
        with suppress(ssl.SSLError):
            connection.unwrap().close()

    with peer(trusted, clean) as (tcp, _result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        assert io.recv(1, deadline(), Event()) == b""
        with pytest.raises(PyEzvizError, match="closed"):
            io.recv(1, deadline(), Event())

    with peer(trusted, lambda _conn, _finish: None) as (tcp, _result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        with pytest.raises(PyEzvizError, match="transport failed"):
            io.recv(1, deadline(), Event())
        io.close(deadline(-1))


def test_close_failure_remains_unconfirmed(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_close = ssl.SSLSocket.close

    def fail_close(connection: ssl.SSLSocket) -> None:
        real_close(connection)  # avoid leaking an actual test descriptor
        if connection.server_hostname == _HOST:
            raise OSError(_SECRET)

    with peer(trusted, silent) as (tcp, _result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        monkeypatch.setattr(ssl.SSLSocket, "close", fail_close)
        with pytest.raises(TimeoutError):
            io.recv(1, deadline(-1), Event())  # abort suppresses close error, but remembers it
        for _ in range(2):
            with pytest.raises(PyEzvizError, match="local close failed") as caught:
                io.close(deadline(-1))
            assert _SECRET not in str(caught.value)


@pytest.mark.parametrize("platform,fmt", [("win32", "HH"), ("linux", "ii"), ("darwin", "ii")])
def test_linger_platform_layout(monkeypatch: pytest.MonkeyPatch, platform: str, fmt: str) -> None:
    monkeypatch.setattr(_tts_tls_io, "sys", SimpleNamespace(platform=platform))
    assert _tts_tls_io._linger_disabled() == struct.pack(fmt, 0, 0)  # noqa: SLF001


def test_session_with_real_tls_remains_single_owner(trusted: ssl.SSLContext) -> None:
    header = struct.Struct("!IIII")

    def frame(connection: socket.socket) -> tuple[int, int, bytes]:
        kind, selector, _status, size = header.unpack(read_exact(connection, header.size))
        return kind, selector, read_exact(connection, size)

    def exchange(connection: socket.socket, _finish: Event) -> list[tuple[int, int]]:
        start = frame(connection)
        body = b"audio_code_value=1;"
        reply = header.pack(2, 1, 0, len(body)) + body
        for offset in range(0, len(reply), 3):
            connection.sendall(reply[offset : offset + 3])
        audio = frame(connection)
        stop = frame(connection)
        return [(kind, selector) for kind, selector, _ in [start, audio, stop]]

    with peer(trusted, exchange) as (tcp, result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        talk = TtsSession(
            io,
            "tts://fixture.invalid/talk?authssn=synthetic",
            TtsStartParameters(1, 0, 3, 1700000000, "synthetic"),
            max_records=20,
            max_wire_bytes=100_000,
        )
        talk.start(timeout=_BUDGET)
        talk.send_audio(b"synthetic-encoded-audio", timeout=_BUDGET)
        outcome = talk.close(timeout=_BUDGET)
        assert outcome.finalized and outcome.local_closed and outcome.stop_write_completed
        assert result.result(timeout=_BUDGET) == [(1, 4), (3, 0x4100), (1, 2)]


def test_overlap_rejected_without_disturbing_active_owner(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    waiting, cancelled = Event(), Event()
    original_wait = _tts_tls_io._wait  # noqa: SLF001

    def observed_wait(connection: ssl.SSLSocket, event: int, end: float, stop: Event) -> None:
        waiting.set()
        original_wait(connection, event, end, stop)

    with peer(trusted, silent) as (tcp, _result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        monkeypatch.setattr(_tts_tls_io, "_wait", observed_wait)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(io.recv, 1, deadline(), cancelled)
            try:
                assert waiting.wait(1)
                for operation in (
                    lambda: io.recv(1, deadline(), Event()),
                    lambda: io.sendall(b"STOP", deadline(), Event()),
                    lambda: io.close(deadline(-1)),
                ):
                    with pytest.raises(PyEzvizError, match="owner is busy"):
                        operation()
            finally:
                cancelled.set()
            with pytest.raises(TtsSessionCancelled):
                pending.result(timeout=1)
        io.close(deadline(-1))


def test_retry_handles_both_ssl_want_directions(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[int] = []
    attempts = 0

    def record_wait(_connection: ssl.SSLSocket, event: int, _end: float, _cancel: Event) -> None:
        events.append(event)

    def synthetic_call() -> bytes:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise ssl.SSLWantWriteError()
        if attempts == 2:
            raise ssl.SSLWantReadError()
        return b"done"

    with peer(trusted, silent) as (tcp, _result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        monkeypatch.setattr(_tts_tls_io, "_wait", record_wait)
        connection = io._socket  # noqa: SLF001
        assert isinstance(connection, ssl.SSLSocket)
        try:
            assert (
                _tts_tls_io._retry(  # noqa: SLF001
                    connection, synthetic_call, deadline(), Event()
                )
                == b"done"
            )
            assert events == [selectors.EVENT_WRITE, selectors.EVENT_READ]
        finally:
            io.close(deadline(-1))


@pytest.mark.parametrize("cancel", [False, True])
def test_post_io_check_prevents_late_success(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch, cancel: bool
) -> None:
    cancelled = Event()
    now = [10.0]

    def late_send(_connection: ssl.SSLSocket, data: bytes, _flags: int = 0) -> int:
        if cancel:
            cancelled.set()
        else:
            now[0] = 12.0
        return len(data)

    with peer(trusted, silent) as (tcp, _result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        monkeypatch.setattr(_tts_tls_io, "time", SimpleNamespace(monotonic=lambda: now[0]))
        monkeypatch.setattr(ssl.SSLSocket, "send", late_send)
        with pytest.raises(TtsSessionCancelled if cancel else TimeoutError):
            io.sendall(b"synthetic", 11.0, cancelled)
        with pytest.raises(PyEzvizError, match="closed"):
            io.recv(1, 20.0, Event())
        io.close(0)


def test_fragments_share_one_absolute_deadline(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [10.0]
    calls = 0

    def fragment_send(_connection: ssl.SSLSocket, _data: bytes, _flags: int = 0) -> int:
        nonlocal calls
        now[0] += 1
        calls += 1
        return 1

    with peer(trusted, silent) as (tcp, _result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        monkeypatch.setattr(_tts_tls_io, "time", SimpleNamespace(monotonic=lambda: now[0]))
        monkeypatch.setattr(ssl.SSLSocket, "send", fragment_send)
        with pytest.raises(TimeoutError):
            io.sendall(b"12345", 12.0, Event())
        assert calls == 2  # a per-fragment reset would allow all five
        io.close(0)


def test_session_cannot_report_local_closed_after_cleanup_failure(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_close = ssl.SSLSocket.close

    def fail_close(connection: ssl.SSLSocket) -> None:
        real_close(connection)
        if connection.server_hostname == _HOST:
            raise OSError(_SECRET)

    with peer(trusted, silent) as (tcp, _result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        talk = TtsSession(
            io,
            "tts://fixture.invalid/talk?authssn=synthetic",
            TtsStartParameters(1, 0, 3, 1700000000, "synthetic"),
            max_records=20,
            max_wire_bytes=100_000,
        )
        monkeypatch.setattr(ssl.SSLSocket, "close", fail_close)
        with pytest.raises(TimeoutError):
            io.recv(1, deadline(-1), Event())
        outcome = talk.close(timeout=1)
        assert outcome.finalized and not outcome.local_closed
        assert outcome.reason == "local_close_failed"


def test_non_tcp_socket_is_rejected_and_released() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as raw:
        with pytest.raises(PyEzvizError):
            adopt_verified_tts_tls(raw, _HOST, deadline=deadline(), cancelled=Event())
        assert raw.fileno() == -1


def test_invalid_arguments_do_not_poison_transport(trusted: ssl.SSLContext) -> None:
    with peer(trusted, lambda conn, _finish: read_exact(conn, 1)) as (tcp, result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        for size in (0, -1, True):
            with pytest.raises(ValueError):
                io.recv(size, deadline(), Event())
        with pytest.raises(ValueError):
            io.sendall(bytearray(b"invalid"), deadline(), Event())  # type: ignore[arg-type]
        io.sendall(b"", deadline(), Event())
        io.sendall(b"x", deadline(), Event())
        assert result.result(timeout=_BUDGET) == b"x"
        io.close(deadline(-1))


def test_zero_progress_send_invalidates(
    trusted: ssl.SSLContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    with peer(trusted, silent) as (tcp, _result):
        io = adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        monkeypatch.setattr(ssl.SSLSocket, "send", lambda *_args: 0)
        with pytest.raises(PyEzvizError, match="transport failed"):
            io.sendall(b"x", deadline(), Event())
        with pytest.raises(PyEzvizError, match="closed"):
            io.sendall(b"STOP", deadline(), Event())
        io.close(deadline(-1))


def test_setup_exception_releases_tcp_and_sanitizes(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_context() -> ssl.SSLContext:
        raise OSError(_SECRET)

    with peer(None, silent) as (tcp, _result):
        monkeypatch.setattr(ssl, "create_default_context", fail_context)
        with pytest.raises(PyEzvizError, match="transport failed") as caught:
            adopt_verified_tts_tls(tcp, _HOST, deadline=deadline(), cancelled=Event())
        assert _SECRET not in str(caught.value)
        assert tcp.fileno() == -1
