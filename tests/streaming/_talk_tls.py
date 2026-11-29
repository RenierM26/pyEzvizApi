"""Opt-in synthetic TLS fixtures and bounded loopback peers for Talk tests."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
import socket
import ssl
from threading import Event
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest

_HOST = "relay.fixture.invalid"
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


def _serve[T](
    listener: socket.socket,
    server: ssl.SSLContext | None,
    handle: Callable[[socket.socket, Event], T],
    finish: Event,
    reject_certificate: bool,
) -> T | None:
    """Serve one synthetic connection; keep the generic result in this scope."""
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

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(_serve, listener, server, handle, finish, reject_certificate)
            with socket.socket() as tcp:
                tcp.connect(listener.getsockname())
                try:
                    yield tcp, future
                finally:
                    finish.set()
            future.result(timeout=_BUDGET)


def silent(_connection: socket.socket, finish: Event) -> None:
    finished = finish.wait(_BUDGET)
    assert finished


def deadline(seconds: float = _BUDGET) -> float:
    return time.monotonic() + seconds


def read_exact(connection: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        part = connection.recv(size - len(result))
        assert part
        result.extend(part)
    return bytes(result)
