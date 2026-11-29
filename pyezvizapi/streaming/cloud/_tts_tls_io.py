"""Private verified TLS I/O for the single-owner ordinary Talk session.

Adopts an already connected TCP socket; never resolves, dials, obtains tokens,
or enables a public Talk route. No concurrent SSL calls or duplex worker;
a consuming exclusive lease supports the separate private nonblocking pump.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from functools import partial
import math
import re
import selectors
import socket
import ssl
import struct
import sys
from threading import Event, Lock
import time

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts_session import TtsSessionCancelled

_POLL_SECONDS = 0.05
_WRITE_CHUNK = 16 * 1024
_DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def _linger_disabled() -> bytes:
    # Winsock uses unsigned shorts; POSIX uses ints for struct linger.
    return struct.pack("HH" if sys.platform == "win32" else "ii", 0, 0)


def _remaining(deadline: float, cancelled: Event) -> float:
    if cancelled.is_set():
        raise TtsSessionCancelled("Ordinary Talk TLS I/O cancelled")
    if isinstance(deadline, bool) or not math.isfinite(deadline):
        raise ValueError("Finite absolute ordinary Talk TLS deadline required")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Ordinary Talk TLS I/O deadline elapsed")
    return remaining


def _wait(connection: ssl.SSLSocket, event: int, deadline: float, cancelled: Event) -> None:
    # Readiness is only a hint. Retry SSL, which can want the opposite direction.
    with selectors.DefaultSelector() as selector:
        selector.register(connection, event)
        while True:
            timeout = min(_POLL_SECONDS, _remaining(deadline, cancelled))
            ready = selector.select(timeout)
            _remaining(deadline, cancelled)
            if ready:
                return


def _retry[T](
    connection: ssl.SSLSocket, call: Callable[[], T], deadline: float, cancelled: Event
) -> T:
    while True:
        _remaining(deadline, cancelled)
        try:
            result = call()
        except ssl.SSLWantReadError:
            _wait(connection, selectors.EVENT_READ, deadline, cancelled)
        except ssl.SSLWantWriteError:
            _wait(connection, selectors.EVENT_WRITE, deadline, cancelled)
        else:
            _remaining(deadline, cancelled)
            return result


def _safe_error(error: Exception) -> Exception:
    # Do not include peer names, certificate data, OS details, or application data.
    if isinstance(error, TtsSessionCancelled):
        return TtsSessionCancelled("Ordinary Talk TLS I/O cancelled")
    if isinstance(error, TimeoutError):
        return TimeoutError("Ordinary Talk TLS I/O deadline elapsed")
    if isinstance(error, ssl.SSLCertVerificationError):
        return PyEzvizError("Ordinary Talk TLS certificate did not verify")
    return PyEzvizError("Ordinary Talk TLS transport failed")


class TtsTlsIO:
    """Owned verified TLS transport; construct only from connected plain TCP.

    Ownership transfers at entry, including failures. No socket aliases, dup'd
    descriptors, makefiles, concurrent use, or external SSL contexts permitted.
    All I/O failures (including timeout/cancellation) close and invalidate the
    transport: an uncertain partial write must never be followed by STOP/retry.
    Argument errors before I/O and rejected overlapping operations do not close
    the active owner's connection.
    """

    def __init__(
        self, tcp: socket.socket, hostname: str, *, deadline: float, cancelled: Event
    ) -> None:
        self._socket: socket.socket | None = tcp
        self._owner = Lock()
        self._close_failed = False
        try:
            _remaining(deadline, cancelled)
            if (
                type(tcp) is not socket.socket
                or tcp.family not in (socket.AF_INET, socket.AF_INET6)
                or tcp.type != socket.SOCK_STREAM
                or tcp.proto not in (0, socket.IPPROTO_TCP)
            ):
                raise ValueError("Connected plain TCP socket required")
            tcp.getpeername()
            if (
                not isinstance(hostname, str)
                or len(hostname) > 253
                or not all(_DNS_LABEL.fullmatch(label) for label in hostname.split("."))
            ):
                raise ValueError("Exact ASCII TLS hostname required")
            # Disable caller-inherited positive linger so local close does not
            # deliberately wait for network drain, even after a deadline.
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _linger_disabled())
            tcp.setblocking(False)
            context = ssl.create_default_context()
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            # Keep the floor explicit for CodeQL without lowering stricter defaults.
            if context.minimum_version < ssl.TLSVersion.TLSv1_2:  # noqa: PLR1730
                context.minimum_version = ssl.TLSVersion.TLSv1_2
            _remaining(deadline, cancelled)
            connection = context.wrap_socket(
                tcp,
                server_hostname=hostname,
                do_handshake_on_connect=False,
                suppress_ragged_eofs=False,
            )
            self._socket = connection
            connection.setblocking(False)
            _retry(connection, connection.do_handshake, deadline, cancelled)
        except BaseException as error:
            self._abort()
            if isinstance(error, Exception):
                raise _safe_error(error) from None
            raise

    def _release(self) -> None:
        connection, self._socket = self._socket, None
        if connection is None:
            if self._close_failed:
                raise PyEzvizError("Ordinary Talk TLS local close remains unconfirmed")
            return
        try:
            try:
                # Also covers failure before initialization configured linger.
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _linger_disabled())
            finally:
                connection.close()
        except BaseException:
            self._close_failed = True
            raise

    def _abort(self) -> None:
        # Preserve the primary safe error; cleanup never attempts TLS unwrap.
        with suppress(Exception):
            self._release()

    @contextmanager
    def _operation(self) -> Iterator[ssl.SSLSocket]:
        if not self._owner.acquire(blocking=False):
            raise PyEzvizError("Ordinary Talk TLS I/O owner is busy")
        try:
            if not isinstance(self._socket, ssl.SSLSocket):
                raise PyEzvizError("Ordinary Talk TLS I/O is closed")
            try:
                yield self._socket
            except BaseException as error:
                self._abort()
                if isinstance(error, Exception):
                    raise _safe_error(error) from None
                raise
        finally:
            self._owner.release()

    @property
    def local_closed(self) -> bool:
        """Whether local release succeeded; not TLS shutdown or peer receipt."""
        return self._socket is None and not self._close_failed

    @contextmanager
    def consume_nonblocking(self) -> Iterator[ssl.SSLSocket]:
        """Lease verified TLS exclusively to a private pump, then close locally.

        The caller must not retain the socket, change its nonblocking mode, or
        call adapter operations within the lease. Unlike recv/sendall, normal
        exit also consumes the transport. Busy-owner rejection leaves it alone.
        """
        with self._operation() as connection:
            try:
                yield connection
            except BaseException:
                self._abort()
                raise
            else:
                self._release()

    def recv(self, size: int, deadline: float, cancelled: Event) -> bytes:
        """Read at most size bytes, including SSL-buffered bytes without select.

        Empty bytes mean a clean TLS EOF, not a silently accepted truncated TLS
        stream. Either EOF or an I/O failure makes this adapter non-reusable.
        """
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise ValueError("Positive ordinary Talk TLS read size required")
        with self._operation() as connection:
            result = _retry(connection, lambda: connection.recv(size), deadline, cancelled)
            if not result:
                self._release()
            return result

    def sendall(self, data: bytes, deadline: float, cancelled: Event) -> None:
        """Write bounded chunks; failure invalidates even if progress is unknown."""
        if not isinstance(data, bytes):
            raise ValueError("Ordinary Talk TLS write requires bytes")
        with self._operation() as connection:
            _remaining(deadline, cancelled)
            offset = 0
            view = memoryview(data)
            while offset < len(data):
                chunk = view[offset : offset + _WRITE_CHUNK]
                sent = _retry(connection, partial(connection.send, chunk), deadline, cancelled)
                if sent <= 0:
                    raise OSError("Ordinary Talk TLS write made no progress")
                offset += sent
            _remaining(deadline, cancelled)

    def close(self, deadline: float) -> None:
        """Release locally, even if deadline expired; no TLS shutdown or STOP.

        No network grace or owner wait. Like recv/sendall this requires exclusive
        ownership; a concurrent close is rejected, not falsely reported released.
        Normal return asserts local descriptor release only, never peer receipt.
        """
        if not self._owner.acquire(blocking=False):
            raise PyEzvizError("Ordinary Talk TLS I/O owner is busy")
        try:
            try:
                self._release()
            except Exception:
                raise PyEzvizError("Ordinary Talk TLS local close failed") from None
        finally:
            self._owner.release()


def adopt_verified_tts_tls(
    tcp: socket.socket, hostname: str, *, deadline: float, cancelled: Event
) -> TtsTlsIO:
    """Adopt TCP and return only after system-trusted, hostname-verified TLS.

    The caller selects/authorizes the exact peer and performs TCP establishment.
    This factory does not validate route eligibility, resolve DNS, or dial.
    No verification flags or SSL contexts are accepted from the caller.
    """
    return TtsTlsIO(tcp, hostname, deadline=deadline, cancelled=cancelled)
