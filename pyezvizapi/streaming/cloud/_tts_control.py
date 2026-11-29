"""Private, one-shot ordinary Talk control over verified TLS. No media I/O."""

from __future__ import annotations

from collections.abc import Callable
import ipaddress
import math
import socket
import ssl
import time
from typing import cast

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import (
    TtsRelay,
    TtsStartParameters,
    TtsStartReply,
    build_tts_extended_start,
    build_tts_stop,
    build_tts_tls_url,
    read_tts_start_reply,
)

type _RelayAddress = tuple[str, int] | tuple[str, int, int, int]

_START_RESPONSE = 2
_START_ACCEPTED_SELECTOR = 1
_START_REDIRECT_STATUS = 6


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Ordinary Talk control deadline elapsed")
    return remaining


def _resolve_relay(hostname: str, port: int) -> list[tuple[int, _RelayAddress]]:
    rows = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    targets: list[tuple[int, _RelayAddress]] = []
    for family, _, _, _, address in rows:
        ip = ipaddress.ip_address(address[0])
        if (
            (family, ip.version) not in {(socket.AF_INET, 4), (socket.AF_INET6, 6)}
            or not ip.is_global
            or ip.is_multicast
            or ip.is_reserved
            or address[1] != port
            or (
                isinstance(ip, ipaddress.IPv6Address)
                and (len(address) != 4 or ip.ipv4_mapped is not None or ip.scope_id or address[3])
            )
        ):
            raise PyEzvizError(
                "Ordinary Talk TLS relay did not resolve only to public unicast addresses"
            )
        # getaddrinfo's type includes non-IP families; the checks above exclude them.
        targets.append((family, cast(_RelayAddress, address)))  # type: ignore[redundant-cast]
    if not targets:
        raise PyEzvizError("Ordinary Talk TLS relay did not resolve to an address")
    return targets


def _connect_relay(hostname: str, port: int, deadline: float) -> socket.socket:
    # Use the validated numeric address exactly; do not resolve the name again.
    for family, address in _resolve_relay(hostname, port):
        remaining = _remaining(deadline)
        sock = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        try:
            sock.settimeout(remaining)
            sock.connect(address)
        except OSError:
            sock.close()
        except BaseException:
            sock.close()
            raise
        else:
            return sock
    _remaining(deadline)
    raise OSError("No ordinary Talk TLS relay address connected")


def _start_then_stop(
    connection: ssl.SSLSocket, url: str, parameters: TtsStartParameters, deadline: float
) -> TtsStartReply:
    start = build_tts_extended_start(url, timestamp=parameters.timestamp, uuid=parameters.uuid)
    stop = build_tts_stop(url)

    def receive(size: int) -> bytes:
        connection.settimeout(_remaining(deadline))
        return connection.recv(size)

    connection.settimeout(_remaining(deadline))
    connection.sendall(start)
    reply = read_tts_start_reply(receive)
    if reply is None:
        raise PyEzvizError("Ordinary Talk relay closed before returning a start reply")
    if reply.kind != _START_RESPONSE or reply.selector != _START_ACCEPTED_SELECTOR:
        raise PyEzvizError("Unexpected ordinary Talk TLS start reply")
    if reply.status == _START_REDIRECT_STATUS:
        raise PyEzvizError("Ordinary Talk TLS redirect refused")
    if reply.status != 0:
        raise PyEzvizError("Ordinary Talk TLS start was not accepted")

    connection.settimeout(_remaining(deadline))
    connection.sendall(stop)
    # The stop write is not a remote acknowledgement. Do not read media or retry.
    return reply


def protected_tts_start_stop(
    relay: TtsRelay,
    parameters: TtsStartParameters,
    *,
    token_provider: Callable[[float], str],
    timeout: float = 8.0,
) -> TtsStartReply:
    """Send one start and, on explicit success, one stop on a verified socket.

    The caller supplies a legitimate Talk token provider, not a preview token
    or an account session ID. It is called once after the TLS handshake and
    must respect its remaining time budget. The system resolver may block
    independently; elapsed time is rechecked before connecting. No credentials
    or media are sent to an unverified endpoint, a redirect, or a fallback.
    """

    endpoint = relay.tls_candidate
    if endpoint is None:
        raise PyEzvizError("Device does not advertise an ordinary Talk TLS route")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Invalid ordinary Talk timeout")

    hostname, port = endpoint
    deadline = time.monotonic() + timeout
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with _connect_relay(hostname, port, deadline) as tcp:
            tcp.settimeout(_remaining(deadline))
            with context.wrap_socket(tcp, server_hostname=hostname) as connection:
                remaining = _remaining(deadline)
                try:
                    token = token_provider(remaining)
                except Exception:
                    # Provider failures may include credential-bearing response data.
                    raise PyEzvizError("Ordinary Talk token provider failed") from None
                url = build_tts_tls_url(relay, parameters, token)
                return _start_then_stop(connection, url, parameters, deadline)
    except ssl.SSLCertVerificationError:
        raise PyEzvizError("Ordinary Talk TLS relay certificate did not verify") from None
    except TimeoutError:
        raise PyEzvizError("Ordinary Talk TLS control exchange timed out") from None
    except OSError:
        raise PyEzvizError("Ordinary Talk TLS control transport failed") from None
