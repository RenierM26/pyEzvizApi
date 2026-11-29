"""Exact byte reads shared by ordinary Talk parsers, without protocol policy.

Callers bound the requested size and each callback in time. This helper never
reads ahead, retries callback failures, or owns transport/lifetime budgets.
"""

from collections.abc import Callable

from pyezvizapi.exceptions import PyEzvizError


def read_exact(
    recv: Callable[[int], bytes],
    size: int,
    *,
    truncated_message: str,
    allow_eof: bool = False,
) -> bytes | None:
    """Read exactly size bytes; optionally accept EOF before the first byte."""
    data = bytearray()
    while len(data) < size:
        remaining = size - len(data)
        chunk = recv(remaining)
        if not chunk:
            if allow_eof and not data:
                return None
            raise PyEzvizError(truncated_message)
        if len(chunk) > remaining:
            raise PyEzvizError("Ordinary Talk reader exceeded the requested size")
        data.extend(chunk)
    return bytes(data)
