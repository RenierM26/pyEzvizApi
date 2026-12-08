"""In-memory continuation state for mainland trusted-device approval."""

from collections.abc import Mapping
from dataclasses import dataclass, replace
import re
import time

from pyezvizapi.cloud.mainland_preflight import MainlandLoginRoute
from pyezvizapi.exceptions import EzvizLoginError

_TERMINAL_CHALLENGE_SECONDS = 300


@dataclass(frozen=True, repr=False)
class MainlandTerminalApproval:
    """Bound to one login attempt; never stored in a session or exported token."""

    account: str
    password_digest: str
    route: MainlandLoginRoute
    expires_at: float
    access_token: str | None

    @classmethod
    def from_refusal(
        cls,
        result: Mapping[str, object],
        *,
        account: str,
        password_digest: str,
        route: MainlandLoginRoute,
    ) -> "MainlandTerminalApproval | None":
        # Android exposes trusted-device verification for a 6002 and uses the
        # *top-level* accessToken to dispatch it. Never accept a session or tempId.
        token = result.get("accessToken")
        if not isinstance(token, str) or re.fullmatch(r"[!-~]{1,2048}", token) is None:
            return None
        return cls(
            account, password_digest, route, time.monotonic() + _TERMINAL_CHALLENGE_SECONDS, token
        )

    def matches(self, account: str | None, password_digest: str | None) -> bool:
        return (
            self.account == account
            and self.password_digest == password_digest
            and time.monotonic() < self.expires_at
        )

    def code_requested(self) -> "MainlandTerminalApproval":
        return replace(self, access_token=None)


def terminal_state_error() -> EzvizLoginError:
    return EzvizLoginError(
        "No matching mainland trusted-device step is pending; start a fresh login explicitly.",
        reason="mainland_terminal_challenge_unavailable",
    )
