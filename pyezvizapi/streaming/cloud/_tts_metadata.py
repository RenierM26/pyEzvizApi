"""Private authenticated ordinary Talk metadata acquisition; no relay operations.

Unlike the offline selector, this adapter never accepts inventory JSON or a
caller-declared trust flag. It owns a fresh verified HTTPS request using the
current EzvizClient session, then issues a process-local, expiring snapshot.
"""

from __future__ import annotations

from collections.abc import Mapping
import hmac
import json
import re
import secrets
from threading import Lock
import time
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import UnsupportedAlgorithm
import requests

from pyezvizapi.cloud.budget import budgeted_http_call
from pyezvizapi.cloud.deadline import (
    bounded_request_timeout,
    request_budget_lock,
    request_deadline,
)
from pyezvizapi.cloud.endpoints import API_ENDPOINT_PAGELIST
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.push.longlink.profile import profile_for_token, synchronize_http_headers
from pyezvizapi.streaming.cloud._tts_provisioning import (
    TtsKeySnapshot,
    require_same_tts_key_binding,
    select_tts_key_snapshot,
)

if TYPE_CHECKING:
    from pyezvizapi.client import EzvizClient

# Deliberately narrower than arbitrary vendor suffixes: credentials belong only
# on the existing signed-in account API origin, never a relay/response URL.
_ACCOUNT_API = re.compile(
    r"api(?:i(?:[a-z0-9-]{0,58}[a-z0-9])?)?\.(?:ezvizlife|ezviz)\.com", re.ASCII
)
_SESSION_ID = re.compile(r"[!-~]{1,2048}", re.ASCII)
_SERIAL = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_FEATURE_CODE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_HTTP_TIMEOUT = 5.0
_BODY_LIMIT = 1024 * 1024
_IDENTITY_FIELDS = (
    "api_url",
    "session_id",
    "rf_session_id",
    "username",
    "user_id",
    "push_profile",
    "brand",
)


def _invalid() -> PyEzvizError:
    return PyEzvizError("Ordinary Talk metadata acquisition or binding is invalid")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate members at every depth, including escaped key aliases."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _invalid()
        result[key] = value
    return result


def _now_ms() -> int:
    return time.monotonic_ns() // 1_000_000


def _destination(login: Mapping[str, Any]) -> tuple[str, str]:
    host, session_id = login.get("api_url"), login.get("session_id")
    if (
        not isinstance(host, str)
        or not _ACCOUNT_API.fullmatch(host)
        or not isinstance(session_id, str)
        or not _SESSION_ID.fullmatch(session_id)
    ):
        raise _invalid()
    return host, session_id


def _check_inventory(inventory: dict[str, Any], serial: str) -> None:  # noqa: PLR0912
    """Reject cross-device, aliased, deferred or contradictory scoped rows."""
    meta = inventory.get("meta")
    if not isinstance(meta, dict) or meta.get("code") not in (200, "200"):
        raise _invalid()
    deferred = meta.get("moreInfo")
    if isinstance(deferred, dict) and any(key in deferred for key in ("TTS", "VTM")):
        raise _invalid()
    page = inventory.get("page")
    if page is not None and (
        not isinstance(page, dict)
        or type(page.get("hasNext")) not in (bool, int)
        or page["hasNext"] != 0
    ):
        raise _invalid()
    devices, resources = inventory.get("deviceInfos"), inventory.get("resourceInfos")
    if (
        not isinstance(devices, list)
        or len(devices) != 1
        or not isinstance(devices[0], dict)
        or devices[0].get("deviceSerial") != serial
        or not isinstance(resources, list)
        or not resources
    ):
        raise _invalid()
    resource_ids: set[str] = set()
    channels: set[str] = set()
    for resource in resources:
        if not isinstance(resource, dict) or resource.get("deviceSerial") != serial:
            raise _invalid()
        resource_id, channel = resource.get("resourceId"), resource.get("localIndex")
        # Some scoped inventories include a device-level row at index zero.
        # Keep its identity checks; only the positive selected video channel
        # can supply the Talk key. Other zero/aliased indices remain invalid.
        resource_type = resource.get("resourceType")
        device_level = (
            type(resource_type) in (int, str) and str(resource_type) == "0" and str(channel) == "0"
        )
        if (
            not isinstance(resource_id, str)
            or not resource_id.strip()
            or resource_id != resource_id.strip()
            or resource_id in resource_ids
            or type(channel) not in (int, str)
            or not str(channel).isascii()
            or not str(channel).isdigit()
            or (not str(channel).startswith(tuple("123456789")) and not device_level)
            or str(channel) in channels
        ):
            raise _invalid()
        resource_ids.add(resource_id)
        channels.add(str(channel))
    for section, identities in (("TTS", {serial}), ("VTM", resource_ids)):
        rows = inventory.get(section)
        if not isinstance(rows, dict) or not rows or not rows.keys() <= identities:
            raise _invalid()
        for identity, row in rows.items():
            if not isinstance(row, dict):
                raise _invalid()
            # Map keys are authoritative in the app. Embedded identity, when
            # present, must agree; it must not quietly overwrite that binding.
            if "deviceSerial" in row and row["deviceSerial"] != serial:
                raise _invalid()
            if section == "VTM" and "resourceId" in row and row["resourceId"] != identity:
                raise _invalid()


class TtsMetadataSource:
    """Fetch one serial-scoped account observation; retain only its receipt.

    Requires an already signed-in client. Never logs in, refreshes a session,
    follows redirects, inherits client adapters/proxies, or connects to a
    relay. The client token lock serializes this observation with supported
    login/refresh operations. Receipt times use process-local monotonic ms.
    """

    def __init__(self, client: EzvizClient) -> None:
        self._client = client
        self._account_session = client._session  # noqa: SLF001
        self._salt = secrets.token_bytes(32)
        self._identity: bytes | None = None
        self._epoch = secrets.token_hex(16)
        self._receipt: TtsKeySnapshot | None = None
        # Local trust state never waits for account/network work. Lock order is
        # token -> state; no operation holds state while acquiring token.
        self._state_lock = Lock()
        self._generation = 0

    def _login(self) -> dict[str, Any]:
        # Do not retain password/account credential fields unrelated to binding.
        token = self._client.export_token()
        login = {key: token.get(key) for key in _IDENTITY_FIELDS if key in token}
        login["feature_code"] = self._client.feature_code
        _destination(login)
        feature_code = login["feature_code"]
        if not isinstance(feature_code, str) or not _FEATURE_CODE.fullmatch(feature_code):
            raise _invalid()
        if any(value is not None and not isinstance(value, str) for value in login.values()):
            raise _invalid()
        return login

    def _revoke(self, generation: int | None = None, *, reset_identity: bool = False) -> int:
        """Revoke locally, without account-lock acquisition or deadline checks."""
        with self._state_lock:
            # A delayed failure must not overwrite a newer acquisition/revocation.
            if generation is None or generation == self._generation:
                self._generation += 1
                self._receipt = None
                if reset_identity:
                    self._identity = None
            return self._generation

    def _epoch_for(self, login: dict[str, Any], generation: int) -> str:
        identity = hmac.digest(self._salt, json.dumps(login, sort_keys=True).encode(), "sha256")
        account_session = self._client._session  # noqa: SLF001
        with self._state_lock:
            if generation != self._generation:
                raise _invalid()
            if (
                self._identity is None
                or not hmac.compare_digest(identity, self._identity)
                or account_session is not self._account_session
            ):
                self._account_session = account_session
                self._identity = identity
                self._epoch = secrets.token_hex(16)
                self._receipt = None
            return self._epoch

    def fetch(self, serial: str, channel: int, *, max_age_ms: int) -> TtsKeySnapshot:
        """Acquire and validate metadata; every attempt revokes the old receipt.

        max_age_ms is required local policy, not a claimed server key TTL.
        Acquisition time is conservatively the request start, so network time
        consumes freshness. Only the exact device resource route is used; no
        account pagination merge, regional fallback or separate VTM key merge.
        """
        generation = self._revoke()
        try:
            with (
                request_deadline(time.monotonic() + _HTTP_TIMEOUT),
                request_budget_lock(
                    self._client._token_lock  # noqa: SLF001
                ),
            ):
                if (
                    not isinstance(serial, str)
                    or not _SERIAL.fullmatch(serial)
                    or type(channel) is not int
                    or channel < 1
                    or type(max_age_ms) is not int
                    or max_age_ms <= 0
                ):
                    raise _invalid()
                login = self._login()
                epoch = self._epoch_for(login, generation)
                started = _now_ms()
                payload = self._fetch_inventory(login, serial)
                # Defensive post-check also catches unsupported direct mutation
                # or a re-entrant callback changing token state during a fetch.
                if self._epoch_for(self._login(), generation) != epoch:
                    raise _invalid()
                _check_inventory(payload, serial)
                receipt = select_tts_key_snapshot(
                    payload,
                    serial=serial,
                    channel=channel,
                    account_epoch=epoch,
                    received_at_ms=started,
                    valid_until_ms=started + max_age_ms,
                )
                with self._state_lock:
                    if generation != self._generation:
                        raise _invalid()
                    require_same_tts_key_binding(receipt, receipt, now_ms=_now_ms())
                    self._receipt = receipt
                return receipt
        except (
            PyEzvizError,
            requests.RequestException,
            OSError,
            ValueError,
            TypeError,
            RecursionError,
            UnsupportedAlgorithm,
        ):
            # Requests failures may contain session headers, URLs or body data.
            # Suppress the exception chain as well as sanitizing the message.
            self._revoke(generation)
            raise _invalid() from None

    def streaming_token(self, receipt: TtsKeySnapshot) -> str:
        """Get one token from the same account epoch, never from a relay URL.

        This does not establish relay/device identity. Callers must choose and
        enforce their explicit transport policy before sending the token.
        """
        from pyezvizapi.streaming.cloud._tts_smoke import (  # noqa: PLC0415 - lazy token helper
            _login_destination,
            _single_tts_token,
        )

        try:
            with (
                request_deadline(time.monotonic() + _HTTP_TIMEOUT),
                request_budget_lock(self._client._token_lock),  # noqa: SLF001
            ):
                self.require_current(receipt)
                login = self._login()
                token = _single_tts_token(login, _login_destination(login), _HTTP_TIMEOUT)
                self.require_current(receipt)
                return token
        except Exception:
            self.invalidate()
            raise _invalid() from None

    def invalidate(self) -> None:
        """Discard receipts on an application-known logout or revocation.

        The SDK has no universal login-generation counter. Call this before a
        logout attempt, including a 401 logout that leaves SDK state unchanged.
        """
        self._revoke(reset_identity=True)

    def require_current(self, receipt: TtsKeySnapshot) -> None:
        """Check issuer identity, current account epoch and freshness, without I/O.

        A deserialized/replaced snapshot is not an acquisition receipt. This is
        a point-in-time check, not a lease preventing later account changes.
        Any failed check conservatively revokes its generation's receipt.
        """
        with self._state_lock:
            generation = self._generation
        try:
            with (
                request_deadline(time.monotonic() + _HTTP_TIMEOUT),
                request_budget_lock(
                    self._client._token_lock  # noqa: SLF001
                ),
            ):
                epoch = self._epoch_for(self._login(), generation)
                with self._state_lock:
                    if (
                        generation != self._generation
                        or not isinstance(receipt, TtsKeySnapshot)
                        or receipt is not self._receipt
                        or receipt.account_epoch != epoch
                    ):
                        raise _invalid()
                    require_same_tts_key_binding(receipt, receipt, now_ms=_now_ms())
        except (PyEzvizError, OSError, ValueError, TypeError):
            self._revoke(generation)
            raise _invalid() from None

    @staticmethod
    def _fetch_inventory(login: dict[str, Any], serial: str) -> dict[str, Any]:
        host, session_id = _destination(login)
        path = f"{API_ENDPOINT_PAGELIST.rsplit('/', 1)[0]}/{serial}"
        with requests.Session() as http:
            http.trust_env = False
            synchronize_http_headers(
                http.headers,
                profile_for_token(login),
                session_id,
                scope="profile",
                feature_code=login["feature_code"],
            )
            with budgeted_http_call(
                http,
                "get",
                url=f"https://{host}{path}",
                params={"filter": "TTS,VTM"},
                headers={"eibLine": "ezviz"},
                allow_redirects=False,
                verify=True,
                timeout=bounded_request_timeout(_HTTP_TIMEOUT),
                max_body_bytes=_BODY_LIMIT,
                body_status=200,
            ) as response:
                if response.status_code != 200 or response.history:
                    raise _invalid()
                payload = json.loads(response.content, object_pairs_hook=_unique_object)
                if not isinstance(payload, dict):
                    raise _invalid()
                return payload
