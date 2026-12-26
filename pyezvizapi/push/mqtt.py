"""EZVIZ channel-99 push client with the historical MQTTClient API name.

Login registration uses the Android profile; LBS negotiates the device/session
keys before a background MQTT connection delivers decoded notifications.
Call EzvizClient.enable_channel99() to migrate an old web-profile login and
provide a synchronous token persistence callback before connecting.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass
import logging
from threading import Event, RLock
from typing import Any, Literal, TypedDict, cast

import requests

from pyezvizapi.cloud.auth import (
    RefreshRejected,
    discover_services,
    isolated_session,
    refresh_credentials,
)
from pyezvizapi.cloud.identity import channel99_profile, resolve_feature_code
from pyezvizapi.cloud.responses import is_temporary_status, meta_code, parse_json
from pyezvizapi.cloud.token import (
    ClientToken as EzvizToken,
    ServiceUrls,
    _push_endpoint,
    validated_push_serial,
)
from pyezvizapi.constants import (
    ANDROID_PROFILE,
    DEFAULT_TIMEOUT,
    FEATURE_CODE,
    MAINLAND_CHANNEL99_PROFILE,
    MAINLAND_OMITTED_HEADERS,
    PROFILE as PUSH_PROFILE,
    REGISTER as PUSH_REGISTER,
)
from pyezvizapi.exceptions import (
    EzvizAuthTokenExpired,
    EzvizAuthVerificationCode,
    EzvizPushFatalError,
    EzvizTokenPersistenceError,
    HTTPError,
    PyEzvizError,
)
from pyezvizapi.push._fields import serial_problem
from pyezvizapi.push._structure import DeliveryCounters, trace_notification
from pyezvizapi.push.longlink.profile import synchronize_http_headers
from pyezvizapi.push.longlink.session import Channel99Session
from pyezvizapi.push.longlink.worker import PushWorker
from pyezvizapi.push.notifications import EXT_FIELD_NAMES, EXT_INT_FIELDS, decode_notification

__all__ = [
    "ANDROID_PROFILE",
    "EXT_FIELD_NAMES",
    "EXT_INT_FIELDS",
    "PUSH_PROFILE",
    "PUSH_REGISTER",
    "EzvizToken",
    "MQTTClient",
    "MqttData",
    "ServiceUrls",
]

_LOGGER = logging.getLogger("pyezvizapi.mqtt")


# ---------------------------------------------------------------------------
# Typed structures
# ---------------------------------------------------------------------------


class MqttData(TypedDict):
    """Typed dictionary for EZVIZ MQTT connection data."""

    mqtt_clientid: str | None
    ticket: str | None
    push_url: str


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


def _registration_result(
    response: requests.Response, *, retry_business_404: bool
) -> Literal["accepted", "expired", "retry"]:
    """Distinguish a missing mainland registration from an HTTP 404."""
    code: int | None = response.status_code
    if 200 <= response.status_code < 300:
        try:
            code = meta_code(parse_json(response))
        except PyEzvizError:
            raise EzvizPushFatalError("Invalid channel-99 registration response") from None
        if code == 200:
            return "accepted"
        if code == 404 and retry_business_404:
            return "retry"
    if code in (401, 403):
        return "expired"
    if is_temporary_status(code):
        raise PyEzvizError("Channel-99 registration temporarily unavailable")
    raise EzvizPushFatalError("Channel-99 registration rejected")


def _discovery_binding(token: dict[str, Any]) -> tuple[object, object] | None:
    urls = token.get("service_urls")
    if not isinstance(urls, dict):
        return None
    return urls.get("pushDasDomain"), urls.get("pushDasPort", 8666)


@dataclass(repr=False)
class _Channel99Attempt:
    """Identity and rotating credential binding, accessed under the token lock."""

    identity: tuple[object, ...]
    region: str
    session_id: str
    discovery: tuple[object, object] | None
    refreshed: bool = False

    @staticmethod
    def identity_for(token: dict[str, Any]) -> tuple[object, ...]:
        return (
            token.get("brand", "ezviz"),
            token.get("push_profile"),
            token.get("user_id"),
            token.get("feature_code"),
        )

    def current(self, token: dict[str, Any]) -> bool:
        return (
            self.identity_for(token) == self.identity
            and token.get("api_url") == self.region
            and token.get("session_id") == self.session_id
            and (self.discovery is None or _discovery_binding(token) == self.discovery)
        )

    def adopt(self, token: dict[str, Any], *, refreshed: bool = False) -> None:
        if self.identity_for(token) != self.identity:
            raise PyEzvizError("Push credentials changed; reconnect required")
        self.region, self.session_id = token["api_url"], token["session_id"]
        self.discovery = _discovery_binding(token)
        self.refreshed |= refreshed


class MQTTClient:
    """MQTT client for Ezviz push notifications.

    Handles the Ezviz-specific registration and connection process,
    maintains a persistent MQTT connection, and processes incoming messages.

    Messages are stored per device_serial in `messages_by_device`, and an optional
    callback can be provided to handle messages as they arrive.

    Typical usage::

        client = MQTTClient(token=auth_token)
        client.connect(clean_session=True)

        # Access last message for a device
        last_msg = client.messages_by_device.get(device_serial)

        # Stop the client when done
        client.stop()
    """

    def __init__(
        self,
        token: EzvizToken | dict,
        session: requests.Session,
        timeout: int = DEFAULT_TIMEOUT,
        on_message_callback: Callable[[dict[str, Any]], None] | None = None,
        *,
        max_messages: int = 1000,
        on_token_updated: Callable[[dict[str, Any]], None] | None = None,
        _token_lock: RLock | None = None,
        feature_code: str | None = None,
    ) -> None:
        """Initialize the Ezviz MQTT client.

        This client handles registration with the Ezviz push service, maintains
        a persistent MQTT connection, and decodes incoming push messages.

        Args:
            token (dict): Authentication token dictionary returned by EzvizClient.login().
                Must include:
                    - 'username': Ezviz account username (The account aliase or generated one.)
                    - 'session_id': session token for API access
                Optional cached 'service_urls' are rediscovered by the worker if absent.
            timeout (int, optional): HTTP request timeout in seconds. Defaults to DEFAULT_TIMEOUT.
            session (requests.Session): Pre-configured requests session for HTTP calls.
            on_message_callback (Callable[[dict[str, Any]], None], optional): Optional callback function
                that will be called for each decoded MQTT message. The callback receives
                a dictionary with the message data. Defaults to None.
            on_token_updated:
                Synchronous callback receiving the complete token snapshot. Must
                durably save it before returning; required for push reception.
            max_messages:
                Maximum number of device entries kept in :attr:`messages_by_device`.
                Oldest entries are evicted when the limit is exceeded. Defaults to ``1000``.

        Raises:
            PyEzvizError: If the provided token is missing required fields.
        """
        self._profile = channel99_profile(token or {})
        if not token or not token.get("username"):
            raise PyEzvizError(
                "Ezviz internal username is required. Ensure EzvizClient.login() was called first."
            )

        self._feature_code = resolve_feature_code(feature_code, FEATURE_CODE)

        # Requests session (synchronous)
        self._token_lock = _token_lock if _token_lock is not None else RLock()
        self._session = session

        self._token: EzvizToken | dict = token
        self._timeout: int = timeout
        self._on_message_callback = on_message_callback
        self._on_token_updated = on_token_updated
        self._push_worker: PushWorker | None = None
        self._delivery = DeliveryCounters()
        self._max_messages: int = max_messages

        # Keep last payload per device, bounded by ``max_messages``
        self.messages_by_device: OrderedDict[str, dict[str, Any]] = OrderedDict()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def connect(self, *, clean_session: bool = False, keepalive: int = 60) -> None:
        """Start background channel-99 registration, negotiation and reception.

        Returns before broker acceptance. Keep polling independent of push.
        clean_session and keepalive remain accepted for source compatibility;
        channel-99 uses its native clean-session profile and server keepalive.
        """
        if self._token.get("push_profile") != self._profile.name:
            raise EzvizAuthTokenExpired(
                "Legacy push registration is no longer supported; migrate with "
                "EzvizClient.enable_channel99() and persist the returned token"
            )
        self._connect_channel99()

    def raise_if_failed(self) -> None:
        """Raise a fatal background error; call periodically while listening."""
        if self._push_worker is not None:
            self._push_worker.raise_if_failed()

    def get_push_diagnostics(self, *, include_delivery: bool = False) -> dict[str, Any]:
        """Return credential-free worker health and optionally message counts.

        The delivery snapshot covers this listener's lifetime, including retries.
        Counters are in memory only, not per device. Reading does not reset them.
        """
        if self._push_worker is None:
            result: dict[str, Any] = {
                "state": "idle",
                "worker_alive": False,
                "retry_delay_seconds": None,
                "attempts": 0,
                "transient_failures": 0,
                "last_error_type": None,
                "fatal_error_type": None,
                "session": None,
            }
        else:
            result = self._push_worker.diagnostics()
        if include_delivery:
            result["delivery"] = self._delivery.snapshot()
        return result

    def stop(self) -> None:
        """Cancel push without calling the obsolete HTTP stop endpoint.

        Raises TimeoutError if in-flight setup exceeds the worker join deadline.
        Cancellation remains signalled; do not start another worker until it exits.
        """
        if self._push_worker is not None:
            self._push_worker.stop()

    def _scoped_push_state(self, snapshot: dict[str, Any]) -> dict[str, Any]:
        """Isolate mainland keys on disk without changing the shared ys7 wire namespace."""
        state = deepcopy(snapshot)
        if self._profile is MAINLAND_CHANNEL99_PROFILE:
            state["account_brand"] = "ezviz-cn"
        return state

    def _connect_channel99(self) -> None:
        """Start push in the background; persistence runs on the worker thread."""
        if self._on_token_updated is None:
            raise PyEzvizError("Channel-99 requires on_token_updated to durably save the token")
        token = cast(dict[str, Any], self._token)
        with self._token_lock:
            # Rotation can persist before discovery succeeds. Permit an absent
            # cache, but still reject malformed saved endpoints before starting.
            validated_push_serial(
                token, self._profile, feature_code=self._feature_code, require_discovery=False
            )

        def save_token(snapshot: dict[str, Any]) -> None:
            assert self._on_token_updated is not None
            try:
                self._on_token_updated(snapshot)
            except Exception as error:
                raise EzvizTokenPersistenceError(
                    "Failed to persist channel-99 credentials"
                ) from error

        if self._push_worker is None:
            self._push_worker = PushWorker(lambda: self._new_channel99_session(token, save_token))
        self._push_worker.start()

    def _new_channel99_session(
        self, token: dict[str, Any], save_token: Callable[[dict[str, Any]], None]
    ) -> Channel99Session:
        # A previous refresh may have committed a new region before discovery
        # failed. Validate identity now, then retry missing discovery in run().
        with self._token_lock:
            serial = validated_push_serial(
                token, self._profile, feature_code=self._feature_code, require_discovery=False
            )
            attempt = _Channel99Attempt(
                _Channel99Attempt.identity_for(token),
                token["api_url"],
                token["session_id"],
                _discovery_binding(token),
            )
            state = deepcopy(token.get("push_state", {}))
            endpoint = _push_endpoint(token["service_urls"]) if "service_urls" in token else None

        closed = Event()

        def current() -> bool:
            with self._token_lock:
                return attempt.current(token)

        def prepare() -> tuple[str, int] | None:
            self._prepare_channel99(
                token,
                save_token,
                current,
                lambda: attempt.adopt(token, refreshed=True),
                closed=closed,
            )
            with self._token_lock:
                if closed.is_set() or not current():
                    return None
                return self._channel99_endpoint(token, save_token, attempt)

        def credentials_input() -> str:
            with self._token_lock:
                if not current():
                    raise PyEzvizError("Push credentials changed; reconnect required")
                return attempt.session_id

        def save(snapshot: dict[str, Any]) -> None:
            with self._token_lock:
                if not current():
                    raise PyEzvizError("Push credentials changed; reconnect required")
                # A failed pre-allocation save must not poison the shared token.
                # A failed post-allocation save must leave creation_pending intact.
                committed_state = self._scoped_push_state(snapshot)
                candidate = deepcopy(token)
                candidate["push_state"] = deepcopy(committed_state)
                save_token(candidate)
                if not current():
                    raise PyEzvizError("Push credentials changed; reconnect required")
                token["push_state"] = committed_state

        def recover_auth(cancelled: Callable[[], bool]) -> tuple[str, int] | None:
            return self._recover_channel99_auth(token, attempt, save_token, cancelled)

        connection = Channel99Session(
            endpoint,
            serial,
            credentials_input,
            state,
            save,
            self._handle_payload,
            prepare=prepare,
            closed=closed,
            is_current=current,
            recover_auth=recover_auth if self._profile is ANDROID_PROFILE else None,
        )
        # Reconnects replace the session, not the listener's delivery totals.
        connection.delivery = self._delivery
        return connection

    def _recover_channel99_auth(
        self,
        token: dict[str, Any],
        attempt: _Channel99Attempt,
        save_token: Callable[[dict[str, Any]], None],
        cancelled: Callable[[], bool],
    ) -> tuple[str, int] | None:
        with self._token_lock:
            if cancelled() or attempt.identity_for(token) != attempt.identity:
                return None
            if not attempt.current(token):
                if not token.get("session_id"):
                    return None
                # Polling already supplied new credentials for the same push
                # identity. Use them without another HTTP refresh.
                validated_push_serial(
                    token, self._profile, feature_code=self._feature_code, require_discovery=False
                )
                attempt.adopt(token)
            elif attempt.refreshed:
                raise EzvizPushFatalError(
                    "Channel-99 session rejected after refresh; reauthentication required"
                )
            else:
                self._refresh_channel99(
                    self._channel99_http_session(token),
                    token,
                    save_token,
                    lambda: attempt.adopt(token, refreshed=True),
                )
            return None if cancelled() else self._channel99_endpoint(token, save_token, attempt)

    def _prepare_channel99(
        self,
        token: dict[str, Any],
        save_token: Callable[[dict[str, Any]], None],
        is_current: Callable[[], bool] | None = None,
        adopt_session: Callable[[], None] | None = None,
        *,
        closed: Event | None = None,
    ) -> None:
        """Allow one credential refresh and one independent mainland registration retry."""
        close_event = closed if closed is not None else Event()

        def cancelled() -> bool:
            return close_event.is_set() or (is_current is not None and not is_current())

        session: requests.Session | None = None
        marker = self._profile.registration_marker
        # Mainland EzPushUtils uses a form; international and Beans View use a query.
        as_form = self._profile.registration_as_form
        retry_business_404 = self._profile is MAINLAND_CHANNEL99_PROFILE
        refreshed = False
        while True:
            with self._token_lock:
                if cancelled():
                    return
                if marker is not None and token.get("push_register_json") == marker:
                    return
                if session is None:
                    session = self._channel99_http_session(token)
                session.headers["sessionId"] = token["session_id"]
                url = f"https://{token['api_url']}{self._profile.registration_path}"
            response = session.put(
                url,
                headers=dict.fromkeys(MAINLAND_OMITTED_HEADERS)
                if self._profile is MAINLAND_CHANNEL99_PROFILE
                else None,
                data=self._profile.registration if as_form else None,
                params=None if as_form else self._profile.registration,
                timeout=self._timeout,
                allow_redirects=False,
            )
            result = _registration_result(response, retry_business_404=retry_business_404)
            if result == "retry":
                retry_business_404 = False
                # Wait outside the token lock. Recheck the binding and marker before resending.
                if close_event.wait(5):
                    return
                continue
            if result == "accepted":
                if marker is not None:
                    with self._token_lock:
                        if is_current is None or is_current():
                            save_token({**deepcopy(token), "push_register_json": marker})
                            if is_current is None or is_current():
                                token["push_register_json"] = marker
                return
            with self._token_lock:
                # A polling login may have rotated the credential while the
                # update was in flight. Do not refresh the replacement again.
                if cancelled():
                    return
                if refreshed:
                    raise EzvizPushFatalError(
                        "Channel-99 session expired; reauthentication required"
                    )
                refreshed = True
                self._refresh_channel99(session, token, save_token, adopt_session)

    def _channel99_http_session(self, token: dict[str, Any]) -> requests.Session:
        """Borrow HTTP transport without changing the polling request state."""
        session = isolated_session(self._session)
        synchronize_http_headers(
            session.headers,
            self._profile,
            token["session_id"],
            scope="profile",
            feature_code=self._feature_code,
        )
        return session

    def _channel99_endpoint(
        self,
        token: dict[str, Any],
        save_token: Callable[[dict[str, Any]], None],
        attempt: _Channel99Attempt,
    ) -> tuple[str, int]:
        if "service_urls" in token:
            attempt.discovery = _discovery_binding(token)
            return _push_endpoint(token["service_urls"])
        # A handoff commits credentials before discovery. Retry a failed
        # discovery with those credentials, never the previous region's LBS.
        urls = discover_services(self._channel99_http_session(token), token, self._timeout)
        endpoint = _push_endpoint(urls)
        save_token({**deepcopy(token), "service_urls": deepcopy(urls)})
        if attempt.current(token):
            token["service_urls"] = urls
            attempt.discovery = _discovery_binding(token)
        return endpoint

    def _refresh_channel99(
        self,
        session: requests.Session,
        token: dict[str, Any],
        save_token: Callable[[dict[str, Any]], None],
        adopt_session: Callable[[], None] | None,
    ) -> None:
        """Refresh under the token lock without a password-login fallback."""
        if not token.get("rf_session_id"):
            raise EzvizPushFatalError("Channel-99 session expired; reauthentication required")
        rotated = False

        def notify() -> None:
            nonlocal rotated
            # Keep polling headers current even if persistence fails.
            synchronize_http_headers(
                self._session.headers, self._profile, token["session_id"], scope="session"
            )
            if adopt_session is not None:
                adopt_session()
            rotated = True
            save_token(deepcopy(token))

        def discover() -> dict[str, Any]:
            urls = discover_services(session, token, self._timeout)
            _push_endpoint(urls)
            return urls

        try:
            refresh_credentials(
                session, token, self._timeout, notify, discover, feature_code=self._feature_code
            )
        except EzvizAuthVerificationCode as error:
            raise EzvizPushFatalError(
                "Channel-99 refresh requires terminal verification"
            ) from error
        except (EzvizAuthTokenExpired, RefreshRejected) as error:
            raise EzvizPushFatalError(
                "Channel-99 session expired; reauthentication required"
            ) from error
        except HTTPError as error:
            cause = error.__cause__
            if (
                not rotated
                and isinstance(cause, requests.HTTPError)
                and cause.response is not None
                and 400 <= cause.response.status_code < 500
                and not is_temporary_status(cause.response.status_code)
            ):
                raise EzvizPushFatalError(
                    "Channel-99 refresh rejected; reauthentication required"
                ) from error
            raise

    # ------------------------------------------------------------------
    # MQTT callbacks
    # ------------------------------------------------------------------

    def _handle_payload(self, payload: bytes) -> None:
        """Preserve the public decoded-message/cache contract across transports."""
        try:
            decoded = self.decode_mqtt_message(payload)
        except PyEzvizError as err:
            self._delivery.increment("decode_errors")
            _LOGGER.warning("MQTT decode error: msg=%s", str(err))
            return

        self._delivery.increment("decoded")
        trace_notification(decoded)
        ext: dict[str, Any] = decoded.get("ext", {}) if isinstance(decoded.get("ext"), dict) else {}
        device_serial = ext.get("device_serial") or ext.get("deviceSerial")
        # Preserve legacy JSON cache priority without an envelope serial.
        # For CSV or an explicit outer identity, never replace a device's
        # last report when the identifiers disagree. Still deliver the callback.
        check_identity = "channel_type" in ext or "deviceSerial" in decoded
        if (
            isinstance(device_serial, str)
            and device_serial
            and (not check_identity or serial_problem(decoded, ext) is None)
        ):
            self._cache_message(device_serial, decoded)

        if self._on_message_callback:
            self._delivery.increment("callback_attempts")
            try:
                self._on_message_callback(decoded)
            except Exception:
                self._delivery.increment("callback_errors")
                _LOGGER.exception("The on_message_callback raised")
        else:
            self._delivery.increment("no_callback")

    def _cache_message(self, device_serial: str, payload: dict[str, Any]) -> None:
        """Cache latest message per device with an LRU-like policy.

        Parameters:
            device_serial (str): Device serial extracted from the message ``ext``.
            payload (dict[str, Any]): Decoded message dictionary to store.
        """
        # Move existing to the end or insert new
        if device_serial in self.messages_by_device:
            del self.messages_by_device[device_serial]
        self.messages_by_device[device_serial] = payload
        # Evict oldest if above limit
        while len(self.messages_by_device) > self._max_messages:
            self.messages_by_device.popitem(last=False)

    # ------------------------------------------------------------------
    # Public decoding API
    # ------------------------------------------------------------------

    def decode_mqtt_message(self, payload_bytes: bytes) -> dict[str, Any]:
        """Decode a notification without changing connection lifecycle.

        Standard alarm compatibility fields are retained; call/control messages
        use their own schema. Invalid JSON/UTF-8 or non-object roots raise
        PyEzvizError so the receiver can discard one message and keep listening.
        """
        return decode_notification(payload_bytes, profile=self._profile)
