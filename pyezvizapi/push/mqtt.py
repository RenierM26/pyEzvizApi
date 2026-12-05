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
import logging
from threading import RLock
from typing import Any, TypedDict, cast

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
from pyezvizapi.push.longlink.profile import profile_for_token, synchronize_http_headers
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


def _registration_accepted(response: requests.Response) -> bool:
    """Return False only for an expired session; separate retries from fatal rejections."""
    code: int | None = response.status_code
    if 200 <= response.status_code < 300:
        try:
            code = meta_code(parse_json(response))
        except PyEzvizError:
            raise EzvizPushFatalError("Invalid channel-99 registration response") from None
        if code == 200:
            return True
    if code in (401, 403):
        return False
    if is_temporary_status(code):
        raise PyEzvizError("Channel-99 registration temporarily unavailable")
    raise EzvizPushFatalError("Channel-99 registration rejected")


def _discovery_binding(token: dict[str, Any]) -> tuple[Any, Any] | None:
    """Compare only the saved LBS destination when detecting superseded attempts."""
    urls = token.get("service_urls")
    if not isinstance(urls, dict):
        return None
    return urls.get("pushDasDomain"), urls.get("pushDasPort", 8666)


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
                    - 'service_urls': channel-99 pushDasDomain/pushDasPort discovery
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
        self._brand = (token or {}).get("brand", "ezviz")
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

    def get_push_diagnostics(self) -> dict[str, Any]:
        """Return credential-free channel-99 worker health."""
        if self._push_worker is None:
            return {
                "state": "idle",
                "worker_alive": False,
                "retry_delay_seconds": None,
                "attempts": 0,
                "transient_failures": 0,
                "last_error_type": None,
                "fatal_error_type": None,
                "session": None,
            }
        return self._push_worker.diagnostics()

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
        if self._brand == "ezviz-cn":
            state["account_brand"] = self._brand
        return state

    def _connect_channel99(self) -> None:
        """Start push in the background; persistence runs on the worker thread."""
        if self._on_token_updated is None:
            raise PyEzvizError("Channel-99 requires on_token_updated to durably save the token")
        token = cast(dict[str, Any], self._token)
        with self._token_lock:
            validated_push_serial(token, self._profile, feature_code=self._feature_code)

        def save_token(snapshot: dict[str, Any]) -> None:
            assert self._on_token_updated is not None
            try:
                self._on_token_updated(snapshot)
            except Exception as error:
                raise EzvizTokenPersistenceError(
                    "Failed to persist channel-99 credentials"
                ) from error

        def new_session() -> Channel99Session:
            # Logins may replace discovery or the user; bind each attempt to one
            # identity and HTTPS credential. An obsolete attempt must neither
            # overwrite current state nor turn a stale rejection into a fatal error.
            with self._token_lock:
                serial = validated_push_serial(
                    token, self._profile, feature_code=self._feature_code
                )
                api_url, user_id = token["api_url"], token["user_id"]
                session_id = cast(str, token["session_id"])
                state = deepcopy(token.get("push_state", {}))
                if not isinstance(state, dict):
                    raise PyEzvizError("Invalid saved push state")

                discovery = _discovery_binding(token)

                def same_identity() -> bool:
                    return (
                        _discovery_binding(token) == discovery
                        and token.get("api_url") == api_url
                        and token.get("brand", "ezviz") == self._brand
                        and token.get("push_profile") == self._profile.name
                        and token.get("user_id") == user_id
                        and token.get("feature_code") == self._feature_code
                    )

                def current() -> bool:
                    with self._token_lock:
                        return same_identity() and token.get("session_id") == session_id

                def adopt_session(rotated_session_id: str) -> None:
                    """Keep this attempt current after its own HTTPS refresh."""
                    nonlocal session_id
                    with self._token_lock:
                        if not same_identity() or token.get("session_id") != rotated_session_id:
                            raise PyEzvizError("Push credentials changed; reconnect required")
                        session_id = rotated_session_id

                def credentials_input() -> str:
                    with self._token_lock:
                        if not current():
                            raise PyEzvizError("Push credentials changed; reconnect required")
                        return session_id

                def save(snapshot: dict[str, Any]) -> None:
                    with self._token_lock:
                        if not current():
                            raise PyEzvizError("Push credentials changed; reconnect required")
                        # Stage a detached snapshot: a failed pre-allocation save
                        # must not poison the shared token with creation_pending.
                        # After allocation, the previously committed pending guard
                        # remains in place if saving the returned device keys fails.
                        committed_state = self._scoped_push_state(snapshot)
                        candidate = deepcopy(dict(token))
                        candidate["push_state"] = deepcopy(committed_state)
                        save_token(candidate)
                        if not current():
                            raise PyEzvizError("Push credentials changed; reconnect required")
                        token["push_state"] = committed_state

                return Channel99Session(
                    _push_endpoint(token.get("service_urls", {})),
                    serial,
                    credentials_input,
                    state,
                    save,
                    self._handle_payload,
                    prepare=lambda: self._prepare_channel99(
                        token, save_token, current, adopt_session
                    ),
                    is_current=current,
                )

        if self._push_worker is None:
            self._push_worker = PushWorker(new_session)
        self._push_worker.start()

    def _prepare_channel99(
        self,
        token: dict[str, Any],
        save_token: Callable[[dict[str, Any]], None],
        is_current: Callable[[], bool] | None = None,
        adopt_session: Callable[[str], None] | None = None,
    ) -> None:
        """Register push, refreshing rejected HTTPS credentials once per attempt."""
        # Isolate requests state from the owner's concurrent polling requests.
        with self._token_lock:
            session = isolated_session(self._session)
            synchronize_http_headers(
                session.headers,
                self._profile,
                token["session_id"],
                scope="profile",
                feature_code=self._feature_code,
            )
        # Mainland EzPushUtils sends a FormBody; the two existing apps send query
        # parameters, even on the same /v3/push/token route.
        as_form = self._profile.registration_as_form
        for attempt in range(2):
            with self._token_lock:
                if is_current is not None and not is_current():
                    return
                marker = self._profile.registration_marker
                if marker is not None and token.get("push_register_json") == marker:
                    return
                session.headers["sessionId"] = token["session_id"]
                url = f"https://{token['api_url']}{self._profile.registration_path}"
            response = session.put(
                url,
                data=self._profile.registration if as_form else None,
                params=None if as_form else self._profile.registration,
                timeout=self._timeout,
                allow_redirects=False,
            )
            if _registration_accepted(response):
                if marker is not None:
                    with self._token_lock:
                        if is_current is None or is_current():
                            save_token({**deepcopy(token), "push_register_json": marker})
                            if is_current is None or is_current():
                                token["push_register_json"] = marker
                return
            if attempt or not token.get("rf_session_id"):
                raise EzvizPushFatalError("Channel-99 session expired; reauthentication required")
            with self._token_lock:
                # Polling may have rotated the credential while registration
                # was in flight. Leave that superseded attempt to the worker
                # rather than refreshing the replacement credential again.
                if is_current is not None and not is_current():
                    return

                def notify() -> None:
                    # Keep the polling transport current even if persistence fails.
                    synchronize_http_headers(
                        self._session.headers,
                        profile_for_token(token),
                        token["session_id"],
                        scope="session",
                    )
                    if adopt_session is not None:
                        adopt_session(cast(str, token["session_id"]))
                    save_token(deepcopy(token))

                self._refresh_channel99(session, token, notify)

    def _refresh_channel99(
        self,
        session: requests.Session,
        token: dict[str, Any],
        notify: Callable[[], None],
    ) -> None:
        """Translate refresh failures requiring caller action into worker-fatal errors."""
        try:
            refresh_credentials(
                session,
                token,
                self._timeout,
                notify,
                lambda: discover_services(session, token, self._timeout),
                feature_code=self._feature_code,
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
                isinstance(cause, requests.HTTPError)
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
            _LOGGER.warning("MQTT decode error: msg=%s", str(err))
            return

        ext: dict[str, Any] = decoded.get("ext", {}) if isinstance(decoded.get("ext"), dict) else {}
        device_serial = ext.get("device_serial") or ext.get("deviceSerial")
        alert_code = ext.get("alert_type_code")
        msg_id = ext.get("msgId")

        if isinstance(device_serial, str) and device_serial:
            self._cache_message(device_serial, decoded)
            _LOGGER.debug(
                "MQTT msg: serial=%s alert_code=%s msg_id=%s",
                device_serial,
                alert_code,
                msg_id,
            )
        else:
            _LOGGER.debug(
                "MQTT message missing serial: alert_code=%s msg_id=%s",
                alert_code,
                msg_id,
            )

        if self._on_message_callback:
            try:
                self._on_message_callback(decoded)
            except Exception:
                _LOGGER.exception("The on_message_callback raised")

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
        return decode_notification(payload_bytes)
