"""Explicit experimental Talk routes; no automatic fallback or audio devices.

Local-direct delegates the existing trusted-LAN AAC implementation. Relay
requires explicit legacy consent; its native ECDH framing is NOT secure
payload authentication or vendor-authenticated camera identity. P2P/DTLS
remains incomplete. Construction performs no network I/O.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
import math
import re
from threading import Event, Lock
import time
from typing import TYPE_CHECKING, Literal, Self

from cryptography.hazmat.primitives.asymmetric import ec

from pyezvizapi.cloud.deadline import request_deadline
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import TtsStartParameters, build_tts_legacy_url
from pyezvizapi.streaming.cloud._tts_control import _connect_relay
from pyezvizapi.streaming.cloud._tts_legacy_io import (
    LegacyTtsIO,
    TtsStartResponseHeader,
    _remaining,
)
from pyezvizapi.streaming.cloud._tts_media import (
    TtsMediaAssembler,
    TtsMediaPreset,
    tts_media_preset,
)
from pyezvizapi.streaming.cloud._tts_metadata import TtsMetadataSource
from pyezvizapi.streaming.cloud._tts_protection import TtsLegacyProtection
from pyezvizapi.streaming.cloud._tts_provisioning import TtsKeySnapshot
from pyezvizapi.streaming.cloud._tts_session import (
    TtsCloseOutcome,
    TtsSession,
    TtsSessionCancelled,
)

if TYPE_CHECKING:
    from pyezvizapi.client import EzvizClient
    from pyezvizapi.streaming.local.hcnetsdk.api import HcNetSdkPurePythonClient
    from pyezvizapi.streaming.local.hcnetsdk.talk import HcNetSdkTalkSession

TalkRoute = Literal["local-direct", "relay", "p2p-dtls"]
_MAX_DURATION = 60.0
_MAX_RECORDS = 10000
_MAX_WIRE_BYTES = 16 * 1024 * 1024


class TalkRouteIncompleteError(PyEzvizError):
    """The explicitly selected route has no implemented live adapter."""


@dataclass(frozen=True)
class TalkRouteStatus:
    """Implementation scope, not an assurance that a device is compatible."""

    route: TalkRoute
    implementation: str
    protection: str
    hardware_qualification: str


def talk_route_status(route: TalkRoute) -> TalkRouteStatus:
    """Report routes separately; never promote a preview trace to Talk support."""
    if route == "local-direct":
        return TalkRouteStatus(
            route,
            "implemented_aac_profile",
            "trusted_lan_unencrypted_audio",
            "h9c_profile_cv310_speaker_checked",
        )
    if route == "relay":
        return TalkRouteStatus(
            route,
            "experimental_legacy_opt_in",
            "legacy_weak_integrity_unbound_device_key",
            "not_hardware_qualified",
        )
    if route == "p2p-dtls":
        return TalkRouteStatus(
            route,
            "incomplete",
            "vendor_issued_device_binding_unresolved",
            "not_qualified",
        )
    raise ValueError("Unknown Talk route")


def _duration(value: float, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"Finite positive Talk {label} required")
    if not 0 < value <= _MAX_DURATION:
        raise ValueError(f"Talk {label} must be at most 60 seconds")
    return float(value)


class LegacyRelayTalkSession:
    """Single-use, single-owner, caller-interleaved legacy ordinary Talk.

    Entering fetches fresh account-scoped routing/key metadata and one separate
    streaming token; no login, redirects, fallback or raw account token on the
    relay. START must activate the legacy device envelope; clear audio is
    refused. That envelope still has known MAC/nonce weaknesses and an unbound
    peer-provided key. Nothing here claims secure or vendor-issued identity.

    send_audio accepts one pre-encoded G.711/AAC unit,
    matching audio_format; it never encodes, resamples, records or plays audio.
    G.711/AAC sends are spaced by at least one unit duration; normal close
    waits through the final nominal unit duration, not remote playback. Opus is excluded
    from sending until packet-duration validation is available. Receive returns
    encoded bodies, not independently authenticated or decoded audio.

    One thread owns calls. cancel is thread-safe; close can request cancellation
    and wait a bounded time for that owner. Socket I/O is polled for cancel.
    Account HTTP and system DNS cannot be forcibly interrupted; elapsed budgets
    are checked afterwards. No workers or automatic reconnect are created.
    """

    def __init__(
        self,
        client: EzvizClient,
        serial: str,
        *,
        channel: int = 1,
        allow_legacy_relay: bool = False,
        timeout: float = 5.0,
        duration_seconds: float = 60.0,
    ) -> None:
        if allow_legacy_relay is not True:
            raise ValueError(
                "Relay Talk requires allow_legacy_relay=True; legacy protection is weak"
            )
        if (
            not isinstance(serial, str)
            or re.fullmatch(r"[A-Za-z0-9_-]{1,64}", serial, re.ASCII) is None
            or type(channel) is not int
            or not 1 <= channel <= 2**31 - 1
        ):
            raise ValueError("Exact device serial and positive one-based Talk channel required")
        self._timeout = _duration(timeout, "timeout")
        self._duration = _duration(duration_seconds, "duration")
        self._client = client
        self._serial = serial
        self._channel = channel
        self._source = TtsMetadataSource(client)
        self._receipt: TtsKeySnapshot | None = None
        self._engine: TtsSession | None = None
        self._io: LegacyTtsIO | None = None
        self._cancelled = Event()
        self._owner = Lock()
        self._used = False
        self._deadline = 0.0
        self._next_send = 0.0
        self._format: TtsMediaPreset | None = None
        self._outcome: TtsCloseOutcome | None = None
        self._start_response_header: TtsStartResponseHeader | None = None

    @property
    def route(self) -> TalkRouteStatus:
        return talk_route_status("relay")

    @property
    def audio_format(self) -> TtsMediaPreset | None:
        """Explicit negotiated app preset, not proof of peer codec fidelity."""
        return self._format

    @property
    def start_response_header(self) -> TtsStartResponseHeader | None:
        """First complete relay reply header, retained after failure/close.

        These four integers are unauthenticated peer claims, not proof of a
        selected camera's status, nor authorization to retry or follow a redirect.
        No reply body, token, key or remote address is retained here.
        """
        return self._io.start_response_header if self._io else self._start_response_header

    @property
    def close_outcome(self) -> TtsCloseOutcome | None:
        return self._outcome or (self._engine.close_outcome if self._engine else None)

    @contextmanager
    def _owned(self) -> Iterator[None]:
        if not self._owner.acquire(blocking=False):
            raise PyEzvizError("Relay Talk owner is busy")
        try:
            yield
        finally:
            self._owner.release()

    def __enter__(self) -> Self:
        with self._owned():
            if self._used:
                raise PyEzvizError("Create a new relay Talk session after use or close")
            self._used = True
            deadline = time.monotonic() + self._timeout
            try:
                with request_deadline(deadline):
                    _remaining(deadline, self._cancelled)
                    self._receipt = self._source.fetch(
                        self._serial,
                        self._channel,
                        max_age_ms=math.ceil((self._timeout + self._duration) * 1000),
                    )
                    relay = self._receipt.relay
                    if relay.ordinary_port is None:
                        raise PyEzvizError("No ordinary relay Talk endpoint advertised")
                    _remaining(deadline, self._cancelled)
                    protection = TtsLegacyProtection(
                        ec.generate_private_key(ec.SECP256R1()),
                        self._receipt.public_key_der,
                        None,
                        self._receipt.version,
                        1,
                        allow_unbound_device_key=True,
                    )
                    try:
                        tcp = _connect_relay(relay.hostname, relay.ordinary_port, deadline)
                    except BaseException:
                        protection.close()
                        raise
                    self._io = LegacyTtsIO(
                        tcp,
                        protection,
                        max_records=_MAX_RECORDS,
                        max_wire_bytes=_MAX_WIRE_BYTES,
                    )
                    _remaining(deadline, self._cancelled)
                    token = self._source.streaming_token(self._receipt)
                    parameters = TtsStartParameters(
                        self._channel,
                        0,
                        1,
                        int(time.time() * 1000),
                        self._client.feature_code,
                    )
                    url = build_tts_legacy_url(relay, parameters, token)
                    self._source.require_current(self._receipt)
                    self._engine = TtsSession(
                        self._io,
                        url,
                        parameters,
                        max_records=_MAX_RECORDS,
                        max_wire_bytes=_MAX_WIRE_BYTES,
                        legacy_compatibility=True,
                        cancelled=self._cancelled,
                    )
                    code = self._engine.start(timeout=_remaining(deadline, self._cancelled))
                    self._format = tts_media_preset(code)
                    self._source.require_current(self._receipt)
                    _remaining(deadline, self._cancelled)
                    self._deadline = time.monotonic() + self._duration
                return self
            except BaseException as error:
                missing_negotiation = self._io is not None and self._io.device_negotiation_missing
                self._release(error)
                if not isinstance(error, Exception):
                    raise
                if missing_negotiation:
                    raise PyEzvizError(
                        "Legacy relay Talk START omitted device media negotiation; "
                        "clear-media fallback is disabled"
                    ) from None
                header = self.start_response_header
                detail = (
                    f" (reply kind={header.kind}, selector={header.selector}, "
                    f"status={header.status}, body_length={header.body_length})"
                    if header is not None
                    else ""
                )
                raise PyEzvizError(
                    f"Legacy relay Talk startup failed{detail}; no fallback attempted"
                ) from None

    def _active(self, timeout: float | None) -> tuple[TtsSession, float]:
        if self._engine is None or self._engine.state != "active" or self._receipt is None:
            raise PyEzvizError("No active relay Talk session")
        budget = self._timeout if timeout is None else _duration(timeout, "timeout")
        deadline = min(self._deadline, time.monotonic() + budget)
        _remaining(deadline, self._cancelled)
        with request_deadline(deadline):
            self._source.require_current(self._receipt)
        _remaining(deadline, self._cancelled)
        return self._engine, deadline

    def send_audio(self, frame: bytes, *, timeout: float | None = None) -> None:
        """Send exactly one encoded G.711/AAC unit; no catch-up bursts or replay."""
        with self._owned():
            try:
                engine, deadline = self._active(timeout)
                code = engine.audio_code
                assert code is not None and self._format is not None
                if self._format.codec == "opus":
                    raise PyEzvizError("Relay Opus sending needs verified packet-duration support")
                assembler = TtsMediaAssembler(code)
                units = assembler.feed(frame)
                assembler.finish()
                if len(units) != 1 or units[0].payload != frame:
                    raise ValueError("One complete negotiated relay audio unit required")
                while time.monotonic() < self._next_send:
                    self._cancelled.wait(
                        max(
                            0.0,
                            min(
                                self._next_send - time.monotonic(),
                                _remaining(deadline, self._cancelled),
                            ),
                        )
                    )
                # Account state may have changed while pacing. This is still
                # a point-in-time check, not a lease preventing concurrent logout.
                with request_deadline(deadline):
                    assert self._receipt is not None
                    self._source.require_current(self._receipt)
                engine.send_audio(frame, timeout=_remaining(deadline, self._cancelled))
                self._next_send = time.monotonic() + (
                    self._format.samples_per_unit / self._format.sample_rate
                )
            except BaseException as error:
                self._release(error)
                raise

    def receive_audio(self, *, timeout: float | None = None) -> bytes | None:
        """Return one encoded body; None means terminal/closed, NOT idle.

        Timeout or cancellation closes the session; partially consumed records
        are never retried. Polling with tiny timeouts is therefore not supported.
        """
        with self._owned():
            try:
                engine, deadline = self._active(timeout)
                while True:
                    record = engine.read_next(timeout=_remaining(deadline, self._cancelled))
                    if record is None or record.event in {"notification", "stop_response"}:
                        self._release()
                        return None
                    if record.event == "audio":
                        if record.status != 0:
                            raise PyEzvizError("Relay Talk audio status rejected")
                        return record.body
            except BaseException as error:
                self._release(error)
                raise

    def cancel(self) -> None:
        """Signal cancellation only; idle owners must still close or leave the context."""
        self._cancelled.set()

    def _release(self, error: BaseException | None = None) -> TtsCloseOutcome:
        if self._outcome is None:
            if error is None and self._engine is not None and self._engine.state == "active":
                # Avoid truncating the final nominal unit in a short send-only
                # call. No drain/ACK claim; cancellation skips this graceful wait.
                deadline = min(self._deadline, time.monotonic() + min(1.0, self._timeout))
                try:
                    while time.monotonic() < self._next_send:
                        self._cancelled.wait(
                            max(
                                0.0,
                                min(
                                    self._next_send - time.monotonic(),
                                    _remaining(deadline, self._cancelled),
                                ),
                            )
                        )
                except (TimeoutError, TtsSessionCancelled) as failure:
                    error = failure
            if self._engine is not None:
                self._outcome = self._engine.close(timeout=min(1.0, self._timeout))
            else:
                closed = True
                if self._io is not None:
                    try:
                        self._io.close(time.monotonic())
                    except Exception:
                        closed = False
                self._outcome = TtsCloseOutcome(
                    True,
                    "closed" if closed else "local_close_failed",
                    local_closed=closed,
                )
            if error is not None and self._outcome.primary_failure is None:
                reason = (
                    "cancelled"
                    if isinstance(error, TtsSessionCancelled)
                    else "timeout"
                    if isinstance(error, TimeoutError)
                    else "failed"
                )
                self._outcome = replace(
                    self._outcome,
                    primary_failure=reason,
                    reason=reason if self._outcome.reason == "closed" else self._outcome.reason,
                )
            self._source.invalidate()
            self._receipt = None
            self._engine = None  # Drop START/STOP token buffers; not a zeroization claim.
            if self._io is not None:
                self._start_response_header = self._io.start_response_header
            self._io = None
        return self._outcome

    def close(self) -> TtsCloseOutcome:
        """Try one STOP then local close; no remote acknowledgement claim."""
        self._used = True
        if not self._owner.acquire(blocking=False):
            self.cancel()
            if not self._owner.acquire(timeout=min(1.0, self._timeout)):
                return TtsCloseOutcome(False, "owner_busy", deadline_exceeded=True)
        try:
            return self._release()
        finally:
            self._owner.release()

    def __exit__(self, *_args: object) -> None:
        self.close()


def open_talk(
    client: EzvizClient | HcNetSdkPurePythonClient,
    *,
    route: TalkRoute,
    serial: str | None = None,
    channel: int = 1,
    timeout: float = 5.0,
    duration_seconds: float = 60.0,
    allow_legacy_relay: bool = False,
) -> LegacyRelayTalkSession | HcNetSdkTalkSession:
    """Prepare exactly one route, never an automatic fallback or implicit login.

    local-direct takes HcNetSdkPurePythonClient with camera LAN credentials;
    relay takes signed-in EzvizClient and an exact serial/channel. P2P refuses
    before inspecting the client or touching the network.
    """
    from pyezvizapi.client import EzvizClient  # noqa: PLC0415 - avoid public client cycles
    from pyezvizapi.streaming.local.hcnetsdk.api import (  # noqa: PLC0415 - lazy local route
        HcNetSdkPurePythonClient,
    )

    talk_route_status(route)
    if route == "p2p-dtls":
        raise TalkRouteIncompleteError(
            "P2P/DTLS Talk is incomplete: vendor-issued device identity binding is unresolved"
        )
    _duration(timeout, "timeout")
    _duration(duration_seconds, "duration")
    if type(channel) is not int or not 1 <= channel <= 2**31 - 1:
        raise ValueError("Positive one-based Talk channel required")
    if route == "local-direct":
        if not isinstance(client, HcNetSdkPurePythonClient) or serial is not None:
            raise ValueError("Local-direct requires a LAN client; its endpoint selects the device")
        return client.open_talk(
            voice_channel=channel,
            timeout=timeout,
            duration_seconds=duration_seconds,
        )
    if not isinstance(client, EzvizClient) or serial is None:
        raise ValueError("Relay requires a signed-in EzvizClient and an exact device serial")
    return LegacyRelayTalkSession(
        client,
        serial,
        channel=channel,
        allow_legacy_relay=allow_legacy_relay,
        timeout=timeout,
        duration_seconds=duration_seconds,
    )
