"""Opt-in, single-camera HTTPS receiver for bounded native recording sets.

No DNS configuration, camera activation or credential lookup. Optional motion
configuration enables bounded uploads and offline media verification.
The operator supplies a trusted LAN route, TLS context and private storage.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path
import ssl
import sys
import zlib

from pyezvizapi.devices.camera_events import CameraEvent
from pyezvizapi.streaming._native_parts import (
    DEFAULT_MAX_PART_BYTES,
    DEFAULT_MAX_SET_BYTES,
    validate_max_part_bytes,
    validate_max_set_bytes,
)

from . import codec
from ._native_motion import (
    Capture,
    MotionCoordinator,
    NativeConversionFailure,
    NativeMotionConfig,
    NativeTimelineFailure,
)
from ._native_upload import (
    FORM_OVERHEAD,
    GRANT_SLOTS,
    MAX_SLOTS,
    QUERY,
    REPORT,
    TTL,
    DiscontinuousSet,
    NativeSetFailure,
    Refuse,
    RepeatedGrant,
    ReusedTicket,
    UploadProgress,
    UploadWindow,
    check,
    validate_origin,
)
from ._picture_http import AlarmPictureListener
from ._policy import DeviceCapability, DeviceCategory, DevicePolicy
from ._session import Connection, Session
from ._upload_http import HEADER_LIMIT, HeaderRefusal, multipart_headers
from .server import DEFAULT_DAS_PORT, DEFAULT_LBS_PORT, SelfHostedServer

__all__ = ["NativeRecordingServer", "NativeUploadStatus"]


# Bounded for the lifetime of the server, even across many short windows.
# Never derive diagnostic keys from exception messages, tickets or payloads.
_FAILURE_STAGES = frozenset(
    {
        "query",
        "repeat_grant",
        "confirmation",
        "http",
        "ticket",
        "reused_ticket",
        "upload",
        "continuity",
        "seal",
        "manifest",
        "timeline",
        "decrypt",
        "remux",
        "decode",
        "incomplete",
        "stopped",
    }
)


# Break down grant handling and pre-ticket failures without changing the
# historical failure counters. No sequences, fingerprints or HTTP values.
_REQUEST_CODES = frozenset(
    {
        "grant_new",
        "grant_replay",
        "repeat_current",
        "repeat_previous",
        "http_window",
        "http_empty",
        "http_partial",
        "http_timeout",
        "http_read",
        "http_header_limit",
        "http_request",
        "http_header",
        "http_host",
        "http_unsupported",
        "http_multipart",
        "http_size",
    }
)


_REQUESTS_PER_CONNECTION = 24
_IDLE_SECONDS = 6.0
_REQUEST_SECONDS = 20.0
_ROLL_BACKPRESSURE = 0.25
_READ_CHUNK = 64 * 1024


@dataclass(slots=True)
class _RequestProgress:
    """Local to one request; two HTTPS clients may be interleaved."""

    stage: str = "http"
    http_step: str = "http_window"
    upload: UploadProgress = field(default_factory=UploadProgress)
    request_timer: asyncio.Timeout | None = None
    idle_timer: asyncio.Timeout | None = None
    window_limited: bool = False

    def limit_to_ticket(self, remaining: float) -> None:
        """Narrow the running request timer, never restart or extend it."""
        timer = self.request_timer
        if timer is not None:
            until = asyncio.get_running_loop().time() + remaining
            scheduled = timer.when()
            if scheduled is not None and until < scheduled:
                self.window_limited = True
                timer.reschedule(until)

    def upload_failure(self, error: Exception) -> str:
        # A read or disk operation can itself raise TimeoutError. Only report
        # a receiver deadline if that particular asyncio timeout expired.
        if isinstance(error, TimeoutError):
            if self.request_timer is not None and self.request_timer.expired():
                return "window_timeout" if self.window_limited else "request_timeout"
            if self.idle_timer is not None and self.idle_timer.expired():
                return "body_idle"
        return self.upload.step

    def http_failure(self, error: Exception) -> str:
        if isinstance(error, HeaderRefusal):
            return error.code
        if isinstance(error, asyncio.IncompleteReadError):
            return "http_partial" if error.partial else "http_empty"
        if isinstance(error, asyncio.LimitOverrunError):
            return "http_header_limit"
        if isinstance(error, TimeoutError):
            return "http_timeout"
        return self.http_step

    def header_timeout(self, reader: asyncio.StreamReader, *, reused: bool) -> str:
        """Classify only an already-counted timeout. Do not advance the stream."""
        if self.http_step != "http_read" or type(reader) is not asyncio.StreamReader:
            return "unknown"
        # StreamReader has no public peek. On cancellation asyncio's readuntil
        # leaves pending bytes in place. Only observe emptiness for the known
        # buffer layout; never copy bytes, retry a read or infer intent.
        pending = getattr(reader, "_buffer", None)
        if type(pending) is not bytearray or reader.exception() is not None:
            return "unknown"
        if reused:
            return "reuse_buffered" if pending else "reuse_empty"
        return "first_buffered" if pending else "first_empty"


def _recording_body(answer: str) -> bytes:
    raw = answer.encode("utf-8")
    check(0 < len(raw) < 32768, "reply size")
    packed = zlib.compress(raw)
    check(0 < len(packed) < 16384, "reply size")
    return base64.b64encode(packed)


@dataclass(frozen=True, slots=True)
class NativeUploadStatus:
    """Bounded counts only, never identities, upload tickets or media content."""

    active: bool
    received_bytes: int
    uploaded_parts: int
    confirmed_parts: int
    refused_requests: int


class NativeRecordingServer(SelfHostedServer):
    """One registered camera and a direct TLS upload listener on a trusted LAN.

    Requires an explicit RECEIVE_NATIVE_RECORDINGS camera policy. Starting the
    server with the default motion=None does not admit media: call
    open_native_recording on an authenticated connection and finish before
    the 60-second expiry.
    max_part_bytes limits each native part (default 4 MiB, maximum 16 MiB).
    max_set_bytes limits each manual or automatic set (default 64 MiB, maximum
    80 MiB). For automatic capture and private MP4 publication, explicitly
    supply a NativeMotionConfig.
    C1C ECDH compatibility is a separate explicit opt-in. Original alarm pictures
    on the same authenticated link additionally require alarm_pictures, a separate
    image_password and the RECEIVE_ALARM_PICTURES capability. The picture listener
    keeps its own TLS/proxy, event-selection, ticket and receipt contracts.
    """

    def __init__(  # noqa: PLR0913 - explicit keyword-only security boundaries
        self,
        subserial: str,
        verification_code: str,
        *,
        host: str,
        peer_address: str,
        upload_origin: str,
        ssl_context: ssl.SSLContext,
        policy: DevicePolicy,
        http_port: int = 8443,
        lbs_port: int = DEFAULT_LBS_PORT,
        das_port: int = DEFAULT_DAS_PORT,
        c1c_ecdh: bool = False,
        on_connection: Callable[[str, bool], None] | None = None,
        on_event: Callable[[CameraEvent], None] | None = None,
        on_update: Callable[[str], None] | None = None,
        motion: NativeMotionConfig | None = None,
        max_set_bytes: int = DEFAULT_MAX_SET_BYTES,
        max_part_bytes: int = DEFAULT_MAX_PART_BYTES,
        alarm_pictures: AlarmPictureListener | None = None,
        image_password: str | None = None,
    ) -> None:
        if not sys.platform.startswith("linux"):
            raise ValueError("Native recording reception currently requires Linux")
        for address in (host, peer_address):
            parsed = ip_address(address)
            if not parsed.is_private or parsed.is_unspecified or parsed.is_multicast:
                raise ValueError("Native reception requires specific trusted LAN addresses")
        if (
            not isinstance(ssl_context, ssl.SSLContext)
            or ssl_context.protocol != ssl.PROTOCOL_TLS_SERVER
            or ssl_context.minimum_version < ssl.TLSVersion.TLSv1_2
        ):
            raise ValueError("Native reception requires a TLS 1.2+ server context")
        if type(http_port) is not int or not 0 <= http_port <= 65535 or type(c1c_ecdh) is not bool:
            raise ValueError("Invalid native listener configuration")
        if not isinstance(policy, DevicePolicy) or policy.category is not DeviceCategory.CAMERA:
            raise ValueError("Native reception requires an explicit camera policy")
        policy.require(DeviceCapability.RECEIVE_NATIVE_RECORDINGS)
        if alarm_pictures is not None:
            if not isinstance(alarm_pictures, AlarmPictureListener):
                raise ValueError("Expected an alarm picture listener")
            policy.require(DeviceCapability.RECEIVE_ALARM_PICTURES)
        # Validate the origin before binding or creating any storage.
        validate_origin(upload_origin)
        self._max_set_bytes = validate_max_set_bytes(max_set_bytes)
        self._max_part_bytes = validate_max_part_bytes(max_part_bytes)
        self._serial = subserial
        self._peer = ip_address(peer_address)
        self._origin = upload_origin
        self._tls = ssl_context
        self.http_port = http_port
        self._native_listener: asyncio.Server | None = None
        self._window: UploadWindow | None = None
        self._owner: Connection | None = None
        self._timer: asyncio.TimerHandle | None = None
        self._cleanup: asyncio.Task[Path | None] | None = None
        self._overlap = False
        self._http_writers: set[asyncio.StreamWriter] = set()
        self._refused = 0
        self._failures: dict[str, int] = {}
        self._requests: dict[str, int] = {}
        self._header_timeouts: dict[str, int] = {}
        self._http_sizes: dict[str, int] = {}
        self._http_oversizes: dict[str, int] = {}
        self._window_refusals: dict[str, int] = {}
        self._upload_failures: dict[str, int] = {}
        if motion is not None and not isinstance(motion, NativeMotionConfig):
            raise ValueError("Expected explicit native motion configuration")
        self._motion = (
            MotionCoordinator(motion, self._finish_motion, self._record_failure) if motion else None
        )

        def observe(event: CameraEvent) -> None:
            if self._motion and event.serial == self._serial:
                self._motion.observe(event)
            if on_event is not None:
                on_event(event)

        super().__init__(
            {subserial: verification_code},
            host=host,
            das_address=host,
            lbs_port=lbs_port,
            das_port=das_port,
            profiles={subserial: policy},
            ecdh_devices=frozenset({subserial}) if c1c_ecdh else frozenset(),
            on_connection=on_connection,
            on_event=observe if self._motion else on_event,
            on_update=on_update,
            alarm_pictures=alarm_pictures,
            image_passwords={subserial: image_password} if image_password is not None else None,
        )

    async def start(self) -> None:
        if self._native_listener is not None:
            raise ValueError("Native listener already started")
        if self._motion:
            self._motion.start()
        try:
            await super().start()
            self._native_listener = await asyncio.start_server(
                self._native_client,
                self.host,
                self.http_port,
                ssl=self._tls,
                ssl_handshake_timeout=4.0,
                limit=HEADER_LIMIT,
            )
            self.http_port = self._native_listener.sockets[0].getsockname()[1]
        except BaseException:
            await self.stop()
            raise

    def _source(self, writer: asyncio.StreamWriter) -> bool:
        peer = writer.get_extra_info("peername")
        return bool(peer and ip_address(peer[0]) == self._peer)

    async def _lbs_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if not self._source(writer):
            writer.close()
            return
        await super()._lbs_client(reader, writer)

    async def _das_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if not self._source(writer):
            writer.close()
            return
        await super()._das_client(reader, writer)

    def _connection_changed(self, subserial: str, connected: bool) -> None:
        if subserial == self._serial:
            self._revoke_native(new_link=True)
        super()._connection_changed(subserial, connected)

    def _active(self) -> UploadWindow:
        window = self._window
        session = self._sessions.get(self._serial)
        check(window is not None and session is not None, "no native window")
        if window is None or session is None:
            raise Refuse("no native window")
        check(
            not self._closing
            and self._owner is not None
            and session.connection is self._owner
            and session.state.connected,
            "native connection changed",
        )
        check(
            isinstance(session.profile, DevicePolicy)
            and DeviceCapability.RECEIVE_NATIVE_RECORDINGS in session.profile.capabilities,
            "native reception not granted",
        )
        window.active()
        return window

    def open_native_recording(self, parent: Path) -> None:
        """Explicitly open one 60-second window on the current authenticated link.

        parent must be an existing owner-only directory. At most seven slots per
        reply, four grants, twenty slots and max_set_bytes can be admitted. No camera
        command is sent. The supported receive profile is five-second inline IMKH.
        """
        if self._motion:
            raise ValueError("Automatic capture owns the native window")
        self._open_window(parent)

    def _available(self) -> bool:
        return self._cleanup is None or self._cleanup.done() or self._overlap

    def _open_window(self, parent: Path) -> None:
        if self._window is not None or not self._available():
            raise ValueError("A native window is already active or closing")
        if self._cleanup is not None and self._cleanup.done():
            self._cleanup.result()
            self._cleanup = None
        session = self._sessions.get(self._serial)
        if (
            self._closing
            or self._native_listener is None
            or session is None
            or not session.state.connected
            or session.connection is None
            or session.device_id is None
        ):
            raise ValueError("Native reception requires a running authenticated connection")
        if not isinstance(session.profile, DevicePolicy):
            raise ValueError("Native reception requires an explicit camera policy")
        session.profile.require(DeviceCapability.RECEIVE_NATIVE_RECORDINGS)
        per_grant = self._motion is not None and self._motion.config.finish_policy == "on_idle"
        window = UploadWindow(
            parent,
            self._serial,
            session.device_id,
            self._origin,
            recent=self._motion.recent if self._motion else (),
            per_grant=per_grant,
            observe_boundaries=self._motion is not None and self._motion.config.observe_boundaries,
            max_set_bytes=self._max_set_bytes,
            max_part_bytes=self._max_part_bytes,
        )
        if self._motion is None:
            _ = window.private
        else:
            window.segmented = self._motion.config.segment_parts is not None
        self._window = window
        self._owner = session.connection
        self._refused = 0
        if not per_grant:
            self._timer = asyncio.get_running_loop().call_later(TTL, self._revoke_native)

    def _record_failure(self, stage: str) -> None:
        if stage in _FAILURE_STAGES:
            self._failures[stage] = min(self._failures.get(stage, 0) + 1, 2**31 - 1)
            if self._motion and stage in ("confirmation", "ticket"):
                self._motion.coverage_warning(stage)

    def _record_request(self, code: str) -> None:
        if code in _REQUEST_CODES:
            self._requests[code] = min(self._requests.get(code, 0) + 1, 2**31 - 1)

    def _record_window_refusal(self) -> None:
        # Snapshot at refusal, before draining the error response can yield.
        session = self._sessions.get(self._serial)
        if session is None or session.connection is None or not session.state.connected:
            key = "no_link"
        elif self._window is not None:
            key = "inactive"
        elif self._cleanup is not None and not self._cleanup.done():
            key = "finalizing"
        else:
            key = "no_window"
        counts = self._window_refusals
        counts[key] = min(counts.get(key, 0) + 1, 2**31 - 1)

    def native_window_refusal_counts(self) -> dict[str, int]:
        """Copy the breakdown of http_window since construction, on the server loop.

        These are receiver states at the pre-header check, not counts of lost
        parts or evidence that a particular grant request was refused.
        """
        return self._window_refusals.copy()

    def _record_header_timeout(
        self, progress: _RequestProgress, reader: asyncio.StreamReader, *, reused: bool
    ) -> None:
        key = progress.header_timeout(reader, reused=reused)
        counts = self._header_timeouts
        counts[key] = min(counts.get(key, 0) + 1, 2**31 - 1)

    def native_header_timeout_counts(self) -> dict[str, int]:
        """Copy the breakdown of http_timeout since construction, on the server loop.

        first/reuse refers to this HTTPS connection. empty/buffered describes
        the reader at timeout, not why the peer waited. Unknown state counts
        as unknown. These are not additional failures.
        """
        return self._header_timeouts.copy()

    def native_http_size_counts(self) -> dict[str, int]:
        """Copy pre-ticket form size refusals, not object sizes or additional failures."""
        return self._http_sizes.copy()

    def native_http_oversize_counts(self) -> dict[str, int]:
        """Copy the excess-length bands within too_large, never a measured part size."""
        return self._http_oversizes.copy()

    def _record_oversize(self, excess: int) -> None:
        if excess <= 8192:
            band = "up_to_8_kib"
        elif excess <= 65536:
            band = "over_8_to_64_kib"
        elif excess <= 262144:
            band = "over_64_to_256_kib"
        elif excess <= 1048576:
            band = "over_256_kib_to_1_mib"
        else:
            band = "over_1_mib"
        counts = self._http_oversizes
        counts[band] = min(counts.get(band, 0) + 1, 2**31 - 1)
        self._http_sizes["too_large"] = min(self._http_sizes.get("too_large", 0) + 1, 2**31 - 1)
        if self._motion:
            self._motion.coverage_warning("too_large")

    def native_set_failure(self) -> NativeSetFailure | None:
        """Read inside on_error. Cleared on the next automatic clip or unrelated error."""
        return self._motion.set_failure if self._motion else None

    def native_upload_failure_counts(self) -> dict[str, int]:
        """Copy the breakdown of existing upload failures on the server loop.

        Cumulative since construction. Read after the request handler settles:
        a resulting incomplete callback can run before the upload is counted.
        """
        return self._upload_failures.copy()

    def native_request_counts(self) -> dict[str, int]:
        """Copy grant decisions and pre-ticket HTTP failures on the server loop.

        Cumulative since construction. Grant decisions are not proof of delivery.
        The two protocols have independent counters, not correlated requests.
        """
        return self._requests.copy()

    def native_timeline_failure(self) -> NativeTimelineFailure | None:
        """Detail for the last automatic clip/error callback, or None.

        Read on the server loop, e.g. inside on_error. A later successful clip
        or unrelated error clears the detail. Disconnects alone do not.
        """
        return self._motion.timeline_failure if self._motion else None

    def native_conversion_failure(self) -> NativeConversionFailure | None:
        """Read on the server loop. Cleared on the next automatic clip or error."""
        return self._motion.conversion_failure if self._motion else None

    def native_failure_counts(self) -> dict[str, int]:
        """Snapshot of nonzero failure counts since construction, on the server loop.

        Keys identify operations, never peer data or exception text. An upload
        refusal and the resulting incomplete set can each increment a counter.
        A media stage is where verification failed, not a key-validity verdict.
        """
        return self._failures.copy()

    def native_upload_status(self) -> NativeUploadStatus:
        """Active staging counts only; excludes parts handed off for conversion."""
        window = self._window
        if window is None:
            return NativeUploadStatus(False, 0, 0, 0, self._refused)
        return NativeUploadStatus(
            not window.closed and window.clock() < window.deadline,
            window.committed,
            sum(slot.meta is not None for slot in window.slots.values()),
            sum(slot.matched for slot in window.slots.values()),
            self._refused,
        )

    def _detach_native(self) -> UploadWindow | None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        window, self._window = self._window, None
        self._owner = None
        for writer in tuple(self._http_writers):
            writer.close()
        return window

    def _observe_cleanup(self, task: asyncio.Task[Path | None]) -> None:
        # Consume background exceptions; finish/stop still awaits and raises them.
        if (
            not task.cancelled()
            and task.exception() is not None
            and self._cleanup is task
            and self._window is not None
        ):
            self._revoke_native()

    @staticmethod
    async def _discard(
        window: UploadWindow, previous: asyncio.Task[Path | None] | None
    ) -> Path | None:
        try:
            if previous is not None:
                await previous
        finally:
            await window.close()
        return None

    def _revoke_native(self, *, new_link: bool = False) -> None:
        if self._motion:
            self._motion.reset(new_link=new_link)
        window = self._detach_native()
        self._overlap = False
        if window is not None:
            window.revoke()
            self._cleanup = asyncio.create_task(self._discard(window, self._cleanup))
            self._cleanup.add_done_callback(self._observe_cleanup)

    async def finish_native_recording(self, *, retain: bool = False) -> Path | None:
        """Close admission; retain only an intact, fully confirmed contiguous set.

        Call before expiry. Returns a new owner-private directory, never overwrites
        an existing set and never converts media. A partial set is discarded.
        Once closing starts, cancellation waits for atomic retention/discard to
        finish; it cannot interrupt filesystem cleanup.
        """
        if self._motion:
            raise ValueError("Automatic capture owns the native window")
        return await self._finish_window(retain)

    async def _finish_window(self, retain: bool) -> Path | None:
        if type(retain) is not bool:
            raise ValueError("Expected a boolean retention choice")
        if retain:
            self._active()
        window = self._detach_native()
        if window is not None:
            self._cleanup = asyncio.create_task(self._close_manual(window, retain=retain))
            self._cleanup.add_done_callback(self._observe_cleanup)
        task = self._cleanup
        if task is None:
            return None
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            await task
            raise
        finally:
            if task.done() and self._cleanup is task:
                self._cleanup = None

    async def _close_manual(self, window: UploadWindow, *, retain: bool) -> Path | None:
        try:
            return await window.close(retain=retain)
        except Refuse as error:
            self._record_failure("continuity" if isinstance(error, DiscontinuousSet) else "seal")
            raise

    def _finish_motion(self) -> None:
        motion = self._motion
        if motion is None or motion.capture is None:
            return
        try:
            window = self._active()
        except Refuse:
            self._revoke_native()
            return
        capture = motion.capture
        if window is not capture.window:
            return
        motion.reset()
        self._detach_native()
        self._process_motion(motion, capture)

    def _process_motion(self, motion: MotionCoordinator, final: Capture | None) -> None:
        previous = self._cleanup
        busy = previous is not None and not previous.done()
        if final is None and busy:
            return
        # No more than one sealed batch and one active (or draining) tail.
        # A second idle close queues behind the first and blocks new grants.
        self._overlap = final is not None and not busy and motion.config.segment_parts is not None
        self._cleanup = asyncio.create_task(
            self._convert_motion(motion, final, previous if busy or motion.failed else None)
        )
        self._cleanup.add_done_callback(self._observe_cleanup)

    async def _convert_motion(
        self,
        motion: MotionCoordinator,
        final: Capture | None,
        previous: asyncio.Task[Path | None] | None,
    ) -> Path | None:
        if await motion.process(final, previous) and motion.capture is not None:
            # Finish this job before admitting another. A waiter for a sealed
            # file must not also wait for an indefinitely growing live feed.
            asyncio.get_running_loop().call_soon(self._maybe_segment, motion)
        return None

    def _maybe_segment(self, motion: MotionCoordinator) -> None:
        window = self._window
        target = motion.config.segment_parts
        if (
            target is not None
            and window is not None
            and not self._closing
            and not window.incoming
            and not motion.failed
            and sum(s.matched for s in window.slots.values()) >= target + 2
        ):
            self._process_motion(motion, None)

    def _activity(self, motion: MotionCoordinator, window: UploadWindow) -> None:
        motion.activity(window)
        self._maybe_segment(motion)

    async def stop(self) -> None:
        """Revoke pending admission and drain already sealed work before unlocking."""
        self._closing = True
        listener = self._native_listener
        if listener is not None:
            listener.close()
        self._revoke_native()
        try:
            await self._finish_window(False)
        finally:
            if self._motion:
                self._motion.stop()
            self._native_listener = None
            await super().stop()
            if listener is not None:
                await listener.wait_closed()

    def _admit(
        self, session: Session, publish: codec.DevicePublish, writer: asyncio.StreamWriter
    ) -> str | None:
        motion = self._motion
        opening = motion is not None and self._window is None
        check(
            session.state.subserial == self._serial
            and session.connection is not None
            and session.connection.writer is writer
            and not writer.is_closing(),
            "native connection changed",
        )
        if motion and opening:
            check(
                publish.topic == QUERY
                and self._native_listener is not None
                and not self._closing
                and not motion.failed
                and self._available(),
                "not accepting requests",
            )
            try:
                motion.store.check_directory()
                self._open_window(motion.config.directory)
            except (ValueError, OSError):
                motion.failed = True
                motion.error("stopped")
                raise Refuse("cannot open automatic window") from None
        try:
            window = self._active()
            if motion and motion.capture:
                check(motion.capture.accepts(pending=publish.topic == REPORT), "capture limit")
            replay = publish.sequence in window.sequences
            answer = window.handle(publish)
            if publish.topic == REPORT and session.connection is not None:
                # handle() has matched this receipt to a committed part.
                session.connection.recording.confirm_part()
        except Refuse:
            if opening:
                # No ticket or disk allocation yet. Preserve any valid motion hint.
                self._detach_native()
            raise
        if motion and not replay:
            if answer is not None:
                try:
                    _ = window.private
                except OSError:
                    self._revoke_native()
                    motion.failed = True
                    motion.error("stopped")
                    raise Refuse("cannot stage automatic recording") from None
                motion.recent.append(window.sequences[publish.sequence][0])
            self._activity(motion, window)
        if answer is not None:
            self._record_request("grant_replay" if replay else "grant_new")
        return answer

    def _handle_publish(
        self,
        session: Session,
        publish: codec.DevicePublish,
        writer: asyncio.StreamWriter,
        key: bytes,
    ) -> None:
        if publish.topic not in (QUERY, REPORT):
            super()._handle_publish(session, publish, writer, key)
            return
        try:
            answer = self._admit(session, publish, writer)
            if answer is not None:
                if publish.sequence is None:
                    raise Refuse("missing sequence")
                writer.write(
                    codec.encode_publish(
                        f"/{self._serial}/3000/20752",
                        key,
                        publish.sequence,
                        _recording_body(answer),
                        version="2.0",
                    )
                )
        except Refuse as error:
            self._refused += 1
            if isinstance(error, RepeatedGrant):
                self._record_failure("repeat_grant")
                self._record_request("repeat_current" if error.current else "repeat_previous")
            else:
                self._record_failure("query" if publish.topic == QUERY else "confirmation")

    @staticmethod
    async def _read_part_body(
        reader: asyncio.StreamReader, size: int, field: bytes, progress: _RequestProgress
    ) -> bytes:
        # A large, continuously progressing upload can exceed six seconds.
        # Refresh only the idle timer, never the request or window deadline.
        body = bytearray(field)
        while len(body) < size:
            async with asyncio.timeout(_IDLE_SECONDS) as progress.idle_timer:
                chunk = await reader.read(min(_READ_CHUNK, size - len(body)))
            if not chunk:
                progress.upload.step = "body_eof"
                raise Refuse("short native upload")
            body.extend(chunk)
        return bytes(body)

    async def _pace_tail(self, window: UploadWindow, progress: _RequestProgress) -> None:
        """Give a busy converter a chance to retire slots during a burst."""
        worker = self._cleanup
        if not window.segmented or worker is None or worker.done():
            return
        if sum(s.matched for s in window.slots.values()) < MAX_SLOTS - GRANT_SLOTS:
            return
        # Only pace the sending camera when less than one full grant would
        # remain. Do not cancel the worker or extend any request/ticket timer.
        timer = progress.request_timer
        deadline = timer.when() if timer is not None else None
        if deadline is not None and deadline - asyncio.get_running_loop().time() > 1:
            await asyncio.wait({worker}, timeout=_ROLL_BACKPRESSURE)

    async def _receive_part(
        self, reader: asyncio.StreamReader, window: UploadWindow, progress: _RequestProgress
    ) -> None:
        # Headers and the complete ticket share the original short timeout.
        async with asyncio.timeout(_IDLE_SECONDS):
            progress.http_step = "http_read"
            head = await reader.readuntil(b"\r\n\r\n")
            boundary, size = multipart_headers(head, window.authority)
            progress.http_step = "http_size"
            form_limit = window.max_part_bytes + FORM_OVERHEAD
            if size > form_limit:
                self._record_oversize(size - form_limit)
                raise Refuse("HTTP size")
            prefix = b"--" + boundary + b'\r\nContent-Disposition: form-data; name="ticket"\r\n\r\n'
            if size <= len(prefix) + 29:
                self._http_sizes["too_short"] = min(
                    self._http_sizes.get("too_short", 0) + 1, 2**31 - 1
                )
                if self._motion:
                    self._motion.coverage_warning("too_short")
                raise Refuse("HTTP form")
            progress.stage = "ticket"
            field = await reader.readexactly(len(prefix) + 29)
            check(field.startswith(prefix) and field.endswith(b"\r\n"), "HTTP form")
            slot = window.lookup(field[len(prefix) : -2].decode("ascii"))
            if window.per_grant:
                progress.limit_to_ticket(slot.expires_at - window.clock())
            if self._motion:
                capture = self._motion.capture
                check(
                    capture is not None and capture.window is window and capture.accepts(),
                    "capture limit",
                )
        progress.stage = "upload"
        window.incoming += 1
        if self._motion:
            self._motion.activity(window)
        try:
            body = await self._read_part_body(reader, size, field, progress)
            progress.upload.step = "window_changed"
            await self._pace_tail(window, progress)
            check(window is self._active(), "native connection changed")
            await window.ingest(body, boundary, progress=progress.upload)
            progress.upload.step = "window_changed"
            check(window is self._active(), "native connection changed")
        except BaseException:
            if self._motion and self._window is window:
                # Do not quietly publish only a prefix after an admitted part fails.
                failure = window.set_failure("upload_failed")
                self._revoke_native()
                self._motion.error("incomplete", set_failure=failure)
            raise
        finally:
            window.incoming -= 1
        if self._motion:
            self._activity(self._motion, window)

    async def _native_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if (
            not self._source(writer)
            or not writer.get_extra_info("ssl_object")
            or len(self._http_writers) >= 2
            or self._closing
        ):
            writer.close()
            return
        self._http_writers.add(writer)
        self._writers.add(writer)
        try:
            # Firmware may reuse an HTTPS connection. Never allow unbounded keepalive.
            for request_number in range(_REQUESTS_PER_CONNECTION):
                progress = _RequestProgress()
                try:
                    window = self._active()
                    remaining = window.deadline - window.clock()
                    progress.window_limited = remaining <= _REQUEST_SECONDS
                    async with asyncio.timeout(
                        min(_REQUEST_SECONDS, remaining)
                    ) as progress.request_timer:
                        await self._receive_part(reader, window, progress)
                except (
                    ValueError,
                    TimeoutError,
                    asyncio.IncompleteReadError,
                    asyncio.LimitOverrunError,
                    OSError,
                ) as error:
                    # A peer can close after a successful keep-alive response
                    # without starting another request. A partial header or a
                    # truncated readexactly() body is still a refusal.
                    if (
                        request_number
                        and isinstance(error, asyncio.IncompleteReadError)
                        and error.expected is None
                        and not error.partial
                    ):
                        break
                    self._refused += 1
                    if progress.stage == "http":
                        code = progress.http_failure(error)
                        self._record_request(code)
                        if code == "http_window":
                            self._record_window_refusal()
                        elif code == "http_timeout":
                            self._record_header_timeout(
                                progress, reader, reused=bool(request_number)
                            )
                    stage = "reused_ticket" if isinstance(error, ReusedTicket) else progress.stage
                    if stage == "upload":
                        detail = progress.upload_failure(error)
                        counts = self._upload_failures
                        counts[detail] = min(counts.get(detail, 0) + 1, 2**31 - 1)
                    self._record_failure(stage)
                    if not writer.is_closing():
                        writer.write(
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        await writer.drain()
                    break
                closing = request_number + 1 == _REQUESTS_PER_CONNECTION
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: "
                    + (b"close" if closing else b"keep-alive")
                    + b"\r\n\r\n"
                )
                await writer.drain()
                if closing:
                    break
        except (ConnectionError, TimeoutError):
            # A peer may leave while its empty HTTP response is being sent.
            # Drop this transport only; finally closes and untracks the writer.
            pass
        finally:
            self._http_writers.discard(writer)
            self._writers.discard(writer)
            writer.close()
            with suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), 1)
