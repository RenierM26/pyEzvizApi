"""Authenticated LAN talk for the observed native AAC profile.

This is an encoded-audio transport, not an RTSP backchannel or cloud session.
It does not open any host audio devices or record audio.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, suppress
from math import isfinite
import socket
from struct import pack, unpack_from
from time import monotonic
from typing import BinaryIO, Protocol, Self

from Crypto.PublicKey.RSA import RsaKey

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk.protocol_types.endpoints import HcNetSdkLanEndpoint
from pyezvizapi.streaming.local.hcnetsdk.protocol_types.framing import (
    HcNetSdkCommandPortControlTemplate,
    HcNetSdkCommandPortLoginSession,
    HcNetSdkTcpFrame,
)

_GET_TALK_FORMAT = 0x110044
_START_TALK = 0x111030
_MIN_LOGIN_BODY = 0x5C
_VOICE_CAPABILITY_OFFSET = 0x60
_EXTENDED_VOICE_START = 1
_MAX_LOGIN_REPLY = 2048
_MAX_CONTROL_REPLY = 16 + 12 + 32
_MAX_STATUS_EXTENSION = 12
_STATUS_HAS_EXTENSION = 0x80000000
_STATUS_UNSPECIFIED_FAILURE = 0xFFFFFFFF
_STATUS_OK = 1
_AAC_PROFILE = bytes((7, 1, 3))  # AAC, 16 kHz, 32 kbps
_ADTS_HEADER = 7
_ADTS_CRC_HEADER = 9
_RECORD_HEADER = 8
_MAX_RECORD = 32768
_CONTROL_RECORD_TYPE = 2
_MAX_VOICE_CHANNEL = 2**32 - 1
_MIN_SUFFIX_SERIAL_LENGTH = 9


class _TalkCommandPort(Protocol):
    """Command-port operations used by the transport; the API supplies the client."""

    def connect(self, *, deadline: float) -> socket.socket:
        raise NotImplementedError

    def login(
        self,
        *,
        password: str | bytes,
        username: str,
        local_ip: str,
        rsa_key: RsaKey,
        max_frame_bytes: int,
        deadline: float,
    ) -> HcNetSdkCommandPortLoginSession:
        raise NotImplementedError

    def send_command_frame(self, frame: bytes, *, deadline: float) -> None:
        raise NotImplementedError

    def read_tcp_frame(
        self, *, max_frame_bytes: int, allow_short_ack: bool, deadline: float
    ) -> HcNetSdkTcpFrame:
        raise NotImplementedError

    def shutdown(self) -> None:
        raise NotImplementedError


class HcNetSdkTalkError(PyEzvizError):
    """A native talk request was refused or the stream was not usable."""


def _adts_frame_length(header: bytes | bytearray, offset: int = 0) -> int:
    if len(header) - offset < _ADTS_HEADER:
        raise HcNetSdkTalkError("Truncated ADTS header")
    a, b, c, d, e, f, g = unpack_from("7B", header, offset)
    if a != 0xFF or b & 0xFE != 0xF0:
        raise HcNetSdkTalkError("Expected MPEG-4 ADTS sync and layer")
    if c >> 6 != 1 or (c >> 2) & 0xF != 8 or (((c & 1) << 2) | (d >> 6)) != 1:
        raise HcNetSdkTalkError("Expected AAC-LC, 16 kHz, mono")
    if g & 3:
        raise HcNetSdkTalkError("Expected one AAC block per ADTS frame")
    size = ((d & 3) << 11) | (e << 3) | (f >> 5)
    if size <= (_ADTS_HEADER if b & 1 else _ADTS_CRC_HEADER):
        raise HcNetSdkTalkError("Invalid ADTS frame length")
    return size


def _read_adts(source: BinaryIO, size: int) -> bytes:
    out = bytearray()
    while len(out) < size:
        chunk = source.read(size - len(out))
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out)


def iter_hcnetsdk_talk_aac_frames(source: BinaryIO) -> Iterator[bytes]:
    """Yield complete AAC-LC 16 kHz mono ADTS frames from an open binary file."""
    while header := _read_adts(source, _ADTS_HEADER):
        size = _adts_frame_length(header) - _ADTS_HEADER
        body = _read_adts(source, size)
        if len(body) != size:
            raise HcNetSdkTalkError("Truncated ADTS frame")
        yield header + body


def _validated_reply(frame: HcNetSdkTcpFrame, operation: str) -> bytes:
    status, body = frame.header.field_8, frame.body
    if status != _STATUS_UNSPECIFIED_FAILURE and status & _STATUS_HAS_EXTENSION:
        status &= ~_STATUS_HAS_EXTENSION
        if not body or not 1 <= body[0] <= min(len(body), _MAX_STATUS_EXTENSION):
            raise HcNetSdkTalkError("Invalid native talk reply header extension")
        body = body[body[0] :]
    if status != _STATUS_OK:
        raise HcNetSdkTalkError(
            f"Native talk {operation} refused (status {status}, detail {frame.header.field_12})"
        )
    return body


def _serial_matches(expected: str, observed: str) -> bool:
    expected = expected.strip().upper()
    observed = observed.upper()
    return bool(
        expected
        and (
            expected == observed
            or (len(expected) >= _MIN_SUFFIX_SERIAL_LENGTH and observed.endswith(expected))
        )
    )


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("Native LAN talk deadline expired")
    return remaining


class HcNetSdkTalkSession:
    """One synchronous, caller-paced, bidirectional session over trusted LAN TCP.

    Create the session with ``HcNetSdkPurePythonClient.open_talk()``, which does
    not perform I/O. Use a single owning thread and enter the context to
    authenticate the camera and open its audio. The session is single-use and
    has no automatic reconnect or fallback.
    """

    def __init__(
        self,
        endpoint: HcNetSdkLanEndpoint,
        password: str | bytes,
        *,
        username: str,
        voice_channel: int,
        timeout: float,
        duration_seconds: float,
        command_client_factory: Callable[[], _TalkCommandPort],
        rsa_key_factory: Callable[[], RsaKey],
    ) -> None:
        if (
            isinstance(voice_channel, bool)
            or not isinstance(voice_channel, int)
            or not 1 <= voice_channel <= _MAX_VOICE_CHANNEL
        ):
            raise ValueError("Voice channel must be a positive one-based integer")
        if not isfinite(timeout) or timeout <= 0:
            raise ValueError("Talk timeout must be positive and finite")
        if not isfinite(duration_seconds) or duration_seconds <= 0:
            raise ValueError("Talk duration must be positive and finite")
        if not endpoint.serial.strip():
            raise ValueError("A camera serial is required for native LAN talk")
        self._endpoint = endpoint
        self._password = password
        self._username = username
        self._channel_zero = voice_channel - 1
        self._timeout = timeout
        self._duration = duration_seconds
        self._command_client_factory = command_client_factory
        self._rsa_key_factory = rsa_key_factory
        self._socket: socket.socket | None = None
        self._opened = False
        self._deadline = 0.0
        self._owned = ExitStack()
        self._rx = bytearray()

    def _client(self, stack: ExitStack) -> _TalkCommandPort:
        client = self._command_client_factory()
        stack.callback(client.shutdown)
        return client

    @staticmethod
    def _command(
        client: _TalkCommandPort,
        session: HcNetSdkCommandPortLoginSession,
        request: HcNetSdkCommandPortControlTemplate,
        local_ip: str,
        deadline: float,
        operation: str,
    ) -> bytes:
        client.send_command_frame(
            request.to_frame(
                session_id=session.session_id,
                auth_seed=session.auth_seed,
                key=session.challenge,
                local_ip=local_ip,
            ),
            deadline=deadline,
        )
        reply = client.read_tcp_frame(
            max_frame_bytes=_MAX_CONTROL_REPLY,
            allow_short_ack=False,
            deadline=deadline,
        )
        return _validated_reply(reply, operation)

    def __enter__(self) -> Self:
        """Log in, verify the current audio format, and obtain a talk-start ACK."""
        if self._opened:
            raise HcNetSdkTalkError("Create a new native talk session after use or close")
        self._opened = True
        rsa_key = self._rsa_key_factory()
        deadline = monotonic() + self._timeout
        with ExitStack() as stack:
            login = self._client(stack)
            local_ip = str(login.connect(deadline=deadline).getsockname()[0])
            session = login.login(
                password=self._password,
                username=self._username,
                local_ip=local_ip,
                rsa_key=rsa_key,
                max_frame_bytes=_MAX_LOGIN_REPLY,
                deadline=deadline,
            )
            if not _serial_matches(self._endpoint.serial, session.serial):
                raise HcNetSdkTalkError("Native talk login does not match the selected camera")
            login_body = session.second_response.body
            if len(login_body) < _MIN_LOGIN_BODY:
                raise HcNetSdkTalkError("Native talk login lacks the base device information")
            # The native parser zero-fills the optional capability array after
            # the 92-byte base reply (including the observed CV310 response).
            # Absence selects the original START layout, not presumed support:
            # the authenticated codec query and START reply must still succeed.
            extended = bool(
                len(login_body) > _VOICE_CAPABILITY_OFFSET
                and login_body[_VOICE_CAPABILITY_OFFSET] & _EXTENDED_VOICE_START
            )

            with ExitStack() as check:
                codec = self._command(
                    self._client(check),
                    session,
                    HcNetSdkCommandPortControlTemplate(
                        _GET_TALK_FORMAT, body_tail=pack(">IB31x", self._channel_zero, 1)
                    ),
                    local_ip,
                    deadline,
                    "format query",
                )
            if len(codec) != 8 or codec[:3] != _AAC_PROFILE:
                raise HcNetSdkTalkError(
                    "Camera does not report the supported 16 kHz/32 kbps AAC format"
                )

            media = self._client(stack)
            sock: socket.socket = media.connect(deadline=deadline)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            tail = pack(">I60x" if extended else ">I", self._channel_zero)
            self._command(
                media,
                session,
                HcNetSdkCommandPortControlTemplate(_START_TALK, body_tail=tail),
                local_ip,
                deadline,
                "start",
            )
            self._deadline = monotonic() + self._duration
            self._owned = stack.pop_all()
            self._socket = sock
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def close(self) -> None:
        """End talk by closing the media and login sockets; safe to repeat."""
        self._opened = True
        sock, self._socket = self._socket, None
        self._rx.clear()
        if sock is not None:
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
        self._owned.close()

    def _active(self) -> socket.socket:
        sock = self._socket
        if sock is None:
            raise HcNetSdkTalkError("No active native LAN talk session")
        if monotonic() >= self._deadline:
            self.close()
            raise TimeoutError("Native LAN talk duration limit expired")
        return sock

    def send_audio(self, frame: bytes) -> None:
        """Send one complete encoded ADTS frame; pace at 64 ms per frame."""
        sock = self._active()
        if _adts_frame_length(frame) != len(frame):
            raise HcNetSdkTalkError("Expected exactly one complete ADTS frame")
        try:
            deadline = min(self._deadline, monotonic() + self._timeout)
            sock.settimeout(_remaining(deadline))
            # Host-to-camera length is the body only, unlike the receive record.
            sock.sendall(pack(">I", len(frame)) + frame)
        except OSError:
            self.close()  # A partial write cannot be retried on this stream.
            raise

    def _read_record(self, sock: socket.socket, deadline: float) -> tuple[int, bytes]:
        # Read exactly what is needed so the persistent buffer never exceeds
        # a single record, even when the TCP socket has coalesced several writes.
        self._fill(sock, _RECORD_HEADER, deadline)
        total = unpack_from(">I", self._rx)[0]
        if not _RECORD_HEADER <= total <= _MAX_RECORD:
            raise HcNetSdkTalkError("Invalid native talk receive record length")
        self._fill(sock, total, deadline)
        kind = unpack_from("<I", self._rx, 4)[0]
        body = bytes(self._rx[_RECORD_HEADER:])
        self._rx.clear()
        return kind, body

    def _fill(self, sock: socket.socket, size: int, deadline: float) -> None:
        while len(self._rx) < size:
            sock.settimeout(_remaining(deadline))
            chunk = sock.recv(size - len(self._rx))
            if not chunk:
                raise HcNetSdkTalkError("Camera closed the native talk link")
            self._rx.extend(chunk)

    def receive_audio(self, *, timeout: float | None = None) -> bytes | None:
        """Return one camera ADTS record, or None on a bounded idle read.

        A record may hold more than one ADTS frame. Partial TCP records are
        preserved on an idle read and control records are skipped.
        """
        duration = self._timeout if timeout is None else timeout
        if not isfinite(duration) or duration <= 0:
            raise ValueError("Receive timeout must be positive and finite")
        sock = self._active()
        deadline = min(self._deadline, monotonic() + duration)
        try:
            while True:
                _remaining(deadline)
                kind, body = self._read_record(sock, deadline)
                if kind == _CONTROL_RECORD_TYPE:
                    continue
                # Accept any non-control packet label carrying the known AAC format.
                size = 0
                while size < len(body):
                    size += _adts_frame_length(body, size)
                if not body or size != len(body):
                    raise HcNetSdkTalkError("Invalid native talk AAC record")
                return body
        except TimeoutError:
            if monotonic() >= self._deadline:
                self.close()
                raise TimeoutError("Native LAN talk duration limit expired") from None
            return None
        except (OSError, HcNetSdkTalkError):
            self.close()
            raise
