"""Internal discovery and framing for ordinary EZVIZ cloud Talk (TTS).

This module does not connect to a relay, select a fallback, acquire a token,
or implement media encryption. It is separate from VTM, BAV and LAN Talk.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
import json
import re
import struct

from pyezvizapi.exceptions import PyEzvizError

_HEADER = struct.Struct("!IIII")
_MAX_START_REPLY = 64 * 1024
_MAX_AUDIO = 1024 * 1024
_MAX_URL = 1024
_MAX_UUID = 128
_MAX_TIMESTAMP = (1 << 64) - 1
_CLIENT_CONTROL = 1
_CLIENT_AUDIO = 3
_STOP = 2
_EXTENDED_START = 4
_FULL_DUPLEX_AUDIO = 0x4100
_START_REPLY_KINDS = frozenset({2, 4, 6, 8})
_VENDOR_SUFFIXES = (".ezvizlife.com", ".ezviz.com", ".ys7.com", ".hik-connect.com")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_PORT = re.compile(r"[0-9]{1,5}", re.ASCII)
_JSON_ASCII = re.compile(r"[!-~]+", re.ASCII)
_TTS_SCHEME = "tts://"
_TTS_DEVICE_SERIAL = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_TTS_AUTH_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+={0,2}", re.ASCII)
_MAX_TTS_TOKEN = 768
_MAX_URL_NUMBER = (1 << 31) - 1


@dataclass(frozen=True)
class TtsRelay:
    """The exact device's advertised ordinary and TLS endpoints."""

    hostname: str
    ordinary_port: int | None
    tls_port: int | None
    tls_mode_3: bool
    serial: str = field(repr=False)

    @property
    def tls_candidate(self) -> tuple[str, int] | None:
        """Return a candidate only when the device advertises ordinary Talk TLS."""

        hostname, port = _relay_hostname(self.hostname), _port(self.tls_port)
        if (
            self.tls_mode_3 is True
            and hostname is not None
            and port is not None
            and _TTS_DEVICE_SERIAL.fullmatch(self.serial)
        ):
            return hostname, port
        return None


def _port(value: object) -> int | None:
    if isinstance(value, str) and _PORT.fullmatch(value):
        value = int(value)
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535:
        return value
    return None


def _relay_hostname(value: object) -> str | None:
    if not isinstance(value, str) or not value.isascii() or len(value) > 253:
        return None
    hostname = value.lower()
    if hostname.endswith(_VENDOR_SUFFIXES) and all(
        _DNS_LABEL.fullmatch(label) for label in hostname.split(".")
    ):
        return hostname
    return None


def _unique_support_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Ambiguous ordinary Talk capability metadata")
        result[key] = value
    return result


def _invalid_support_constant(_value: str) -> object:
    raise ValueError("Invalid ordinary Talk capability JSON constant")


def ordinary_tts_tls_capability(support: object) -> bool | None:  # noqa: PLR0911
    """Inspect advertised device mode only, never channel support or readiness.

    None means missing, malformed or ambiguous; False means an explicit valid
    list excludes ordinary mode 3. Neither proves another route unsupported.
    Conflicting aliases and duplicate JSON members fail closed, including
    escaped names. This is observation of caller-supplied data, not provenance.
    """
    if isinstance(support, str):
        if len(support) > _MAX_START_REPLY:
            return None
        try:
            support = json.loads(
                support,
                object_pairs_hook=_unique_support_members,
                parse_constant=_invalid_support_constant,
            )
        except (ValueError, RecursionError):
            return None
    if not isinstance(support, dict):
        return None
    values = [support[key] for key in ("964", "support_tls_media") if key in support]
    if not values:
        return None
    modes: list[frozenset[str]] = []
    for value in values:
        if (
            not isinstance(value, str)
            or len(value) > 1024
            or re.fullmatch(r"(?:0|[1-9][0-9]*)(?:,(?:0|[1-9][0-9]*))*", value, re.ASCII) is None
        ):
            return None
        modes.append(frozenset(value.split(",")))
    if any(mode != modes[0] for mode in modes[1:]):
        return None
    return "3" in modes[0]


def device_tts_relay(inventory: Mapping[str, object], serial: str) -> TtsRelay | None:
    """Read the TTS row for one exact device from successful inventory metadata.

    Use the device's own hostname and ports, never a neighboring row, raw
    backup IP or regional fallback. A TLS candidate still needs certificate
    verification and a successful Talk exchange.
    """

    meta = inventory.get("meta")
    devices = inventory.get("deviceInfos")
    tts = inventory.get("TTS")
    if not serial or not isinstance(meta, dict) or str(meta.get("code")) != "200":
        return None
    if not isinstance(devices, list) or not isinstance(tts, dict):
        return None
    matches = [
        item for item in devices if isinstance(item, dict) and item.get("deviceSerial") == serial
    ]
    entry = tts.get(serial)
    if len(matches) != 1 or not isinstance(entry, dict):
        return None
    hostname = _relay_hostname(entry.get("domain"))
    ordinary, tls = _port(entry.get("port")), _port(entry.get("tlsPort"))
    if hostname is None or (ordinary is None and tls is None):
        return None
    return TtsRelay(
        hostname,
        ordinary,
        tls,
        ordinary_tts_tls_capability(matches[0].get("supportExt")) is True,
        serial,
    )


@dataclass(frozen=True)
class TtsStartParameters:
    """App-selected channel, encode and Talk modes; do not infer them from a port."""

    channel: int
    encode_type: int
    talk_type: int
    timestamp: int
    uuid: str = field(repr=False)

    def __post_init__(self) -> None:
        if any(
            type(number) is not int or not 0 <= number <= _MAX_URL_NUMBER
            for number in (self.channel, self.encode_type, self.talk_type)
        ):
            raise ValueError("Invalid ordinary Talk channel or mode")
        _check_start_fields(timestamp=self.timestamp, uuid=self.uuid)


def _check_tts_token(token: object) -> str:
    if (
        not isinstance(token, str)
        or len(token) > _MAX_TTS_TOKEN
        or not _TTS_AUTH_TOKEN.fullmatch(token)
    ):
        raise PyEzvizError("Invalid ordinary Talk streaming token")
    return token


def parse_tts_single_token(result: Mapping[str, object]) -> str:
    """Read one streaming token from an authenticated POST /api/user/token/get.

    Only the legacy success envelope for a single requested token is accepted.
    Never put response messages, token values or the containing URL in errors.
    """

    code, tokens = result.get("resultCode"), result.get("tokenArray")
    if not ((type(code) is int and code == 0) or code == "0"):
        raise PyEzvizError("Ordinary Talk token request was not accepted")
    if not isinstance(tokens, list) or len(tokens) != 1:
        raise PyEzvizError("Expected one ordinary Talk streaming token")
    return _check_tts_token(tokens[0])


def build_tts_tls_url(relay: TtsRelay, parameters: TtsStartParameters, token: str) -> str:
    """Build the baseline app URL for the same host and port as the TLS socket."""

    endpoint = relay.tls_candidate
    if endpoint is None:
        raise PyEzvizError("Device does not advertise an ordinary Talk TLS route")
    hostname, port = endpoint
    return (
        f"tts://{hostname}:{port}/talk?dev={relay.serial}&chann={parameters.channel}"
        f"&encodetype={parameters.encode_type}&authssn={_check_tts_token(token)}"
        f"&cln=1&talktype={parameters.talk_type}"
    )


def build_tts_legacy_url(relay: TtsRelay, parameters: TtsStartParameters, token: str) -> str:
    """Baseline ordinary endpoint URL; START adds its separate legacy offers."""
    hostname, port = _relay_hostname(relay.hostname), _port(relay.ordinary_port)
    if hostname is None or port is None or not _TTS_DEVICE_SERIAL.fullmatch(relay.serial):
        raise PyEzvizError("Device does not advertise an ordinary Talk relay endpoint")
    return (
        f"tts://{hostname}:{port}/talk?dev={relay.serial}&chann={parameters.channel}"
        f"&encodetype={parameters.encode_type}&authssn={_check_tts_token(token)}"
        f"&cln=1&talktype={parameters.talk_type}"
    )


@dataclass(frozen=True)
class TtsStartReply:
    """Decoded header and opaque body; no status, codec or redirect processing."""

    kind: int
    selector: int
    status: int
    body: bytes = field(repr=False)


def _ascii_json_field(value: str, limit: int) -> bool:
    return (
        len(value) <= limit
        and bool(_JSON_ASCII.fullmatch(value))
        and not ('"' in value or "\\" in value)
    )


def _client_frame(kind: int, selector: int, body: bytes) -> bytes:
    return _HEADER.pack(kind, selector, 0, len(body)) + body


def _check_talk_url(url: str) -> None:
    if not (
        url.startswith(_TTS_SCHEME)
        and len(url) > len(_TTS_SCHEME)
        and _ascii_json_field(url, _MAX_URL)
    ):
        raise ValueError("Invalid ordinary Talk URL")


def _check_start_fields(*, timestamp: int, uuid: str) -> None:
    if not _ascii_json_field(uuid, _MAX_UUID):
        raise ValueError("Invalid ordinary Talk client ID")
    if type(timestamp) is not int or not 1 <= timestamp <= _MAX_TIMESTAMP:
        raise ValueError("Invalid ordinary Talk timestamp")


def build_tts_extended_start(url: str, *, timestamp: int, uuid: str) -> bytes:
    """Encode the extended ordinary start record before transport protection."""

    _check_talk_url(url)
    _check_start_fields(timestamp=timestamp, uuid=uuid)
    body = (f'{{\r\n"url":"{url}",\r\n"timestamp":"{timestamp}",\r\n"uuid":"{uuid}"\r\n}}').encode(
        "ascii"
    )
    return _client_frame(_CLIENT_CONTROL, _EXTENDED_START, body)


def build_tts_stop(url: str) -> bytes:
    """Encode stop using the active Talk URL, not the start JSON."""

    _check_talk_url(url)
    return _client_frame(_CLIENT_CONTROL, _STOP, url.encode("ascii"))


def build_tts_full_duplex_audio(audio: bytes) -> bytes:
    """Wrap one already-encoded, nonempty full-duplex audio block."""

    if not 1 <= len(audio) <= _MAX_AUDIO:
        raise ValueError("Invalid ordinary Talk audio size")
    return _client_frame(_CLIENT_AUDIO, _FULL_DUPLEX_AUDIO, audio)


def _read_exact(
    recv: Callable[[int], bytes], size: int, *, allow_eof: bool = False
) -> bytes | None:
    data = bytearray()
    while len(data) < size:
        remaining = size - len(data)
        chunk = recv(remaining)
        if not chunk:
            if allow_eof and not data:
                return None
            raise PyEzvizError("Truncated ordinary Talk start reply")
        if len(chunk) > remaining:
            raise PyEzvizError("Ordinary Talk reader exceeded the requested size")
        data.extend(chunk)
    return bytes(data)


def read_tts_start_reply(recv: Callable[[int], bytes]) -> TtsStartReply | None:
    """Read one bounded start response; return None for EOF between records.

    The caller supplies a time-bounded reader. Oversize or malformed replies
    are terminal: this function does not skip a body or attempt to resync.
    """

    header = _read_exact(recv, _HEADER.size, allow_eof=True)
    if header is None:
        return None
    kind, selector, status, size = _HEADER.unpack(header)
    if kind not in _START_REPLY_KINDS:
        raise PyEzvizError("Unexpected ordinary Talk start reply kind")
    if size > _MAX_START_REPLY:
        raise PyEzvizError("Ordinary Talk start reply exceeds the SDK size limit")
    body = _read_exact(recv, size)
    assert body is not None  # EOF is not allowed inside a record.
    return TtsStartReply(kind, selector, status, body)
