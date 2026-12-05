"""Read identity from the EZVIZ direct-local command service (not HikSDK port 8000)."""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hashlib
import hmac
import math
import socket
import time
import xml.etree.ElementTree as ET

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk import api as hc
from pyezvizapi.streaming.local.hcnetsdk.api import (
    _DeadlineBoundRecvSocket,
    _recv_exact,
    _send_all_with_timeout,
)


@dataclass(frozen=True)
class LocalBasicInfo:
    """Identity reported by the device. Channel totals retain their native text format."""

    serial: str
    model: str
    firmware_version: str
    channel_summary: str | None
    device_name: str | None = None
    alarm_io_summary: str | None = None
    audio_channel_summary: str | None = None


def _parse_response(body: bytes, expected_serial: str) -> LocalBasicInfo:
    try:
        xml = body.rstrip(b"\x00").decode("utf-8")
        if "<!DOCTYPE" in xml or "\x00" in xml:
            raise ValueError
        root = ET.fromstring(xml)
    except (UnicodeError, ValueError, ET.ParseError):
        raise PyEzvizError("Malformed local basic-info XML") from None
    if root.tag != "Response":
        raise PyEzvizError("Unexpected local basic-info root")

    def field(name: str) -> str:
        nodes = root.findall(name)
        if len(nodes) > 1 or (nodes and len(nodes[0])):
            raise PyEzvizError("Ambiguous local basic-info field")
        return (nodes[0].text or "").strip() if nodes else ""

    if field("Result") != "0":
        raise PyEzvizError("Local basic-info query was not accepted")
    serial = field("DevSerial")
    if not serial or serial.casefold() != expected_serial.casefold():
        raise PyEzvizError("Local basic-info serial mismatch")
    model, firmware = field("DevType"), field("FirmwareVersion")
    if not model or not firmware:
        raise PyEzvizError("Incomplete local basic-info identity")
    return LocalBasicInfo(
        serial=serial,
        model=model,
        firmware_version=firmware,
        channel_summary=field("ChanSum") or None,
        device_name=field("DevName") or None,
        alarm_io_summary=field("AlarmIOSum") or None,
        audio_channel_summary=field("AudioChannel") or None,
    )


def query_basic_info(
    endpoint: hc.HcNetSdkLanEndpoint,
    device_info: hc.EzvizCasDeviceInfo,
    *,
    timeout: float = 5.0,
    socket_factory: hc.SocketFactory = socket.create_connection,
) -> LocalBasicInfo:
    """Query a trusted LAN endpoint once with existing CAS credentials; no cloud fallback."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise PyEzvizError("Basic-info timeout must be finite and positive")
    if not (endpoint.serial and endpoint.serial.strip()) or (
        endpoint.serial.casefold() != device_info.serial.casefold()
    ):
        raise PyEzvizError("Local endpoint and CAS credential identity must match")
    if not (device_info.operation_code and device_info.operation_code.strip()):
        raise PyEzvizError("Missing basic-info operation code")
    request = ET.Element("Request")
    ET.SubElement(request, "OperationCode").text = device_info.operation_code
    frame = hc.build_ezviz_cas_ssl_local_sdk_frame(
        command=0x3003,
        sequence=1,
        device_info=device_info,
        iv=hc.ezviz_local_sdk_ssl_iv(),
        body=ET.tostring(request, encoding="utf-8", xml_declaration=True),
    )
    deadline = time.monotonic() + timeout
    with closing(socket_factory((endpoint.host, endpoint.command_port), timeout)) as sock:
        _send_all_with_timeout(
            sock, frame, timeout=timeout, deadline=deadline, monotonic=time.monotonic
        )
        reader = _DeadlineBoundRecvSocket(
            sock, deadline=deadline, configured_timeout=timeout, monotonic=time.monotonic
        )
        header = hc.parse_ezviz_local_sdk_frame_header(
            _recv_exact(reader, hc.EZVIZ_LOCAL_SDK_HEADER_LENGTH)
        )
        if (header.command, header.sequence, header.status) != (0x3004, 1, 0):
            raise PyEzvizError("Unexpected local basic-info response header")
        if not 0 < header.body_length <= 65536:
            raise PyEzvizError("Invalid local basic-info response size")
        body = _recv_exact(reader, header.body_length)
        trailer = _recv_exact(reader, hc.EZVIZ_LOCAL_SDK_SSL_TRAILER_LENGTH)
    digest = hashlib.md5(body, usedforsecurity=False).hexdigest().encode("ascii")
    if not hmac.compare_digest(trailer, digest):
        raise PyEzvizError("Local basic-info response checksum mismatch")
    return _parse_response(body, endpoint.serial)
