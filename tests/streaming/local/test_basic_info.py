"""Synthetic direct-local QueryBasicInfo request, response and failure checks."""

import hashlib
import xml.etree.ElementTree as ET

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.basic_info import query_basic_info
from pyezvizapi.streaming.local.hcnetsdk import api as hc

from .test_local_preview_release import Peer

EP = hc.HcNetSdkLanEndpoint("CAM123", "192.0.2.1", command_port=9010)
DI = hc.EzvizCasDeviceInfo("CAM123", "private<&>", "1234567890abcdef")
BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>\n<Response><Result>0</Result>'
    b"<DevSerial>CAM123</DevSerial><DevType>LC1C</DevType>"
    b"<FirmwareVersion>V5</FirmwareVersion><ChanSum>0</ChanSum></Response>\r\n\0"
)


def reply(body=BODY, **kwargs):
    header = dict(command=0x3004, status=0, sequence=1, body_length=len(body)) | kwargs
    return (
        hc.build_ezviz_local_sdk_frame_header(**header)
        + body
        + hashlib.md5(body, usedforsecurity=False).hexdigest().encode("ascii")
    )


class FragmentedPeer(Peer):
    def recv(self, count):
        return super().recv(min(count, 3))


def test_basic_info_getter():
    peer = FragmentedPeer(reply())
    connections = []

    def connect(address, timeout):
        connections.append(address)
        return peer

    info = query_basic_info(EP, DI, socket_factory=connect)
    assert connections == [(EP.host, 9010)]
    assert (info.serial, info.model, info.firmware_version, info.channel_summary) == (
        EP.serial,
        "LC1C",
        "V5",
        "0",
    )
    assert peer.closed and not peer.data
    [sent] = peer.sent
    frame = hc.parse_ezviz_local_sdk_frame(sent)
    assert frame.header.command == 0x3003 and frame.header.sequence == 1
    assert frame.trailer == hashlib.md5(frame.body, usedforsecurity=False).hexdigest().encode()
    root = ET.fromstring(
        hc.decrypt_ezviz_local_sdk_body_aes_cbc(
            frame.body, key=DI.key_bytes, iv=hc.ezviz_local_sdk_ssl_iv()
        )
    )
    assert root.tag == "Request"
    assert [(n.tag, n.text) for n in root] == [("OperationCode", DI.operation_code)]


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        (b"", (None, None, None)),
        (b"<DevName/>", (None, None, None)),
        (
            b"<DevName>Gate &amp; Garden</DevName><AlarmIOSum>0</AlarmIOSum>"
            b"<AudioChannel>0</AudioChannel>",
            ("Gate & Garden", "0", "0"),
        ),
    ],
)
def test_basic_info_optional_reports(extra, expected):
    peer = FragmentedPeer(reply(BODY.replace(b"</Response>", extra + b"</Response>")))
    info = query_basic_info(EP, DI, socket_factory=lambda *_: peer)
    assert (info.device_name, info.alarm_io_summary, info.audio_channel_summary) == expected
    assert peer.closed and len(peer.sent) == 1


@pytest.mark.parametrize(
    "wire",
    [
        reply(command=0x3003),
        reply(sequence=2),
        reply(status=1),
        reply(body_length=65537),
        reply(b""),
        reply()[:20],
        reply()[:-36],
        reply()[:-1],
        reply()[:-1] + b"!",
        reply(BODY.replace(b"CAM123", b"CAM999")),
        reply(BODY.replace(b"<Result>0", b"<Result>1")),
        reply(BODY.replace(b"<Result>0</Result>", b"")),
        reply(BODY.replace(b"<Result>", b"<Result>0</Result><Result>")),
        reply(BODY.replace(b"LC1C", b"")),
        reply(BODY.replace(b"V5", b"")),
        reply(b"<Response>"),
        reply(b"junk" + BODY),
        reply(BODY.replace(b"<Response>", b"<!DOCTYPE Response><Response>")),
        reply(BODY.replace(b"Response", b"Error")),
        reply(BODY.replace(b"DevSerial", b"Serial")),
    ],
)
def test_basic_info_rejects_unverified_replies(wire):
    peer = FragmentedPeer(wire)
    with pytest.raises(PyEzvizError):
        query_basic_info(EP, DI, socket_factory=lambda *_: peer)
    assert peer.closed and len(peer.sent) == 1


@pytest.mark.parametrize(
    ("serial", "operation_code", "error"),
    [("   ", "valid-code", "identity"), ("CAM123", "  ", "operation code")],
)
def test_basic_info_refuses_blank_credentials_before_connecting(serial, operation_code, error):
    with pytest.raises(PyEzvizError, match=error):
        query_basic_info(
            hc.HcNetSdkLanEndpoint(serial, EP.host, command_port=EP.command_port),
            hc.EzvizCasDeviceInfo(serial, operation_code, DI.key),
            socket_factory=lambda *_: pytest.fail("unexpected network access"),
        )


def test_basic_info_refuses_credentials_for_different_target():
    with pytest.raises(PyEzvizError, match="identity"):
        query_basic_info(
            EP,
            hc.EzvizCasDeviceInfo("OTHER", "CODE", DI.key),
            socket_factory=lambda *_: pytest.fail("unexpected network access"),
        )
