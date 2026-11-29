"""Exercise native LAN talk with synthetic authenticated wire traffic."""

from collections import deque
from io import BytesIO
import socket
from struct import pack
import subprocess
import sys
from unittest.mock import Mock

from Crypto.Cipher import PKCS1_v1_5
import pytest

from pyezvizapi import HcNetSdkLanEndpoint, HcNetSdkPurePythonClient
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk import api as api_module, talk as talk_module
from pyezvizapi.streaming.local.hcnetsdk.api import (
    build_hcnetsdk_tcp_frame,
    hcnetsdk_command_port_rsa_key,
    parse_hcnetsdk_tcp_frame,
)
from pyezvizapi.streaming.local.hcnetsdk.talk import (
    HcNetSdkTalkError,
    iter_hcnetsdk_talk_aac_frames,
)

ADDRESS = ("192.0.2.10", 8000)
SERIAL = "TEST12345"
SESSION_ID = bytes.fromhex("10203040")
ACK = build_hcnetsdk_tcp_frame(b"", field_8=1)
CODEC = bytes((7, 1, 3, 0, 0, 0, 0, 1))
START = 0x111030
QUERY = 0x110044
# Offline reference outputs for the synthetic login below, not camera captures.
START_FRAMES = {
    False: bytes.fromhex(
        "0000002463000000d96e526300111030140200c010203040000000000000000000000001"
    ),
    True: bytes.fromhex(
        "0000006063000000d96e526300111030140200c010203040000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    ),
}


def adts(body: bytes, *, profile: int = 0x60, crc: bytes = b"") -> bytes:
    """Synthetic structure only: no camera data or decodable media fixture."""
    size = len(body) + 7 + len(crc)
    return (
        bytes(
            (
                0xFF,
                0xF0 if crc else 0xF1,
                profile,
                0x40 | (size >> 11),
                (size >> 3) & 0xFF,
                (size & 7) << 5,
                0xFC,
            )
        )
        + crc
        + body
    )


def record(payload: bytes, *, kind: int = 0x10) -> bytes:
    return pack(">I", len(payload) + 8) + pack("<I", kind) + payload


FRAME = adts(b"offline-fixture")


class ScriptedSocket:
    def __init__(self, data: bytes, history: list[str], name: str) -> None:
        self.segments: deque[bytes | OSError] = deque([data]) if data else deque()
        self.sent: list[bytes] = []
        self.history = history
        self.name = name
        self.timeout: float | None = None
        self.closed = False
        self.fail_send = False

    def recv(self, count: int) -> bytes:
        if not self.segments:
            return b""
        part = self.segments.popleft()
        if isinstance(part, OSError):
            raise part
        if len(part) > count:
            self.segments.appendleft(part[count:])
        return part[:count]

    def sendall(self, data: bytes) -> None:
        if self.fail_send:
            raise TimeoutError("partial write")
        self.sent.append(data)

    def close(self) -> None:
        self.closed = True
        self.history.append(self.name)

    def shutdown(self, how: int) -> None:
        assert how == socket.SHUT_RDWR and not self.closed

    def gettimeout(self) -> float | None:
        return self.timeout

    def settimeout(self, value: float | None) -> None:
        self.timeout = value

    def getsockname(self) -> tuple[str, int]:
        return ("192.0.2.20", 12345)

    def setsockopt(self, level: int, option: int, value: int) -> None:
        assert (level, option, value) == (socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


@pytest.fixture(scope="module")
def rsa_key():
    return hcnetsdk_command_port_rsa_key()


class Wire:
    def __init__(
        self,
        key,
        *,
        login_serial=SERIAL,
        login_size=252,
        extended=False,
        codec=CODEC,
        format_status=1,
        start=ACK,
    ) -> None:
        challenge = PKCS1_v1_5.new(key.publickey()).encrypt(b"a" * 32)
        first = build_hcnetsdk_tcp_frame(challenge + b"s" * 64)
        login_body = bytearray(login_size)
        login_body[:4] = SESSION_ID
        login_body[4 : 4 + len(login_serial)] = login_serial.encode()
        if extended:
            login_body[0x60] = int(extended)
        end = build_hcnetsdk_tcp_frame(bytes(login_body), field_4=0x50607080)
        self.history: list[str] = []
        self.login = ScriptedSocket(first + end, self.history, "login")
        self.codec = ScriptedSocket(
            build_hcnetsdk_tcp_frame(codec, field_8=format_status), self.history, "codec"
        )
        self.talk = ScriptedSocket(start, self.history, "talk")
        self.calls: list[tuple[str, int]] = []
        self.sockets = [self.login, self.codec, self.talk]
        self.client = HcNetSdkPurePythonClient(
            HcNetSdkLanEndpoint(SERIAL, ADDRESS[0]),
            "fake-local-password",
            socket_factory=self.factory,
            rsa_key=key,
        )

    def factory(self, address: tuple[str, int], timeout: float | None) -> ScriptedSocket:
        assert address == ADDRESS and timeout is not None and timeout > 0
        self.calls.append(address)
        assert not self.login.closed, "all operations must keep the login session alive"
        return self.sockets[len(self.calls) - 1]


@pytest.mark.parametrize("first_module", ["talk", "api"])
def test_talk_imports_in_either_order(first_module):
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
from importlib import import_module
import sys
from typing import get_type_hints

prefix = "pyezvizapi.streaming.local.hcnetsdk."
first = sys.argv[1]
import_module(prefix + first)
if first == "talk":
    assert prefix + "api" not in sys.modules, "talk must not load the API facade"
api = import_module(prefix + "api")
talk = import_module(prefix + "talk")
assert get_type_hints(api.HcNetSdkPurePythonClient.open_talk)["return"] is talk.HcNetSdkTalkSession
""",
            first_module,
        ],
        check=True,
        timeout=15,
    )


def test_talk_generates_login_key_only_when_entered(rsa_key, monkeypatch):
    wire = Wire(rsa_key)
    wire.client.rsa_key = None
    generate_key = Mock(return_value=rsa_key)
    monkeypatch.setattr(api_module, "hcnetsdk_command_port_rsa_key", generate_key)

    talk = wire.client.open_talk()
    generate_key.assert_not_called()
    assert not wire.calls

    with talk:
        generate_key.assert_called_once_with()
        assert len(wire.calls) == 3


@pytest.mark.parametrize(
    ("extended", "start"),
    [
        (False, ACK),
        (True, build_hcnetsdk_tcp_frame(b"\x01", field_8=0x80000001)),
    ],
)
def test_talk_authentication_framing_and_cleanup(rsa_key, extended, start):
    wire = Wire(rsa_key, extended=extended, start=start)
    wire.talk.segments.append(record(b"status", kind=2) + record(FRAME * 2))
    talk = wire.client.open_talk(voice_channel=2)
    assert not wire.calls
    with talk as session:
        assert session is talk and len(wire.calls) == 3
        assert len(wire.login.sent) == 2 and not wire.login.closed
        assert wire.history == ["codec"]
        query = parse_hcnetsdk_tcp_frame(wire.codec.sent[0])
        assert query.header.field_12 == QUERY
        assert wire.codec.sent[0][32:] == pack(">IB31x", 1, 1)
        request = parse_hcnetsdk_tcp_frame(wire.talk.sent[0])
        assert request.header.field_12 == START
        assert wire.talk.sent[0][32:] == pack(">I60x" if extended else ">I", 1)
        assert request.body[4:8] == SESSION_ID
        assert wire.talk.sent[0] == START_FRAMES[extended]
        talk.send_audio(FRAME)
        assert wire.talk.sent[1] == pack(">I", len(FRAME)) + FRAME
        assert talk.receive_audio() == FRAME * 2
    talk.close()
    assert wire.history == ["codec", "talk", "login"]
    with pytest.raises(HcNetSdkTalkError, match="No active"):
        talk.send_audio(FRAME)
    with pytest.raises(HcNetSdkTalkError, match="new native talk"), talk:
        pytest.fail("closed session reopened")


@pytest.mark.parametrize(
    ("options", "error", "dialed"),
    [
        ({"login_serial": "OTHER1234"}, "selected camera", 1),
        ({"login_size": 91}, "base device information", 1),
        ({"login_size": 52}, "base device information", 1),
        ({"login_size": 92, "login_serial": "OTHER1234"}, "selected camera", 1),
        ({"login_size": 92, "format_status": 0xFFFFFFFF}, "format query refused", 2),
        ({"login_size": 92, "codec": bytes(8)}, "supported 16 kHz", 2),
        (
            {"login_size": 92, "start": build_hcnetsdk_tcp_frame(b"", field_8=20)},
            "start refused",
            3,
        ),
        ({"codec": bytes((7, 0, 3, 0, 0, 0, 0, 1))}, "supported 16 kHz", 2),
        ({"format_status": 0xFFFFFFFF}, "format query refused", 2),
        ({"start": build_hcnetsdk_tcp_frame(b"", field_8=20, field_12=955)}, "start refused", 3),
        ({"start": build_hcnetsdk_tcp_frame(b"\x00", field_8=0x80000001)}, "header extension", 3),
        ({"start": pack(">4I", 100_000, 0, 1, 0)}, "frame limit", 3),
        ({"start": pack(">4I", 4, 0, 1, 0)}, "too small", 3),
    ],
)
def test_fail_before_media_no_redirect_or_retry(rsa_key, options, error, dialed):
    wire = Wire(rsa_key, **options)
    with pytest.raises(PyEzvizError, match=error), wire.client.open_talk():
        pytest.fail("unusable start accepted")
    assert len(wire.calls) == dialed
    assert all(sock.closed for sock in wire.sockets[:dialed])
    assert len(wire.talk.sent) == (1 if dialed == 3 else 0)


@pytest.mark.parametrize(
    ("login_size", "capability"),
    [(size, 0) for size in range(92, 97)]
    + [(size, flag) for size in (97, 252) for flag in (0, 1, 2, 3, 255)],
)
def test_optional_voice_capability_uses_native_zero_extension(rsa_key, login_size, capability):
    """A complete old reply is not a truncated newer reply; no media is needed."""
    wire = Wire(rsa_key, login_size=login_size, extended=capability)
    with wire.client.open_talk(voice_channel=2):
        assert wire.history == ["codec"]
        assert wire.talk.sent == [START_FRAMES[bool(capability & 1)]]
        assert len(wire.codec.sent) == 1
        assert len(wire.login.sent) == 2
    assert wire.history == ["codec", "talk", "login"]
    assert all(sock.closed for sock in wire.sockets)


def test_optional_capability_does_not_accept_a_truncated_declared_login(rsa_key):
    wire = Wire(rsa_key, login_size=92)
    reply = wire.login.segments.popleft()
    assert isinstance(reply, bytes)
    wire.login.segments.append(reply[:-1])
    with pytest.raises(PyEzvizError), wire.client.open_talk():
        pytest.fail("truncated declared login accepted")
    assert len(wire.calls) == 1 and wire.login.closed
    assert not wire.codec.sent and not wire.talk.sent


@pytest.mark.parametrize("split_at", [2, 6, 11])
def test_idle_keeps_fragmented_audio_record(rsa_key, split_at):
    wire = Wire(rsa_key)
    down = record(FRAME)
    wire.talk.segments.extend([down[:split_at], TimeoutError(), down[split_at:]])
    with wire.client.open_talk() as talk:
        assert talk.receive_audio(timeout=0.01) is None
        assert talk.receive_audio(timeout=0.01) == FRAME


@pytest.mark.parametrize(
    ("wire_data", "error"),
    [
        (pack(">II", 3, 0), "record length"),
        (pack(">II", 32769, 0), "record length"),
        (record(b""), "Invalid native talk AAC record"),
        (record(FRAME[:-1]), "Invalid native talk AAC record"),
        (record(b"not ADTS"), "ADTS sync"),
        (record(FRAME)[:-1], "closed the native talk link"),
    ],
)
def test_malformed_or_cut_receive_closes(rsa_key, wire_data, error):
    wire = Wire(rsa_key)
    wire.talk.segments.append(wire_data)
    with wire.client.open_talk() as talk:
        with pytest.raises(HcNetSdkTalkError, match=error):
            talk.receive_audio()
        assert wire.talk.closed and wire.login.closed


def test_local_frame_validation_and_write_error(rsa_key):
    wire = Wire(rsa_key)
    with wire.client.open_talk() as talk:
        with pytest.raises(HcNetSdkTalkError, match="exactly one"):
            talk.send_audio(FRAME * 2)
        assert len(wire.talk.sent) == 1
        talk.send_audio(FRAME)
        wire.talk.fail_send = True
        with pytest.raises(TimeoutError, match="partial write"):
            talk.send_audio(FRAME)
        assert wire.talk.closed and wire.login.closed


def test_duration_limit_closes_on_next_io(rsa_key, monkeypatch):
    wire = Wire(rsa_key)
    with wire.client.open_talk(duration_seconds=1) as talk:
        very_late = talk_module.monotonic() + 30
        monkeypatch.setattr(talk_module, "monotonic", lambda: very_late)
        with pytest.raises(TimeoutError, match="duration limit"):
            talk.receive_audio()
        assert wire.talk.closed and wire.login.closed


@pytest.mark.parametrize(
    "options",
    [
        {"timeout": float("inf")},
        {"duration_seconds": 0},
        {"voice_channel": 0},
        {"voice_channel": True},
    ],
)
def test_invalid_options_do_not_dial(rsa_key, options):
    wire = Wire(rsa_key)
    with pytest.raises(ValueError):
        wire.client.open_talk(**options)
    assert not wire.calls


def test_adts_stream_supports_crc_header_and_small_reads():
    class Fragmented(BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            return super().read(3 if size is None or size < 0 else min(size, 3))

    crc = adts(b"crc fixture", crc=b"\x12\x34")
    assert list(iter_hcnetsdk_talk_aac_frames(Fragmented(FRAME + crc))) == [FRAME, crc]


@pytest.mark.parametrize(
    "bad",
    [
        b"\xff",
        FRAME[:-1],
        adts(b"wrong rate", profile=0x64),
        b"not ADTS",
    ],
)
def test_adts_stream_rejects_truncation_or_wrong_profile(bad):
    with pytest.raises(HcNetSdkTalkError):
        list(iter_hcnetsdk_talk_aac_frames(BytesIO(bad)))
