"""Synthetic V30 wire fixtures; never use captured network records here."""

from dataclasses import asdict

import pytest

from pyezvizapi import HcNetSdkLanEndpoint, HcNetSdkPurePythonClient
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk import api
from pyezvizapi.streaming.local.hcnetsdk.network import (
    decode_network_diagnostics,
    patch_primary_destination,
)
from pyezvizapi.streaming.local.hcnetsdk.protocol_types.configuration import (
    HcNetSdkDvrConfigRequest,
)


def record() -> bytearray:
    raw = bytearray(492)
    raw[:4] = len(raw).to_bytes(4, "big")
    return raw


def test_network_diagnostics_uses_verified_read_only_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("TEST", "192.0.2.1"), "test")
    raw = record()
    raw[210:212] = bytes((1, 2))
    raw[220:224] = bytes((9, 2, 0, 192))
    raw[244:248] = bytes((42, 100, 51, 198))
    raw[334:336] = (8080).to_bytes(2, "big")
    raw[424:432] = b"EXCLUDED"
    seen = []

    def read(request: HcNetSdkDvrConfigRequest) -> bytes:
        seen.append((request.command, request.channel, request.structure))
        return bytes(raw)

    monkeypatch.setattr(client, "dvr_config", read)
    result = client.network_diagnostics()
    assert seen == [(1000, -1, "NET_DVR_NETCFG_V30")]
    assert asdict(result) == {
        "dhcp_enabled": True,
        "ipv6_mode_code": 2,
        "primary_dns_ipv4": "192.0.2.9",
        "secondary_dns_ipv4": "198.51.100.42",
        "http_port": 8080,
    }
    assert "EXCLUDED" not in repr(result)


@pytest.mark.parametrize(("code", "enabled"), [(0, False), (1, True), (2, None), (255, None)])
def test_network_diagnostics_unknown_and_unset(code: int, enabled: bool | None) -> None:
    raw = record()
    raw[210:212] = bytes((code, 255))
    result = decode_network_diagnostics(bytes(raw))
    assert result.dhcp_enabled is enabled
    assert result.ipv6_mode_code == 255
    assert result.primary_dns_ipv4 is result.secondary_dns_ipv4 is result.http_port is None


@pytest.mark.parametrize(
    "raw",
    [b"", bytes(492), bytes(record()[:-1]), bytes(record()) + b"x", b"\x01\xec\0\0" + bytes(488)],
)
def test_network_diagnostics_rejects_unknown_layout(raw: bytes) -> None:
    with pytest.raises(PyEzvizError, match="layout"):
        decode_network_diagnostics(raw)


@pytest.mark.parametrize(
    ("ip_bytes", "port", "expected_host"),
    [
        (bytes((17, 2, 0, 192)), 17231, "192.0.2.17"),
        (bytes(4), 0, None),
        (bytes(4), 7200, None),
        (bytes((17, 2, 0, 192)), 0, "192.0.2.17"),
    ],
)
def test_alarm_destination_is_a_single_redacted_read(
    monkeypatch: pytest.MonkeyPatch, ip_bytes: bytes, port: int, expected_host: str | None
) -> None:
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("TEST", "192.0.2.1"), "test")
    raw = record()
    raw[180:184] = ip_bytes
    raw[208:210] = port.to_bytes(2, "big")
    raw[424:432] = b"EXCLUDED"
    seen: list[tuple[int, int]] = []

    def read(request: HcNetSdkDvrConfigRequest) -> bytes:
        seen.append((request.command, request.channel))
        return bytes(raw)

    monkeypatch.setattr(client, "dvr_config", read)
    result = client.alarm_destination()
    assert seen == [(1000, -1)]
    assert asdict(result) == {"host_ipv4": expected_host, "port": port or None}
    assert "EXCLUDED" not in repr(result)


@pytest.fixture
def dest_client() -> HcNetSdkPurePythonClient:
    return HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("TEST", "192.0.2.1"), "test")


@pytest.mark.parametrize("lost_ack", [False, True])
def test_destination_write_and_clear(dest_client, monkeypatch, lost_ack: bool) -> None:
    original = record()
    original[312:319] = b"private"
    b = original[:]
    writes: list[bytes] = []

    def send(template, *, on_sent):
        assert template.command_id == 0x110001
        b[:] = template.body_tail
        writes.append(bytes(b))
        on_sent()
        if lost_ack:
            raise TimeoutError

    monkeypatch.setattr(dest_client, "_read_alarm_destination_record", lambda: bytes(b))
    monkeypatch.setattr(dest_client, "execute_template", send)
    for _ in range(2):
        assert dest_client.set_alarm_destination("192.0.2.42", 0x4321, confirm=True).port == 0x4321
    expected = original[:]
    expected[180:184] = bytes([42, 2, 0, 192])
    expected[208:210] = bytes([0x43, 0x21])
    assert writes == [expected]
    assert (
        dest_client.set_alarm_destination(
            None, None, confirm=True, expected_destination=("192.0.2.42", 0x4321)
        ).host_ipv4
        is None
    )
    assert writes == [expected, original]


@pytest.mark.parametrize(
    "host,port,confirm",
    [
        (None, None, False),
        (None, 80, True),
        ("192.0.2.1", None, True),
        ("192.0.2.1", True, True),
        ("192.0.2.1", 65536, True),
        ("::1", 80, True),
        ("invalid", 80, True),
        ("255.255.255.255", 80, True),
        ("0.0.0.0", 80, True),
        ("0.1.2.3", 80, True),
        ("224.0.0.1", 80, True),
        ("127.0.0.1", 80, True),
    ],
)
def test_destination_bad_target_no_io(dest_client, monkeypatch, host, port, confirm) -> None:
    monkeypatch.setattr(
        dest_client, "_read_alarm_destination_record", lambda: pytest.fail("unexpected read")
    )
    with pytest.raises(PyEzvizError):
        dest_client.set_alarm_destination(host, port, confirm=confirm)


@pytest.mark.parametrize("offset", [0, 184, 180, 208, 388, 392, 439, 492])
def test_destination_refuses_unknown_or_nonrestorable_records(
    dest_client, monkeypatch, offset
) -> None:
    raw = record()
    raw[offset : offset + 1] = b"\x01"
    monkeypatch.setattr(dest_client, "_read_alarm_destination_record", lambda: bytes(raw))
    monkeypatch.setattr(dest_client, "execute_template", lambda _: pytest.fail("unexpected write"))
    with pytest.raises(PyEzvizError):
        dest_client.set_alarm_destination("192.0.2.8", 80, confirm=True)


@pytest.mark.parametrize(
    "approved,target",
    [
        ((None, None), ("192.0.2.8", 80)),
        (("192.0.2.8", 80), (None, None)),
        ((None, None), ("192.0.2.42", 0x4321)),
    ],
)
def test_destination_rejects_stale_approval(dest_client, monkeypatch, approved, target) -> None:
    raw = record()
    raw[180:184] = bytes([42, 2, 0, 192])
    raw[208:210] = bytes([0x43, 0x21])
    monkeypatch.setattr(dest_client, "_read_alarm_destination_record", lambda: bytes(raw))
    monkeypatch.setattr(dest_client, "execute_template", lambda *_: pytest.fail("unexpected write"))
    with pytest.raises(PyEzvizError, match="Alarm destination changed"):
        dest_client.set_alarm_destination(*target, confirm=True, expected_destination=approved)


@pytest.mark.parametrize("drift", [True, False])
def test_destination_verify_full_record(dest_client, monkeypatch, drift) -> None:
    original = bytes(record())
    changed = bytearray(original)
    changed[300] = 1
    reads = iter([original, bytes(changed) if drift else original, bytes(changed)])
    writes: list[object] = []
    monkeypatch.setattr(dest_client, "_read_alarm_destination_record", lambda: next(reads))
    monkeypatch.setattr(dest_client, "execute_template", lambda t, **_: writes.append(t))
    with pytest.raises(PyEzvizError, match=r"changed before|readback"):
        dest_client.set_alarm_destination("192.0.2.8", 80, confirm=True)
    assert len(writes) == (0 if drift else 1)


@pytest.mark.parametrize("raw", [bytes(492), bytes(record()) + b"x", b"\x01\xec\0\0" + bytes(488)])
def test_alarm_destination_read_rejects_unknown_layout(dest_client, monkeypatch, raw) -> None:
    monkeypatch.setattr(dest_client, "dvr_config", lambda _: raw)
    with pytest.raises(PyEzvizError, match="layout"):
        dest_client.alarm_destination()


@pytest.mark.parametrize(
    ("bad_login", "serial", "status", "expected"),
    [
        (1, b"HUSKY-C00000002", 1, "serial"),
        (2, b"HUSKY-C00000002", 1, "serial"),
        (3, b"HUSKY-C00000002", 1, "serial"),
        (3, b"HUSKY-\xffC00000001", 1, "serial"),
        (3, b"HUSKY-C00000001", 23, "login"),
        (4, b"HUSKY-C00000002", 1, "outcome unknown"),
        (0, b"", 0, None),
    ],
)
def test_destination_binds_each_login_before_trusting_reads_or_sending_write(
    monkeypatch, bad_login, serial, status, expected
) -> None:
    """Exercise the real template executor and a different login on each exchange."""
    current = record()
    logins = 0
    writes = []
    selected = []

    class Transport:
        def __init__(self, *args, **kwargs):
            pass

        def connect(self, **kwargs):
            pass

        def close(self):
            pass

        def login(self, **kwargs):
            nonlocal logins
            assert kwargs["max_frame_bytes"] == 4096
            logins += 1
            candidate, result = (serial, status) if logins == bad_login else (b"HUSKY-C00000001", 1)
            return api.parse_hcnetsdk_command_port_login_session(
                api.parse_hcnetsdk_tcp_frame(api.build_hcnetsdk_tcp_frame()),
                api.parse_hcnetsdk_tcp_frame(
                    api.build_hcnetsdk_tcp_frame(b"sid0" + candidate + b"\0", field_8=result)
                ),
                challenge=b"0123456789abcdef0123456789abcdef",
            )

        sock = None

        def send_command_frame(self, request, **kwargs):
            frame = api.parse_hcnetsdk_tcp_frame(request)
            selected.append(frame.header.field_12)
            if frame.header.field_12 == 0x110001:
                current[:] = frame.body[-492:]
                writes.append(bytes(current))

        def read_tcp_frame(self, **kwargs):
            assert kwargs["max_frame_bytes"] == 4096
            body = current if selected[-1] == 0x110000 else b""
            return api.parse_hcnetsdk_tcp_frame(
                api.build_hcnetsdk_tcp_frame(bytes(body), field_8=1)
            )

    monkeypatch.setattr(api, "HcNetSdkCommandPortClient", Transport)
    client = HcNetSdkPurePythonClient(
        HcNetSdkLanEndpoint("C00000001", "192.0.2.1"), "test", local_ip="192.0.2.2"
    )
    if expected is None:
        assert client.set_alarm_destination("192.0.2.8", 80, confirm=True).port == 80
    else:
        with pytest.raises(PyEzvizError, match=expected):
            client.set_alarm_destination("192.0.2.8", 80, confirm=True)
    assert len(writes) == (1 if bad_login in (0, 4) else 0)
    assert logins == (bad_login or 4)


@pytest.mark.parametrize("pair", [bytes(5), bytes(7)])
def test_destination_patch_cannot_resize_network_record(pair: bytes) -> None:
    with pytest.raises(PyEzvizError, match="exactly six"):
        patch_primary_destination(bytes(record()), pair)


def test_destination_requires_expected_identity_before_reading(monkeypatch) -> None:
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("", "192.0.2.1"), "test")
    monkeypatch.setattr(client, "_read_alarm_destination_record", lambda: pytest.fail("read"))
    with pytest.raises(PyEzvizError, match="expected device serial"):
        client.set_alarm_destination("192.0.2.8", 80, confirm=True)
