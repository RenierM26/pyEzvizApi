"""Synthetic V30 wire fixtures; never use captured network records here."""

from dataclasses import asdict

import pytest

from pyezvizapi import HcNetSdkLanEndpoint, HcNetSdkPurePythonClient
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk.network import decode_network_diagnostics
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
