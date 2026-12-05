"""Read-only diagnostics from the packed HikSDK network configuration."""

from dataclasses import dataclass
from ipaddress import IPv4Address

from pyezvizapi.exceptions import PyEzvizError


@dataclass(frozen=True, slots=True)
class EzvizLanAlarmDestination:
    """Primary configured alarm-host IPv4 and port, not a delivery status."""

    host_ipv4: str | None
    port: int | None


@dataclass(frozen=True, slots=True)
class EzvizLanNetworkDiagnostics:
    """Stored device settings only. Never retains raw network or PPPoE data."""

    dhcp_enabled: bool | None
    ipv6_mode_code: int
    primary_dns_ipv4: str | None
    secondary_dns_ipv4: str | None
    http_port: int | None


def decode_network_diagnostics(raw: bytes) -> EzvizLanNetworkDiagnostics:
    """Decode the verified 492-byte V30 wire layout, not the native C structure."""
    if len(raw) != 492 or int.from_bytes(raw[:4], "big") != len(raw):
        raise PyEzvizError("Unsupported network diagnostics configuration layout")

    def dns_ipv4(offset: int) -> str | None:
        # IPv4 DWORDs are little-endian; the HTTP port below is big-endian.
        value = int.from_bytes(raw[offset : offset + 4], "little")
        return str(IPv4Address(value)) if value else None

    return EzvizLanNetworkDiagnostics(
        dhcp_enabled={0: False, 1: True}.get(raw[0xD2]),
        ipv6_mode_code=raw[0xD3],
        primary_dns_ipv4=dns_ipv4(0xDC),
        secondary_dns_ipv4=dns_ipv4(0xF4),
        http_port=int.from_bytes(raw[0x14E:0x150], "big") or None,
    )
