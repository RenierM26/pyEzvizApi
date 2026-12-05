"""Diagnostics and alarm destination helpers for the packed HikSDK network configuration."""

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


def encode_primary_destination(host_ipv4: str | None, port: int | None) -> bytes:
    """Encode only a complete unicast destination or a deliberate clear."""
    if host_ipv4 is None and port is None:
        return bytes(6)
    if not isinstance(host_ipv4, str) or type(port) is not int or not 1 <= port <= 65535:
        raise PyEzvizError("Specify an IPv4 address and port 1-65535, or clear both")
    try:
        ip = IPv4Address(host_ipv4)
    except ValueError:
        raise PyEzvizError("Expected a numeric unicast IPv4 alarm destination") from None
    if ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_unspecified:
        raise PyEzvizError("Expected a reachable unicast IPv4 alarm destination")
    return ip.packed[::-1] + port.to_bytes(2, "big")


def patch_primary_destination(raw: bytes, pair: bytes) -> bytes:
    """Return a verified V30 layout with only the two destination fields replaced."""
    if len(raw) != 492 or int.from_bytes(raw[:4], "big") != len(raw):
        raise PyEzvizError("Unsupported alarm destination configuration layout")
    # Do not replay PPPoE enable/user/password fields or an unqualified IPv6 host.
    if any(raw[388:440]) or any(raw[184:204]):
        raise PyEzvizError("Cannot update an IPv6 alarm host or populated PPPoE configuration")
    previous = str(IPv4Address(raw[180:184][::-1])) if any(raw[180:184]) else None
    encode_primary_destination(previous, int.from_bytes(raw[208:210], "big") or None)
    return raw[:180] + pair[:4] + raw[184:208] + pair[4:] + raw[210:]
