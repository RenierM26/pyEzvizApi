"""Diagnostics and alarm destination helpers for the packed HikSDK network configuration."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network

from pyezvizapi.exceptions import PyEzvizError

NETWORK_CONFIG_READ_COMMAND = 0x110000
NETWORK_CONFIG_WRITE_COMMAND = 0x110001
_THIS_NETWORK = IPv4Network("0.0.0.0/8")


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


def _require_v30_layout(raw: bytes) -> None:
    if len(raw) != 492 or int.from_bytes(raw[:4], "big") != len(raw):
        raise PyEzvizError("Unsupported network configuration layout")


def decode_network_diagnostics(raw: bytes) -> EzvizLanNetworkDiagnostics:
    """Decode the verified 492-byte V30 wire layout, not the native C structure."""
    _require_v30_layout(raw)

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
    if ip.is_multicast or ip.is_reserved or ip.is_loopback or ip in _THIS_NETWORK:
        raise PyEzvizError("Expected a reachable unicast IPv4 alarm destination")
    return ip.packed[::-1] + port.to_bytes(2, "big")


def decode_primary_destination(raw: bytes) -> EzvizLanAlarmDestination:
    """Return only the stored IPv4 and port from a supported record."""
    _require_v30_layout(raw)
    host = str(IPv4Address(raw[180:184][::-1])) if any(raw[180:184]) else None
    return EzvizLanAlarmDestination(host, int.from_bytes(raw[208:210], "big") or None)


def patch_primary_destination(raw: bytes, pair: bytes) -> bytes:
    """Return a verified V30 layout with only the two destination fields replaced."""
    previous = decode_primary_destination(raw)
    if len(pair) != 6:
        raise PyEzvizError("Expected exactly six encoded alarm destination bytes")
    # Do not replay PPPoE enable/user/password fields or an unqualified IPv6 host.
    if any(raw[388:440]) or any(raw[184:204]):
        raise PyEzvizError("Cannot update an IPv6 alarm host or populated PPPoE configuration")
    encode_primary_destination(previous.host_ipv4, previous.port)
    return raw[:180] + pair[:4] + raw[184:208] + pair[4:] + raw[210:]
