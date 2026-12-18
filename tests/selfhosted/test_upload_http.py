"""Shared framing only: listener policy and ticket handling stay separate."""

from __future__ import annotations

import pytest

from pyezvizapi.selfhosted._upload_http import multipart_headers

from ._native_peer import BOUNDARY, http


@pytest.mark.parametrize(
    ("authority", "host"),
    [
        ("relay.fixture.invalid", b"RELAY.fixture.invalid"),
        ("relay.fixture.invalid", b"relay.fixture.invalid:443"),
        ("relay.fixture.invalid:443", b"RELAY.fixture.invalid:443"),
        ("relay.fixture.invalid:8443", b"relay.fixture.invalid:8443"),
    ],
)
def test_multipart_authority(authority, host):
    packet = http(b"body", host=host)
    assert multipart_headers(packet[:-4], authority) == (BOUNDARY, 4)


@pytest.mark.parametrize(
    ("authority", "host"),
    [
        ("relay.fixture.invalid", b"relay.fixture.invalid:8443"),
        ("relay.fixture.invalid:443", b"relay.fixture.invalid"),
        ("relay.fixture.invalid:8443", b"relay.fixture.invalid:443"),
        ("relay.fixture.invalid:8443", b"relay.fixture.invalid:8443:443"),
        ("relay.fixture.invalid:443", b"relay.fixture.invalid:443:443"),
        ("relay.fixture.invalid", b""),
    ],
)
def test_multipart_rejects_wrong_or_appended_port(authority, host):
    with pytest.raises(ValueError):
        multipart_headers(http(b"body", host=host)[:-4], authority)
