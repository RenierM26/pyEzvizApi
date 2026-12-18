"""Opt-in self-hosted ECDH renewal, including invalid and stale proofs."""

# ruff: noqa: SLF001
from __future__ import annotations

import asyncio

from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from pyezvizapi.selfhosted import SelfHostedServer, _ecdh

from ._ecdh_peer import DEVICE_ID, authenticate, connect, make_hello, start_renewal
from ._peer import CODE, SERIAL, SHARED, FakePlug, _device_auth_i, _read, _start_server


def _server(*, opt_in: bool = True) -> SelfHostedServer:
    return SelfHostedServer(
        {SERIAL: CODE},
        host="127.0.0.1",
        das_address="127.0.0.1",
        lbs_port=0,
        das_port=0,
        ecdh_devices=frozenset({SERIAL}) if opt_in else frozenset(),
    )


def test_opt_in_requires_registered_device() -> None:
    with pytest.raises(ValueError, match="configured device"):
        SelfHostedServer({}, das_address="127.0.0.1", ecdh_devices=frozenset({SERIAL}))


@pytest.mark.parametrize("index", [0, 1, 2, 3, 4, 5, 6, 7, 8])
def test_reject_bad_framing(index: int) -> None:
    body = bytearray(make_hello(ec.generate_private_key(ec.SECP384R1())))
    assert len(body) == 130
    body[index] = 255
    with pytest.raises(ValueError):
        _ecdh.parse_hello(bytes(body))


def test_reject_invalid_keys_and_replay() -> None:
    private = ec.generate_private_key(ec.SECP384R1())
    body = make_hello(private)
    hello = _ecdh.parse_hello(body)
    assert _ecdh.exchange(hello, SHARED)[1] != _ecdh.exchange(hello, SHARED)[1]
    for bad in (body[:-1], body + b"x"):
        with pytest.raises(ValueError):
            _ecdh.parse_hello(bad)
    with pytest.raises(ValueError, match="tag"):
        _ecdh.exchange(hello, b"A" * 32)
    with pytest.raises(ValueError, match="point"):
        _ecdh.exchange(_ecdh.parse_hello(make_hello(private, point=bytes([4]) + bytes(96))), SHARED)


def test_renewal_and_fast_refresh() -> None:
    async def run() -> None:
        server = _server()
        await _start_server(server)
        camera = FakePlug(server.lbs_port)
        try:
            await authenticate(camera)
            assert not server.state(SERIAL).connected
            assert await connect(camera) == 0
            assert server.state(SERIAL).connected
            assert camera.das
            r, w = await asyncio.open_connection(*camera.das)
            try:
                w.write(camera.connect_frame)
                assert await _read(r) == (0x20, bytes([1, 11]))
            finally:
                w.close()
                await w.wait_closed()
            await camera.close()
            await camera.authenticate()
            assert camera.lbs_log == ["refresh"] and await connect(camera) == 0
        finally:
            await camera.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 6))


@pytest.mark.parametrize(
    "failure",
    ["disabled", "classic", "bad_tag", "bad_proof", "wrong_id", "create", "removed", "truncated"],
)
def test_failed_login_issues_no_key(failure: str) -> None:
    async def run() -> None:
        server = _server(opt_in=failure != "disabled")
        await _start_server(server)
        session = server._sessions[SERIAL]
        r, w = await asyncio.open_connection("127.0.0.1", server.lbs_port)
        try:
            if failure in ("disabled", "bad_tag"):
                body = bytearray(make_hello(ec.generate_private_key(ec.SECP384R1())))
                if failure == "bad_tag":
                    body[17] ^= 1
                w.write(bytes([0x1A, 130, 1]) + body)
            elif failure == "classic":
                w.write(_device_auth_i(1))
            else:
                _, proof = await start_renewal(r, w)
                if failure == "removed":
                    server.remove_device(SERIAL)
                if failure == "wrong_id":
                    session.device_id = b"X" * 32
                if failure == "bad_proof":
                    proof = bytes([proof[0] ^ 1]) + proof[1:]
                if failure == "truncated":
                    proof = proof[:-1]
                if failure == "create":
                    w.write(bytes([0x72, 51, 1, 1, 0]) + proof)
                else:
                    w.write(bytes([0x42, 36 + len(proof), 1, 1, 0, 32]) + DEVICE_ID + proof)
            assert not await r.read(1)
            assert (
                session.master is None and not session.pending_keys and not session.state.connected
            )
        finally:
            w.close()
            await w.wait_closed()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 6))


def test_empty_client_id_needs_both_authenticated_identities() -> None:
    async def run() -> None:
        server = _server()
        await _start_server(server)
        camera = FakePlug(server.lbs_port)
        try:
            await authenticate(camera)
            identity = {"SubSerial": SERIAL, "DeviceID": DEVICE_ID.decode()}
            for bad in (
                {},
                {"SubSerial": SERIAL},
                {"DeviceID": DEVICE_ID.decode()},
                {**identity, "DeviceID": None},
                {**identity, "DeviceID": "X" * 32},
                {**identity, "DeviceID": "ê" * 32},
                {**identity, "SubSerial": "Z11111111"},
            ):
                assert await connect(camera, identity=bad) == 11
                await camera.close()
            assert await connect(camera, username="Z11111111") == 11
            await camera.close()
            assert await connect(camera, topic="/unrelated") == 11
            await camera.close()
            assert await connect(camera, client_id=b"X" * 32) == 11
            await camera.close()
            assert await connect(camera, key=b"X" * 16) == 11
            await camera.close()
            assert not server.state(SERIAL).connected
            assert await connect(camera, topic=f"/Basic/pu2cenplt/{SERIAL}/breakconnect") == 0
            assert "DeviceID" not in server._sessions[SERIAL].state.info
        finally:
            await camera.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 6))


def test_classic_requires_nonempty_client_id() -> None:
    async def run() -> None:
        server = _server(opt_in=False)
        await _start_server(server)
        camera = FakePlug(server.lbs_port)
        try:
            await camera.authenticate()
            assert await connect(camera) == 11
            await camera.close()
            assert await camera.connect() == 0
        finally:
            await camera.close()
            await server.stop()

    asyncio.run(asyncio.wait_for(run(), 6))
