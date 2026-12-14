"""Self-hosted LBS/DAS server against an emulated smart plug (synthetic identity).

The emulated device follows the frame layouts observed from a CS-T30 smart plug
and uses the *client* channel-99 codec where both sides share a layout, so the
server is checked against an independent implementation of the handshake.
"""

# Synthetic wire bytes are explicit test expectations.
# ruff: noqa: PLR2004
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
import json
import os
import socket
import struct

import pytest

from pyezvizapi.push.longlink import codec as client
from pyezvizapi.selfhosted import (
    SWITCH_RELAY,
    SWITCH_STATUS_LED,
    DeviceCommandError,
    DeviceNotConnected,
    DeviceProfile,
    DeviceState,
    SelfHostedServer,
    codec,
    server as server_module,
)

SERIAL = "Z00000001"
CODE = "ABCDEF"
SHARED = codec.share_key_for(SERIAL, CODE)


# ---------------------------------------------------------------- codec checks


def test_share_key_matches_client_codec() -> None:
    assert client.share_key(CODE.encode(), SERIAL.encode()) == SHARED
    assert len(SHARED) == 32


def test_full_auth_iv_is_readable_by_client_codec() -> None:
    device_id = codec.new_device_id()
    session_key = codec.new_session_key()
    frame, master = codec.full_auth_iv(SERIAL, SHARED, b"\x01\x02\x03\x04", device_id, session_key)
    assert frame[0] == 0x60
    got_id, got_master, got_session = client.authentication_iv_create(
        frame[2:], SERIAL.encode(), SHARED, b"\x01\x02\x03"
    )
    assert (got_id, got_master, got_session) == (device_id, master, session_key)


def test_full_auth_ii_is_readable_by_client_codec() -> None:
    frame = codec.full_auth_ii(SERIAL, SHARED, 0x11, 0x22)
    assert client.authentication_ii(frame[2:], SERIAL.encode(), SHARED, 0x11) == 0x22


def test_parse_auth_i_accepts_device_and_mobile_layouts() -> None:
    mobile = codec.parse_full_auth_i(client.authentication_i(SERIAL.encode(), SHARED, 7)[2:])
    device = codec.parse_full_auth_i(_device_auth_i(7)[2:])
    assert mobile.subserial == device.subserial == SERIAL
    assert mobile.verify(SHARED)
    assert device.verify(SHARED)
    assert not device.verify(codec.share_key_for(SERIAL, "ZZZZZZ"))


def test_refresh_round_trip_with_client_codec() -> None:
    master = b"0123456789ABCDEF"
    device_id = codec.new_device_id()
    request = codec.parse_refresh_i(client.refresh_i(SERIAL.encode(), device_id, master, 9)[2:])
    assert (request.subserial, request.device_id) == (SERIAL, device_id)
    assert codec.decrypt(master, request.encrypted_random) == b"\x09"
    session_key = codec.new_session_key()
    random_b, got_session = client.refresh_ii(
        codec.refresh_ii(master, 9, 5, session_key)[2:], master, 9
    )
    assert (random_b, got_session) == (5, session_key)
    codec.parse_refresh_iii(client.refresh_iii(master, 5)[2:], master, 5)
    with pytest.raises(ValueError):
        codec.parse_refresh_iii(client.refresh_iii(master, 6)[2:], master, 5)


def test_refresh_reject_is_reported_by_client_codec() -> None:
    with pytest.raises(client.AuthenticationRejected) as err:
        client.refresh_ii(codec.refresh_reject()[2:], b"0123456789ABCDEF", 1)
    assert err.value.status == codec.REFRESH_REJECT_UNKNOWN_KEY


def test_das_redirect_is_readable_by_client_codec() -> None:
    key = codec.new_session_key()
    request = codec.das_redirect_request(client.das_request(SERIAL.encode(), key)[2:], key)
    assert request["DevSerial"] == SERIAL
    info = client.das_response(
        _strip_header(codec.das_redirect_response(key, "192.0.2.10", 18820)), key
    )
    assert (info["Address"], info["Port"]) == ("192.0.2.10", 18820)


def test_xml_helpers() -> None:
    report = (
        b'<?xml version="1.0" encoding="utf-8"?><Request><DevSerial>Z</DevSerial>'
        b"<Authorization></Authorization><Type>SWITCHENABLE</Type><Params>"
        b'<Switch Channel="0" Type="14" Enable="1"></Switch>'
        b'<Switch Channel="0" Type="bad" Enable="1"></Switch></Params></Request>\0\0'
    )
    assert codec.parse_switch_report(report) == {14: True}
    assert codec.parse_result(b"<Response><Result>0</Result></Response>") == 0
    assert codec.parse_result(b"<Response><Result>-3</Result></Response>") == -3
    with pytest.raises(ValueError):
        codec.parse_result(b"<Response></Response>")
    assert 'Enable="1" Type="14"' in codec.switch_request("Z", 14, True)
    adapter = b'<Request><Params><Adapter Address="192.0.2.5" Signal="80"/></Params></Request>'
    assert codec.parse_attributes(adapter, "Adapter") == {"Address": "192.0.2.5", "Signal": "80"}
    assert codec.parse_attributes(adapter, "Missing") == {}


def test_publish_round_trip() -> None:
    key = codec.new_session_key()
    frame = codec.encode_publish("/Z/1100/18699", key, 42, "<x/>")
    publish = codec.decode_publish(frame[0], _strip_header(frame), key)
    assert (publish.topic, publish.sequence, publish.body, publish.command) == (
        "/Z/1100/18699",
        42,
        b"<x/>",
        (1100, 18699),
    )


# ------------------------------------------------------------- emulated device


def _strip_header(frame: bytes) -> bytes:
    index = 1
    while frame[index] & 0x80:
        index += 1
    return frame[index + 1 :]


def _device_auth_i(random_1: int, *, auth_i_0102: bool = False) -> bytes:
    # The extra mode byte was observed on a Husky, not inferred from its profile.
    marker = bytes([1, 2, 0, 0]) if auth_i_0102 else bytes([1, 1, 0])
    body = marker + bytes([len(SERIAL)]) + SERIAL.encode() + bytes([random_1])
    body += client.signature(SERIAL.encode() + bytes([random_1]), SHARED)
    return client.header(1, len(body)) + body


def _mqtt_string(value: bytes) -> bytes:
    return struct.pack(">H", len(value)) + value


async def _read(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    first = (await reader.readexactly(1))[0]
    length, shift = 0, 0
    while True:
        digit = (await reader.readexactly(1))[0]
        length |= (digit & 127) << shift
        shift += 7
        if not digit & 128:
            break
    return first, await reader.readexactly(length)


class FakePlug:
    """Minimal CS-T30 behaviour: LBS auth, DAS session, switch handling."""

    def __init__(self, lbs_port: int) -> None:
        self.lbs_port = lbs_port
        self.auth_i_0102 = False
        self.device_id: bytes | None = None
        self.master: bytes | None = None
        self.session_key: bytes | None = None
        self.das: tuple[str, int] | None = None
        self.relay = False
        self.lbs_log: list[str] = []
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.mid = 100
        self._task: asyncio.Task[None] | None = None

    async def authenticate(
        self, before_redirect: Callable[[], Awaitable[None]] | None = None
    ) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.lbs_port)
        try:
            if self.device_id and self.master:
                self.lbs_log.append("refresh")
                writer.write(client.refresh_i(SERIAL.encode(), self.device_id, self.master, 3))
                command, payload = await _read(reader)
                assert command >> 4 == 8
                if payload[3]:
                    self.lbs_log.append(f"rejected:{payload[3]}")
                    writer.close()
                    self.master = None
                    await self.authenticate(before_redirect)
                    return
                random_b, self.session_key = client.refresh_ii(payload, self.master, 3)
                writer.write(client.refresh_iii(self.master, random_b))
            else:
                self.lbs_log.append("full")
                writer.write(_device_auth_i(0x31, auth_i_0102=self.auth_i_0102))
                command, payload = await _read(reader)
                assert command >> 4 == 2
                random_2 = client.authentication_ii(payload, SERIAL.encode(), SHARED, 0x31)
                writer.write(
                    client.authentication_iii_create(SERIAL.encode(), SHARED, random_2, 0x33)
                )
                command, payload = await _read(reader)
                assert command >> 4 == 6
                self.device_id, self.master, self.session_key = client.authentication_iv_create(
                    payload, SERIAL.encode(), SHARED, bytes([0x31, random_2, 0x33])
                )
            if before_redirect is not None:
                await before_redirect()
            assert self.session_key is not None
            body = b"\x01\x01\x00" + client.encrypt(
                self.session_key,
                json.dumps({"DevSerial": SERIAL, "Type": "DAS"}).encode(),
            )
            writer.write(client.header(10, len(body)) + body)
            command, payload = await _read(reader)
            assert command >> 4 == 11
            info = client.das_response(payload, self.session_key)
            self.das = (info["Address"], info["Port"])
        finally:
            writer.close()

    async def connect(self, *, will: bool = True) -> int:
        assert self.das and self.device_id and self.session_key
        self.reader, self.writer = await asyncio.open_connection(*self.das)
        flags = 0xEE if will else 0xC0
        body = _mqtt_string(b"MQTT") + bytes([4, flags]) + struct.pack(">H", 30)
        body += _mqtt_string(self.device_id)
        if will:
            topic = f"/Basic/pu2cenplt/{SERIAL}/devinfo".encode().ljust(128, b"\0")
            info = json.dumps({"SubSerial": SERIAL, "DevType": "CS-T30-10A-EU"}).encode()
            body += _mqtt_string(topic) + _mqtt_string(client.encrypt(self.session_key, info))
        body += _mqtt_string(SERIAL.encode()) + _mqtt_string(b"test")
        self.connect_frame = client.header(1, len(body)) + body
        self.writer.write(self.connect_frame)
        command, payload = await _read(self.reader)
        assert command == 0x20
        return payload[1]

    async def subscribe(self) -> None:
        assert self.writer and self.reader
        body = struct.pack(">H", 27) + _mqtt_string(f"/{SERIAL}/#".encode()) + b"\x01"
        self.writer.write(bytes([0x82]) + bytes([len(body)]) + body)
        command, payload = await _read(self.reader)
        assert command == 0x90
        assert payload[:2] == struct.pack(">H", 27)

    async def publish(self, topic: str, sequence: int, body: str) -> None:
        assert self.writer and self.session_key
        meta = json.dumps({"CmdVer": "1000", "Seq": sequence}).encode()
        cipher = client.encrypt(
            self.session_key, struct.pack(">H", len(meta)) + meta + body.encode()
        )
        self.mid += 1
        variable = _mqtt_string(topic.encode()) + struct.pack(">H", self.mid)
        length = client.header(3, len(variable) + len(cipher))[1:]
        self.writer.write(bytes([0x33]) + length + variable + cipher)  # QoS 1 + retain
        await self.writer.drain()

    def report(self) -> str:
        return (
            f'<?xml version="1.0" encoding="utf-8"?><Request><DevSerial>{SERIAL}</DevSerial>'
            "<Authorization></Authorization><Type>SWITCHENABLE</Type><Params>"
            f'<Switch Channel="0" Type="14" Enable="{int(self.relay)}"></Switch>'
            "</Params></Request>"
        )

    def run(self, result: int = 0) -> None:
        """Answer server messages in the background (commands, time sync)."""

        async def loop() -> None:
            assert self.reader and self.session_key
            while True:
                command, payload = await _read(self.reader)
                if command >> 4 != 3:
                    continue
                publish = codec.decode_publish(command, payload, self.session_key)
                if publish.command == (1100, 18699):
                    if result == 0:
                        self.relay = 'Enable="1"' in publish.body.decode()
                    answer = f"<Response><Result>{result}</Result></Response>"
                    await self.publish("/1100/18700", publish.sequence or 0, answer)
                    await self.publish("/1100/12355", 99, self.report())

        self._task = asyncio.get_running_loop().create_task(loop())

    async def close(self) -> None:
        if self._task:
            self._task.cancel()
        if self.writer:
            self.writer.close()


def _run(scenario: Callable[[SelfHostedServer, FakePlug, list[str]], Awaitable[None]]) -> None:
    async def main() -> None:
        updates: list[str] = []
        lbs_port, das_port = _free_port(), _free_port()
        server = SelfHostedServer(
            {SERIAL: CODE},
            das_address="127.0.0.1",
            host="127.0.0.1",
            lbs_port=lbs_port,
            das_port=das_port,
            on_update=updates.append,
            clock=lambda: 1_700_000_000.0,
        )
        await server.start()
        plug = FakePlug(lbs_port)
        try:
            await asyncio.wait_for(scenario(server, plug, updates), 10)
        finally:
            await plug.close()
            await server.stop()

    asyncio.run(main())


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def _until(predicate: Callable[[], bool]) -> None:
    while not predicate():
        await asyncio.sleep(0.01)


def test_full_session_and_switch_command() -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, updates: list[str]) -> None:
        await plug.authenticate()
        assert plug.lbs_log == ["full"]
        assert await plug.connect() == codec.CONNACK_ACCEPTED
        await plug.subscribe()
        state = server.state(SERIAL)
        assert state.connected
        assert state.info["DevType"] == "CS-T30-10A-EU"
        await plug.publish("/1100/12355", 1, plug.report())
        await _until(lambda: SWITCH_RELAY in server.state(SERIAL).switches)
        assert server.state(SERIAL).switches == {SWITCH_RELAY: False}
        plug.run()
        await server.set_switch(SERIAL, SWITCH_RELAY, True)
        assert plug.relay
        await _until(lambda: server.state(SERIAL).switches.get(SWITCH_RELAY) is True)
        assert server.state(SERIAL).switches[SWITCH_RELAY] is True
        assert updates.count(SERIAL) >= 3

    _run(scenario)


def test_time_sync_and_keepalive_config() -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        await plug.authenticate()
        await plug.connect()
        await plug.subscribe()
        assert plug.reader and plug.session_key
        command, payload = await _read(plug.reader)
        keepalive = codec.decode_publish(command, payload, plug.session_key)
        assert keepalive.topic == f"/{SERIAL}/1000/1"
        assert json.loads(keepalive.body) == {"KeepAlive": {"Interval": 30}}
        await plug.publish("/1100/12319", 41, "<Request/>")
        command, payload = await _read(plug.reader)
        if command >> 4 == 4:  # PUBACK precedes the reply
            command, payload = await _read(plug.reader)
        reply = codec.decode_publish(command, payload, plug.session_key)
        assert reply.topic == f"/{SERIAL}/1100/12320"
        assert reply.sequence == 41
        assert b"<TimeStamp>1700000000</TimeStamp>" in reply.body

    _run(scenario)


def test_rejected_command_raises() -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        await plug.authenticate()
        await plug.connect()
        plug.run(result=7)
        with pytest.raises(DeviceCommandError) as err:
            await server.set_switch(SERIAL, SWITCH_STATUS_LED, False)
        assert err.value.result == 7

    _run(scenario)


def test_command_requires_connection() -> None:
    async def scenario(server: SelfHostedServer, _plug: FakePlug, _updates: list[str]) -> None:
        with pytest.raises(DeviceNotConnected):
            await server.set_switch(SERIAL, SWITCH_RELAY, True)

    _run(scenario)


def test_restart_forces_reauthentication() -> None:
    """A device remembering keys from a previous server instance recovers by itself."""

    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        plug.device_id = codec.new_device_id()
        plug.master = b"FEDCBA9876543210"
        plug.session_key = codec.new_session_key()
        plug.das = ("127.0.0.1", server.das_port)
        assert await plug.connect(will=False) == codec.CONNACK_REAUTHENTICATE
        if plug.writer:
            plug.writer.close()
        await plug.authenticate()
        assert plug.lbs_log == ["refresh", f"rejected:{codec.REFRESH_REJECT_UNKNOWN_KEY}", "full"]
        assert await plug.connect() == codec.CONNACK_ACCEPTED

    _run(scenario)


def test_fast_reauthentication_and_reconnect_without_will() -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        await plug.authenticate()
        await plug.connect()
        await plug.close()
        await _until(lambda: not server.state(SERIAL).connected)
        await plug.authenticate()
        assert plug.lbs_log == ["full", "refresh"]
        # Like the CS-T30, a reconnect without the encrypted devinfo Will is
        # sent back to the LBS; the CONNECT after that authentication carries it.
        assert await plug.connect(will=False) == codec.CONNACK_REAUTHENTICATE
        assert not server.state(SERIAL).connected
        await plug.authenticate()
        assert await plug.connect() == codec.CONNACK_ACCEPTED
        assert server.state(SERIAL).connected

    _run(scenario)


def test_unknown_device_and_bad_code_are_refused(caplog: pytest.LogCaptureFixture) -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", server.lbs_port)
        bad = bytes([1, 1, 0, len(SERIAL)]) + SERIAL.encode() + b"\x01" + os.urandom(32)
        writer.write(client.header(1, len(bad)) + bad)
        assert await reader.read() == b""
        writer.close()
        for _ in range(2):
            reader, writer = await asyncio.open_connection("127.0.0.1", server.lbs_port)
            writer.write(client.refresh_i(b"Z99999999", codec.new_device_id(), b"F" * 16, 1))
            assert await reader.read() == b""
            writer.close()
        plug.device_id = codec.new_device_id()
        plug.session_key = codec.new_session_key()
        plug.das = ("127.0.0.1", server.das_port)
        assert await plug.connect() == codec.CONNACK_REAUTHENTICATE
        refusals = [r for r in caplog.records if "(unknown device)" in r.getMessage()]
        assert [r.levelname for r in refusals] == ["WARNING", "DEBUG"]

    caplog.set_level("DEBUG")
    _run(scenario)


def test_devices_can_be_added_and_removed() -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        server.remove_device(SERIAL)
        server.remove_device(SERIAL)
        assert server.subserials == []
        reader, writer = await asyncio.open_connection("127.0.0.1", server.lbs_port)
        writer.write(_device_auth_i(1))
        assert await reader.read() == b""
        writer.close()
        server.add_device(SERIAL, CODE)
        await plug.authenticate()
        assert await plug.connect() == codec.CONNACK_ACCEPTED
        assert server.state(SERIAL).connected
        server.remove_device(SERIAL)
        assert plug.reader is not None
        assert await plug.reader.read() == b""

    _run(scenario)


def test_retransmission_is_reported(caplog: pytest.LogCaptureFixture) -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        await plug.authenticate()
        await plug.connect()
        await plug.publish("/1100/12355", 1, plug.report())
        plug.mid -= 1  # same message id again, as a device does when it retries
        await plug.publish("/1100/12355", 1, plug.report())
        await _until(lambda: "retransmitted" in caplog.text)

    _run(scenario)


async def _raw_connect(server: SelfHostedServer, frame: bytes) -> tuple[int, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection("127.0.0.1", server.das_port)
    writer.write(frame)
    command, payload = await _read(reader)
    assert command == 0x20
    return payload[1], writer


def _connect_without_will(device_id: bytes) -> bytes:
    body = _mqtt_string(b"MQTT") + bytes([4, 0xC0]) + struct.pack(">H", 30)
    body += _mqtt_string(device_id) + _mqtt_string(SERIAL.encode()) + _mqtt_string(b"test")
    return client.header(1, len(body)) + body


def test_unproven_or_replayed_connect_cannot_replace_live_session() -> None:
    """Serial and client ID travel in clear: they must not be enough to hijack the device."""

    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        await plug.authenticate()
        assert await plug.connect() == codec.CONNACK_ACCEPTED
        plug.run()
        assert plug.device_id is not None
        spoofs = [_connect_without_will(plug.device_id), plug.connect_frame]  # no Will, replay
        for frame in spoofs:
            code, writer = await _raw_connect(server, frame)
            assert code == codec.CONNACK_REAUTHENTICATE
            writer.write(b"\xc0\x00")  # clear-text PINGREQ must not keep anything alive
            writer.close()
        assert server.state(SERIAL).connected
        await server.set_switch(SERIAL, SWITCH_RELAY, True)  # real link still works
        assert plug.relay

    _run(scenario)


def test_key_rotation_keeps_live_link_until_new_key_is_proven() -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        await plug.authenticate()
        await plug.connect()
        old_reader, old_key = plug.reader, plug.session_key
        assert old_reader is not None
        await plug.authenticate()  # fast re-auth issues a new key while DAS is open
        assert plug.lbs_log == ["full", "refresh"]
        new_key = plug.session_key
        assert new_key != old_key
        state = server.state(SERIAL)
        assert state.connected  # an unproven key never retires the live link
        # Traffic under the old key on the old link is still served normally.
        plug.session_key, plug.relay = old_key, True
        await plug.publish("/1100/12355", 5, plug.report())
        await _until(lambda: server.state(SERIAL).switches.get(SWITCH_RELAY) is True)
        # Proving the new key replaces the old link.
        plug.session_key = new_key
        assert await plug.connect() == codec.CONNACK_ACCEPTED
        # Old link: the PUBACK for the stale publish, then the server closes it.
        assert await old_reader.read() == codec.puback(plug.mid)
        assert server.state(SERIAL).connected
        plug.run()
        await server.set_switch(SERIAL, SWITCH_RELAY, False)
        assert plug.relay is False

    _run(scenario)


def test_replayed_lbs_authentication_cannot_drop_or_displace_session() -> None:
    """A replayed refresh that guesses random_b gets a key it cannot use."""

    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        await plug.authenticate()
        await plug.connect()
        plug.run()
        replayer = FakePlug(plug.lbs_port)
        replayer.device_id, replayer.master = plug.device_id, plug.master
        await replayer.authenticate()  # stands in for a lucky replay
        assert server.state(SERIAL).connected
        await server.set_switch(SERIAL, SWITCH_RELAY, True)
        assert plug.relay
        # The genuine device re-authenticates; a replay right after must not
        # displace the key it is about to prove.
        await plug.close()
        await plug.authenticate()
        await replayer.authenticate()
        assert await plug.connect() == codec.CONNACK_ACCEPTED

    _run(scenario)


def test_pending_command_fails_with_device_not_connected() -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        await plug.authenticate()
        await plug.connect()  # the plug never answers commands here
        command = asyncio.ensure_future(server.set_switch(SERIAL, SWITCH_RELAY, True))
        await asyncio.sleep(0.05)
        server.remove_device(SERIAL)
        with pytest.raises(DeviceNotConnected):
            await command

    _run(scenario)


def test_stop_publishes_disconnected_state() -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, updates: list[str]) -> None:
        await plug.authenticate()
        await plug.connect()
        assert server.state(SERIAL).connected
        updates.clear()
        await server.stop()
        assert not server.state(SERIAL).connected
        assert updates == [SERIAL]

    _run(scenario)


def test_stop_closes_pending_handshakes_and_refuses_late_sessions() -> None:
    async def main() -> None:
        lbs_port, das_port = _free_port(), _free_port()
        server = SelfHostedServer(
            {SERIAL: CODE},
            das_address="127.0.0.1",
            host="127.0.0.1",
            lbs_port=lbs_port,
            das_port=das_port,
        )
        await server.start()
        idle = [await asyncio.open_connection("127.0.0.1", port) for port in (lbs_port, das_port)]
        await asyncio.sleep(0.05)  # both accepted, neither sent anything
        await asyncio.wait_for(server.stop(), 2)
        for reader, writer in idle:
            assert await asyncio.wait_for(reader.read(), 2) == b""
            writer.close()
        # Restarting the same instance works and binds the ports again.
        await server.start()
        await server.stop()

    asyncio.run(main())


def test_cancelled_start_releases_lbs_port(monkeypatch: pytest.MonkeyPatch) -> None:
    async def main() -> None:
        lbs_port, das_port = _free_port(), _free_port()
        real_start = asyncio.start_server
        calls = 0

        async def start_server(*args: object, **kwargs: object) -> asyncio.Server:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise asyncio.CancelledError
            return await real_start(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(asyncio, "start_server", start_server)
        server = SelfHostedServer(
            {SERIAL: CODE},
            das_address="127.0.0.1",
            host="127.0.0.1",
            lbs_port=lbs_port,
            das_port=das_port,
        )
        with pytest.raises(asyncio.CancelledError):
            await server.start()
        monkeypatch.setattr(asyncio, "start_server", real_start)
        await server.start()  # LBS port was released
        await server.stop()

    asyncio.run(main())


def test_overlapping_valid_lbs_dialogs_get_their_own_redirects() -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        await plug.authenticate()
        second = FakePlug(plug.lbs_port)
        second.device_id, second.master = plug.device_id, plug.master

        async def finish_second_dialog() -> None:
            await second.authenticate()

        await plug.authenticate(finish_second_dialog)
        assert second.das == plug.das == ("127.0.0.1", server.das_port)
        assert plug.session_key != second.session_key
        assert await plug.connect() == codec.CONNACK_ACCEPTED

    _run(scenario)


def test_refusal_warning_bookkeeping_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_module, "MAX_REFUSED_IDENTITIES", 2)
    server = SelfHostedServer({}, das_address="127.0.0.1")
    for serial in ("SYNTHETIC_A", "SYNTHETIC_B", "SYNTHETIC_C"):
        server._report_refused(serial, "not configured")  # noqa: SLF001
    assert list(server._reported_unknown) == ["SYNTHETIC_A", "SYNTHETIC_B"]  # noqa: SLF001


def test_command_acknowledgment_does_not_replace_reported_state() -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        await plug.authenticate()
        assert await plug.connect() == codec.CONNACK_ACCEPTED
        assert plug.reader is not None and plug.session_key is not None
        command = asyncio.create_task(server.set_switch(SERIAL, SWITCH_RELAY, True))
        first, payload = await _read(plug.reader)
        request = codec.decode_publish(first, payload, plug.session_key)
        assert request.sequence is not None
        await plug.publish("/1100/12355", 1, plug.report())
        await _until(lambda: server.state(SERIAL).switches.get(SWITCH_RELAY) is False)
        await plug.publish(
            "/1100/18700", request.sequence, "<Response><Result>0</Result></Response>"
        )
        await command
        assert server.state(SERIAL).switches[SWITCH_RELAY] is False

        command = asyncio.create_task(server.set_switch(SERIAL, SWITCH_STATUS_LED, True))
        while True:
            first, payload = await _read(plug.reader)
            if first >> 4 == 3:
                break
        request = codec.decode_publish(first, payload, plug.session_key)
        assert request.sequence is not None
        await plug.publish(
            "/1100/18700", request.sequence, "<Response><Result>0</Result></Response>"
        )
        await command
        assert SWITCH_STATUS_LED not in server.state(SERIAL).switches

    _run(scenario)


def test_auth_i_0102_retains_signature_and_length_checks() -> None:
    body = _device_auth_i(7, auth_i_0102=True)[2:]
    assert codec.parse_full_auth_i(body).verify(SHARED)
    changed = body[:-1] + bytes([body[-1] ^ 1])
    assert not codec.parse_full_auth_i(changed).verify(SHARED)
    with pytest.raises(ValueError, match="length"):
        codec.parse_full_auth_i(body[:-1])


@pytest.mark.parametrize(
    ("profile", "alias", "value", "legacy_value"),
    [
        (DeviceProfile.CAMERA, DeviceProfile.HUSKY, "camera", "husky"),
        (
            DeviceProfile.CAMERA_SWITCH_TRIAL,
            DeviceProfile.HUSKY_SWITCH_TRIAL,
            "camera_switch_trial",
            "husky_switch_trial",
        ),
        (
            DeviceProfile.CAMERA_SETTINGS_TRIAL,
            DeviceProfile.HUSKY_SETTINGS_TRIAL,
            "camera_settings_trial",
            "husky_settings_trial",
        ),
    ],
)
def test_camera_profile_compatibility(
    profile: DeviceProfile, alias: DeviceProfile, value: str, legacy_value: str
) -> None:
    assert alias is profile
    assert DeviceProfile[legacy_value.upper()] is profile
    assert DeviceProfile(legacy_value) is DeviceProfile(value) is profile
    assert profile.name == value.upper()
    assert profile.value == value


def test_camera_profiles_do_not_infer_capabilities_from_a_model() -> None:
    with pytest.raises(ValueError, match="not a valid DeviceProfile"):
        DeviceProfile("h80x")


def test_camera_profile_routes_only_led_and_does_not_infer_state() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, _updates: list[str]) -> None:
        server.add_device(SERIAL, CODE, profile=DeviceProfile.CAMERA)
        device.auth_i_0102 = True
        await device.authenticate()
        assert await device.connect() == codec.CONNACK_ACCEPTED
        assert device.reader is not None and device.session_key is not None

        with pytest.raises(ValueError, match="only the status LED"):
            await server.set_switch(SERIAL, SWITCH_RELAY, True)

        task = asyncio.create_task(server.set_switch(SERIAL, SWITCH_STATUS_LED, False))
        first, body = await _read(device.reader)
        request = codec.decode_publish(first, body, device.session_key)
        assert request.topic == f"/{SERIAL}/1001/18699"
        assert request.sequence is not None
        assert b'Channel="0" Enable="0" Type="3"' in request.body
        await device.publish(
            "/1100/18700", request.sequence, "<Response><Result>0</Result></Response>"
        )
        await task
        assert SWITCH_STATUS_LED not in server.state(SERIAL).switches

    _run(scenario)


@pytest.mark.parametrize("switch_type", [1, 3, 10, 22, 702, 98765])
@pytest.mark.parametrize("domain", [1100, 3100])
@pytest.mark.parametrize("report_first", [False, True])
def test_camera_trial_switch_exchange(switch_type: int, domain: int, report_first: bool) -> None:
    """Either domain can answer any ID, independently of the report domain."""

    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        server.add_device(SERIAL, CODE, profile=DeviceProfile.CAMERA_SWITCH_TRIAL)
        device.auth_i_0102 = True
        await device.authenticate()
        assert await device.connect() == codec.CONNACK_ACCEPTED
        assert device.reader and device.writer and device.session_key
        reader, writer, key = device.reader, device.writer, device.session_key
        other = 3100 if domain == 1100 else 1100

        async def deliver(topic: str, sequence: int, body: str) -> None:
            # Retained QoS 0, unlike FakePlug.publish(). A PING is a processing barrier.
            frame = codec.encode_publish(topic, key, sequence, body)
            writer.write(b"\x31" + frame[1:] + b"\xc0\x00")
            await writer.drain()
            assert await _read(reader) == (0xD0, b"")

        for enabled in (False, True):
            before = server.state(SERIAL).switches
            updates.clear()
            task = asyncio.create_task(server.set_switch(SERIAL, switch_type, enabled))
            first, payload = await _read(reader)
            req = codec.decode_publish(first, payload, key)
            assert req.topic == f"/{SERIAL}/1001/18699"
            assert req.qos == 0 and req.sequence is not None
            seq = req.sequence
            assert f'Channel="0" Enable="{int(enabled)}" Type="{switch_type}"'.encode() in req.body
            result = "<Response><Result>0</Result></Response>"
            reject = "<Response><Result>-1</Result></Response>"
            report = (
                "<Request><Params>"
                f'<Switch Channel="0" Type="{switch_type}" Enable="{int(enabled)}"/>'
                f'<Switch Channel="1" Type="{switch_type}" Enable="{int(not enabled)}"/>'
                "</Params></Request>"
            )
            await deliver(f"/{domain}/18700", seq, "<Response/>")
            await deliver("/2000/18700", seq, reject)
            await deliver("/2000/13332", seq, reject)
            await deliver(f"/{domain}/18700", seq + 1, reject)
            await deliver(f"/foreign/{domain}/18700", seq, reject)
            await deliver(f"/foreign/{other}/12355", seq, report)
            await deliver("/2000/12355", seq, report)
            await deliver(f"/{domain}/12355", seq, "unknown format")
            assert not task.done() and not updates
            assert server.state(SERIAL).switches == before
            report_topic = f"/{other if report_first else domain}/12355"
            if report_first:
                await deliver(report_topic, seq + 20, report)
                assert not task.done()
                assert server.state(SERIAL).switches == {switch_type: enabled}
            await deliver(f"/{domain}/18700", seq, result)
            await task
            if not report_first:
                assert server.state(SERIAL).switches == before
                await deliver(report_topic, seq + 20, report)
            # A duplicate report on either domain must not notify again.
            await deliver(f"/{other}/12355", seq + 21, report)
            assert server.state(SERIAL).switches == {switch_type: enabled}
            assert updates == [SERIAL]

    _run(scenario)


@pytest.mark.parametrize(
    "profile", [DeviceProfile.CAMERA, DeviceProfile.CS_T30, DeviceProfile.CAMERA_SETTINGS_TRIAL]
)
def test_standard_profiles_ignore_trial_domain(profile: DeviceProfile) -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        server.add_device(SERIAL, CODE, profile=profile)
        device.auth_i_0102 = profile is not DeviceProfile.CS_T30
        await device.authenticate()
        assert await device.connect() == codec.CONNACK_ACCEPTED
        assert device.reader and device.session_key
        updates.clear()
        task = asyncio.create_task(server.set_switch(SERIAL, SWITCH_STATUS_LED, True))
        first, payload = await _read(device.reader)
        req = codec.decode_publish(first, payload, device.session_key)
        assert req.sequence is not None
        await device.publish("/3100/12355", 8, device.report())
        await device.publish("/3100/18700", req.sequence, "<Response><Result>0</Result></Response>")
        await device.publish(
            "/1100/18700", req.sequence, "<Response><Result>-2</Result></Response>"
        )
        with pytest.raises(DeviceCommandError) as err:
            await task
        assert err.value.result == -2
        assert not server.state(SERIAL).switches and not updates

    _run(scenario)


def test_camera_switch_trial_is_explicit_and_scoped() -> None:
    for profile in (DeviceProfile.CAMERA, DeviceProfile.CAMERA_SETTINGS_TRIAL):
        for kind in (1, 10, 22, 702, 98765):
            with pytest.raises(ValueError, match="only the status LED"):
                profile.switch_topic(SERIAL, kind)
    for kind in (True, False, 0, -1, 10_000_000_000):
        with pytest.raises(ValueError, match="positive switch ID"):
            DeviceProfile.CAMERA_SWITCH_TRIAL.switch_topic(SERIAL, kind)
    assert DeviceProfile.CS_T30.switch_topic(SERIAL, 14) == f"/{SERIAL}/1100/18699"


def test_camera_trial_unsolicited_switches_and_rejection() -> None:
    async def scenario(server: SelfHostedServer, device: FakePlug, updates: list[str]) -> None:
        server.add_device(SERIAL, CODE, profile=DeviceProfile.CAMERA_SWITCH_TRIAL)
        device.auth_i_0102 = True
        await device.authenticate()
        assert await device.connect() == codec.CONNACK_ACCEPTED
        assert device.reader and device.session_key
        updates.clear()
        with pytest.raises(ValueError, match="boolean"):
            await server.set_switch(SERIAL, 98765, 2)  # type: ignore[arg-type]
        report = (
            "<Request><Params>"
            '<Switch Channel="0" Type="14" Enable="0"/>'
            '<Switch Channel="0" Type="98765" Enable="1"/>'
            '<Switch Channel="1" Type="98765" Enable="0"/>'
            '<Switch Type="98765" Enable="0"/>'
            '<Switch Channel="0" Type="451" Enable="2"/>'
            '<Switch Channel="0" Type="03" Enable="1"/>'
            '<Switch Channel="0" Type="\uff13" Enable="1"/>'
            '<Switch Channel="0" Type="0" Enable="1"/>'
            '<Switch Channel="0" Type="10000000000" Enable="1"/>'
            "</Params></Request>"
        )
        await device.publish("/3100/12355", 42, report)
        assert await _read(device.reader) == (0x40, struct.pack(">H", device.mid))
        assert server.state(SERIAL).switches == {14: False, 98765: True}
        task = asyncio.create_task(server.set_switch(SERIAL, 98765, False))
        first, payload = await _read(device.reader)
        req = codec.decode_publish(first, payload, device.session_key)
        assert req.sequence is not None
        await device.publish(
            "/3100/18700", req.sequence, "<Response><Result>-1</Result></Response>"
        )
        with pytest.raises(DeviceCommandError) as err:
            await task
        assert err.value.result == -1
        assert server.state(SERIAL).switches == {14: False, 98765: True}
        assert updates == [SERIAL]

    _run(scenario)


def test_device_state_recursively_detaches_json_containers() -> None:
    source = {"Nested": [{"enabled": False}]}
    switches = {SWITCH_RELAY: False}
    network = {"IP": "192.0.2.1"}
    snapshot = DeviceState(SERIAL, switches=switches, info=source, network=network)
    switches[SWITCH_RELAY] = True
    network["IP"] = "192.0.2.2"
    assert snapshot.switches[SWITCH_RELAY] is False
    assert snapshot.network["IP"] == "192.0.2.1"
    for mapping in (snapshot.switches, snapshot.info, snapshot.network):
        assert not isinstance(mapping, dict)
    source["Nested"][0]["enabled"] = True
    assert snapshot.info["Nested"][0]["enabled"] is False
    with pytest.raises(TypeError):
        snapshot.info["Nested"][0]["enabled"] = True
    assert isinstance(snapshot.info["Nested"], tuple)


def test_snapshots_distinguish_unknown_off_and_offline() -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        initial = server.add_device(SERIAL, CODE)
        await plug.authenticate()
        assert await plug.connect() == codec.CONNACK_ACCEPTED
        before_report = server.state(SERIAL)
        assert before_report.connected
        assert SWITCH_RELAY not in before_report.switches

        await plug.publish("/1100/12355", 1, plug.report())
        await _until(lambda: server.state(SERIAL).switches.get(SWITCH_RELAY) is False)
        reported = server.state(SERIAL)
        await plug.close()
        await _until(lambda: not server.state(SERIAL).connected)
        offline = server.state(SERIAL)
        assert offline.switches[SWITCH_RELAY] is False
        assert reported.connected and not offline.connected
        assert not initial.connected and not initial.switches
        assert not before_report.switches

    _run(scenario)


@pytest.mark.parametrize("ending", ["stop", "peer", "replace"])
def test_das_retirement_fails_inflight_command_once(ending: str) -> None:
    async def scenario(server: SelfHostedServer, plug: FakePlug, updates: list[str]) -> None:
        await plug.authenticate()
        assert await plug.connect() == codec.CONNACK_ACCEPTED
        old_reader, old_writer = plug.reader, plug.writer
        assert old_reader is not None and old_writer is not None
        updates.clear()

        command = asyncio.create_task(server.set_switch(SERIAL, SWITCH_RELAY, True))
        packet_type, _ = await _read(old_reader)
        assert packet_type >> 4 == 3

        if ending == "stop":
            await server.stop()
        elif ending == "peer":
            await plug.close()
        else:
            await plug.authenticate()
            assert await plug.connect() == codec.CONNACK_ACCEPTED

        with pytest.raises(DeviceNotConnected):
            await command
        assert await old_reader.read() == b""
        await _until(lambda: len(updates) >= 1)
        assert updates == [SERIAL]
        assert server.state(SERIAL).connected is (ending == "replace")

        old_writer.close()
        if ending == "replace":
            plug.run()
            await server.set_switch(SERIAL, SWITCH_RELAY, True)
            assert plug.relay

    _run(scenario)


def test_shutdown_during_command_drain_reports_device_not_connected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_drain = asyncio.StreamWriter.drain

    async def scenario(server: SelfHostedServer, plug: FakePlug, _updates: list[str]) -> None:
        await plug.authenticate()
        assert await plug.connect() == codec.CONNACK_ACCEPTED
        entered = asyncio.Event()
        release = asyncio.Event()

        async def blocked_drain(writer: asyncio.StreamWriter) -> None:
            if writer.get_extra_info("sockname")[1] == server.das_port:
                entered.set()
                await release.wait()
                raise ConnectionResetError("closed during drain")
            await original_drain(writer)

        monkeypatch.setattr(asyncio.StreamWriter, "drain", blocked_drain)
        command = asyncio.create_task(server.set_switch(SERIAL, SWITCH_RELAY, True))
        await entered.wait()
        try:
            await server.stop()
        finally:
            release.set()
        with pytest.raises(DeviceNotConnected):
            await command

    _run(scenario)
