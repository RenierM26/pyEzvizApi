"""Independent loopback device and server harness for the self-hosted tests."""

# Synthetic protocol bytes are explicit test expectations.
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
import json
import struct

from pyezvizapi.push.longlink import codec as client
from pyezvizapi.selfhosted import CameraEvent, SelfHostedServer, codec

SERIAL = "Z00000001"
CODE = "ABCDEF"
SHARED = codec.share_key_for(SERIAL, CODE)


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


async def _start_server(server: SelfHostedServer) -> None:
    """Discover ephemeral ports while the listeners still own both sockets."""
    await server.start()
    lbs, das = server._servers  # noqa: SLF001
    server.lbs_port = int(lbs.sockets[0].getsockname()[1])
    server.das_port = int(das.sockets[0].getsockname()[1])


def _run(
    scenario: Callable[[SelfHostedServer, FakePlug, list[str]], Awaitable[None]],
    *,
    on_event: Callable[[CameraEvent], None] | None = None,
    on_connection: Callable[[str, bool], None] | None = None,
) -> None:
    async def main() -> None:
        updates: list[str] = []
        server = SelfHostedServer(
            {SERIAL: CODE},
            das_address="127.0.0.1",
            host="127.0.0.1",
            lbs_port=0,
            das_port=0,
            on_update=updates.append,
            on_event=on_event,
            on_connection=on_connection,
            clock=lambda: 1_700_000_000.0,
        )
        await _start_server(server)
        plug = FakePlug(server.lbs_port)
        try:
            await asyncio.wait_for(scenario(server, plug, updates), 10)
        finally:
            await plug.close()
            await server.stop()

    asyncio.run(main())
