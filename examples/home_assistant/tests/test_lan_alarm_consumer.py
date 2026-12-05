"""Existing HA consumer owns a listener and routes its typed callbacks; no new domain."""

import asyncio
from collections.abc import Callable
from contextlib import suppress

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.dispatcher import async_dispatcher_connect, async_dispatcher_send

from pyezvizapi.push.lan import LanAlarmEvent, LanAlarmListener, decode_lan_alarm


def upload(n: int, serial: str) -> bytes:
    first, second = 11 + 24 * n, 132 + 100 * n
    raw = bytearray(first + second)
    raw[:4] = first.to_bytes(4, "little")
    raw[4:8] = bytes.fromhex("ff00023f")
    raw[first : first + 4] = second.to_bytes(4, "little")
    raw[first + 12 : first + 17] = b"EZVIZ"
    raw[first + 44 : first + 53] = serial.encode("ascii")
    for i in range(n):
        raw[11 + i * 24] = 3
        raw[27 + i * 24] = 2
        raw[first + 135 + i * 100] = 3
        raw[first + 200 + i * 100] = 1
    return bytes(raw)


async def test_entry_can_route_two_cameras_and_unload(hass: HomeAssistant) -> None:
    received: list[tuple[str, LanAlarmEvent]] = []
    cameras = {"127.0.0.1": "A12345678", "127.0.0.2": "B12345678"}

    @callback
    def dispatch(event: LanAlarmEvent) -> None:
        async_dispatcher_send(hass, f"local:{event.device_serial}:{event.channel}", event)

    def observer(serial: str) -> Callable[[LanAlarmEvent], None]:
        @callback
        def observe(event: LanAlarmEvent) -> None:
            received.append((serial, event))

        return observe

    unregister = [
        async_dispatcher_connect(hass, f"local:{serial}:1", observer(serial))
        for serial in cameras.values()
    ]
    try:
        async with LanAlarmListener(
            bind_host="127.0.0.1", port=0, cameras=cameras, on_event=dispatch
        ) as rx:
            address = rx.address
            # A valid serial arriving from the wrong allowed IP is not enough.
            for peer, serial, n in [
                ("127.0.0.1", "B12345678", 1),
                ("127.0.0.1", "A12345678", 2),
                ("127.0.0.1", "A12345678", 1),
                ("127.0.0.2", "B12345678", 3),
            ]:
                reader, writer = await asyncio.open_connection(*address, local_addr=(peer, 0))
                payload = upload(n, serial)
                writer.write(payload[:17])
                await writer.drain()
                await asyncio.sleep(0)
                writer.write(payload[17:])
                # The second camera waits for the receiver instead of sending FIN.
                if n != 3:
                    writer.write_eof()
                assert not await asyncio.wait_for(reader.read(), 3)
                writer.close()
                await writer.wait_closed()
            await hass.async_block_till_done()
            assert received == [
                ("A12345678", LanAlarmEvent("A12345678", 1, "motion", 1)),
                ("B12345678", LanAlarmEvent("B12345678", 1, "motion", 3)),
            ]
            assert decode_lan_alarm(payload, expected_serial="B12345678") == received[-1][1]
            reader, writer = await asyncio.open_connection(*address)
            # Unload before the no-FIN timeout must not deliver even a complete upload.
            writer.write(upload(1, "A12345678"))
            await writer.drain()
        try:
            # Closing a stream with unread bytes may produce a TCP reset instead of EOF.
            with suppress(ConnectionResetError):
                assert not await asyncio.wait_for(reader.read(), 3)
        finally:
            writer.close()
            with suppress(ConnectionResetError):
                await writer.wait_closed()
        rebound = await asyncio.start_server(lambda _r, w: w.close(), *address)
        rebound.close()
        await rebound.wait_closed()
        await hass.async_block_till_done()
        assert len(received) == 2
    finally:
        for unsubscribe in unregister:
            unsubscribe()
