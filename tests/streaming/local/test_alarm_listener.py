"""Listener lifecycle, resource bounds and peer checks; no camera access."""

import asyncio

import pytest

from pyezvizapi.push import lan as alarm_listener
from pyezvizapi.push.lan import LanAlarmEvent, LanAlarmListener

HOST = "127.0.0.1"


def listener(peer: str = HOST) -> LanAlarmListener:
    def unexpected(_event: LanAlarmEvent) -> None:
        pytest.fail("unexpected motion")

    return LanAlarmListener(
        bind_host=HOST,
        cameras={peer: "TEST00001"},
        on_event=unexpected,
        port=0,
    )


def test_peer_rejected_without_reading() -> None:
    async def run() -> None:
        rx = listener("192.0.2.20")
        await rx.start()
        try:
            reader, writer = await asyncio.open_connection(*rx.address)
            try:
                async with asyncio.timeout(2):
                    assert not await reader.read()
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            await rx.close()
        await rx.close()

    asyncio.run(run())


def test_timeout_and_oversize_release_slot(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(alarm_listener, "_READ_SECONDS", 0.15)
    monkeypatch.setattr(alarm_listener, "_MAX_CONNECTIONS", 1)

    async def run() -> None:
        rx = listener()
        await rx.start()
        try:
            reader, writer = await asyncio.open_connection(*rx.address)
            writer.write(b"partial")
            await writer.drain()
            busy, extra = await asyncio.open_connection(*rx.address)
            try:
                async with asyncio.timeout(2):
                    assert not await busy.read()
                    assert not await reader.read()
            finally:
                extra.close()
                writer.close()
                await asyncio.gather(extra.wait_closed(), writer.wait_closed())
            reader, writer = await asyncio.open_connection(*rx.address)
            try:
                writer.write(bytes(516))
                await writer.drain()
                async with asyncio.timeout(2):
                    assert not await reader.read()
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            await rx.close()

    asyncio.run(run())
