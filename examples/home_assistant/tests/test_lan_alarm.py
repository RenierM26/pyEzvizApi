"""Exercise the packaged local alarm sensor through real HA and loopback TCP."""

import asyncio
import socket

from custom_components.ezviz_lan_alarm import DOMAIN
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry

HOST = "127.0.0.1"
SERIAL = "A12345678"


def upload(n: int, serial: str = SERIAL) -> bytes:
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


async def send(port: int, payload: bytes) -> None:
    async with asyncio.timeout(5):
        reader, writer = await asyncio.open_connection(HOST, port)
        try:
            writer.write(payload[:17])
            await writer.drain()
            await asyncio.sleep(0)
            writer.write(payload[17:])
            await writer.drain()
            writer.write_eof()
            assert not await reader.read()
        finally:
            writer.close()
            await writer.wait_closed()


async def wait_for_state(hass: HomeAssistant, entity_id: str, state: str) -> None:
    async with asyncio.timeout(5):
        while not hass.states.is_state(entity_id, state):
            await asyncio.sleep(0.01)


async def test_sensor_and_lifecycle(hass: HomeAssistant) -> None:
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        port = probe.getsockname()[1]
    data = {
        "bind_host": HOST,
        "port": port,
        "expected_peer": HOST,
        "expected_serial": SERIAL,
        "hold_seconds": 1,
    }
    entry = MockConfigEntry(domain=DOMAIN, title="Test husky", unique_id=SERIAL, data=data)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    [entity] = er.async_entries_for_config_entry(er.async_get(hass), entry.entry_id)
    entity_id = entity.entity_id
    await wait_for_state(hass, entity_id, "off")
    assert hass.states.get(entity_id).attributes["device_class"] == "motion"
    for payload in (upload(1, "B12345678"), upload(2), upload(1)[:-1], upload(3) + b"X"):
        await send(port, payload)
        assert hass.states.is_state(entity_id, "off")
    await send(port, upload(1))
    await wait_for_state(hass, entity_id, "on")
    began = hass.states.get(entity_id).last_changed
    await asyncio.sleep(0.6)
    await send(port, upload(3))
    await asyncio.sleep(0.5)
    assert hass.states.is_state(entity_id, "on")
    assert hass.states.get(entity_id).last_changed == began
    await wait_for_state(hass, entity_id, "off")
    await send(port, upload(1))
    await wait_for_state(hass, entity_id, "on")
    # Unload with both an active timer and an incomplete incoming stream.
    reader, writer = await asyncio.open_connection(HOST, port)
    try:
        assert await hass.config_entries.async_unload(entry.entry_id)
        async with asyncio.timeout(5):
            assert not await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()
    rebound = await asyncio.start_server(lambda _r, w: w.close(), HOST, port)
    rebound.close()
    await rebound.wait_closed()


async def test_ui_validation(hass: HomeAssistant) -> None:
    data = {
        "bind_host": HOST,
        "expected_peer": "192.0.2.3",
        "port": 7200,
        "hold_seconds": 15,
        "expected_serial": SERIAL,
    }
    MockConfigEntry(domain=DOMAIN, unique_id=SERIAL, data=data).add_to_hass(hass)
    flow = hass.config_entries.flow
    step = await flow.async_init(DOMAIN, context={"source": "user"})
    result = await flow.async_configure(
        step["flow_id"], {**data, "expected_peer": "0.0.0.0", "expected_serial": "bad"}
    )
    assert result["errors"] == {
        "expected_peer": "invalid_host",
        "expected_serial": "invalid_serial",
    }
    result = await flow.async_configure(step["flow_id"], {**data, "expected_serial": "B12345678"})
    assert result["errors"] == {"port": "endpoint_in_use"}
    result = await flow.async_configure(step["flow_id"], data)
    assert result["reason"] == "already_configured"


async def test_ui_creates_working_entry(hass: HomeAssistant) -> None:
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        port = probe.getsockname()[1]
    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": "user"},
        data={
            "bind_host": HOST,
            "port": port,
            "expected_peer": HOST,
            "expected_serial": SERIAL,
            "hold_seconds": 15,
        },
    )
    assert result["type"] == "create_entry"
    entry = result["result"]
    await hass.async_block_till_done()
    await send(port, upload(1))
    [entity] = er.async_entries_for_config_entry(er.async_get(hass), entry.entry_id)
    assert hass.states.is_state(entity.entity_id, "on")
    assert await hass.config_entries.async_unload(entry.entry_id)
