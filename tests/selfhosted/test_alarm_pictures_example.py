"""Exercise the source-only original picture example with synthetic inputs."""

from __future__ import annotations

import asyncio
from importlib import import_module
import sys
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock
from zoneinfo import ZoneInfo

import pytest

from ._peer import CODE, SERIAL

example = import_module("examples.alarm_pictures")
HOSTNAME = "pictures.fixture.invalid"
PASSWORD = " synthetic password "


@pytest.fixture
def configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAMERA_SERIAL", SERIAL)
    monkeypatch.setenv("CAMERA_VERIFICATION_CODE", CODE)
    monkeypatch.setenv("CAMERA_IMAGE_PASSWORD", PASSWORD)


@pytest.mark.usefixtures("configured")
@pytest.mark.parametrize(
    "name", ["CAMERA_SERIAL", "CAMERA_VERIFICATION_CODE", "CAMERA_IMAGE_PASSWORD"]
)
def test_missing_input_stops_before_bind(
    name: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(name)
    args = ["example", "--host", "127.0.0.1", "--hostname", HOSTNAME, "--timezone", "UTC"]
    monkeypatch.setattr(sys, "argv", args)
    start = AsyncMock()
    monkeypatch.setattr(example.SelfHostedServer, "start", start)
    with pytest.raises(SystemExit) as exit_info:
        example.main()
    assert exit_info.value.code == 2
    start.assert_not_called()
    error = capsys.readouterr().err
    assert "camera environment" in error
    assert all(value not in error for value in (SERIAL, CODE, PASSWORD))


@pytest.mark.usefixtures("configured")
@pytest.mark.parametrize("host", ["0.0.0.0", "8.8.8.8", "224.0.0.1", "::", "localhost"])
def test_require_specific_private_address(host: str) -> None:
    with pytest.raises(ValueError):
        example.camera_server(host, HOSTNAME, ZoneInfo("UTC"), print)


@pytest.mark.usefixtures("configured")
def test_one_camera_and_metadata_only_output(capsys: pytest.CaptureFixture[str]) -> None:
    server = example.camera_server("192.168.10.20", HOSTNAME, ZoneInfo("UTC"), example.consume)
    assert server.subserials == [SERIAL]
    assert server.das_address == server.host == "192.168.10.20"
    example.consume(SimpleNamespace(jpeg=b"private", width=8, height=8, file_id=SERIAL))
    assert capsys.readouterr().out == "Confirmed motion: 8 x 8, 7 JPEG bytes\n"


def test_slow_or_failed_consumer_cannot_block_das_or_log_private_data(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    seen: list[bytes] = []
    worker_ids: list[int] = []
    server = SimpleNamespace(start=AsyncMock(), stop=AsyncMock())

    def create_server(host, hostname, zone, on_picture):
        server.receive = on_picture
        return server

    def consume(picture):
        worker_ids.append(threading.get_ident())
        seen.append(picture.jpeg)
        if len(seen) == 1:
            entered.set()
            assert release.wait(4)
            raise ValueError(picture.jpeg, SERIAL, PASSWORD)
        finished.set()

    monkeypatch.setattr(example, "camera_server", create_server)
    monkeypatch.setattr(example, "consume", consume)

    async def scenario() -> None:
        ready = asyncio.Event()
        server.start.side_effect = ready.set
        task = asyncio.create_task(example.serve("127.0.0.1", HOSTNAME, ZoneInfo("UTC")))
        try:
            async with asyncio.timeout(6):
                await ready.wait()
                server.receive(SimpleNamespace(jpeg=b"private"))
                assert await asyncio.to_thread(entered.wait, 2)
                server.receive(SimpleNamespace(jpeg=b"next"))
                server.receive(SimpleNamespace(jpeg=b"overflow"))
                release.set()
                assert await asyncio.to_thread(finished.wait, 2)
        finally:
            release.set()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        server.stop.assert_awaited_once_with()

    asyncio.run(scenario())
    assert seen == [b"private", b"next"]
    assert threading.get_ident() not in worker_ids
    assert "Picture consumer failed" in caplog.text
    assert all(value not in caplog.text for value in ("private", SERIAL, PASSWORD))
