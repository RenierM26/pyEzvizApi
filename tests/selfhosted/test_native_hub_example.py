"""Check the long-running example without binding ports or using camera settings."""

from __future__ import annotations

import asyncio
from importlib import import_module
import json
import sys
from typing import Any

import pytest

from .test_native_motion_example import (
    contexts as contexts,  # noqa: PLC0414
    media_support as media_support,  # noqa: PLC0414
    settings as settings,  # noqa: PLC0414
)

example = import_module("examples.native_motion")
pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


@pytest.fixture
def multi(settings):
    row = example.read_config(settings)
    header = {
        k: row.pop(k) for k in ("listen_address", "certificate", "private_key", "upload_origin")
    }
    other = settings.parent / "other"
    other.mkdir(mode=0o700)
    second = row | {
        "serial": "Z00000002",
        "camera_address": "127.0.0.3",
        "media_key": "another-generated-key",
        "directory": str(other),
        "event_types": ["person"],
        "keep": 2,
    }

    def table(data):
        return "".join(f"{k} = {json.dumps(v)}\n" for k, v in data.items())

    settings.write_text(
        table(header)
        + "max_conversions = 1\n[[cameras]]\n"
        + table(row)
        + "[[cameras]]\n"
        + table(second)
    )
    return settings


@pytest.mark.parametrize("pictures", [True, False])
def test_check_only_no_listener_no_raw_files(multi, media_support, monkeypatch, capsys, pictures):
    if pictures:
        multi.write_text(
            multi.read_text()
            + 'image_password = "fixture-picture"\n[pictures]\nhostname = "relay.fixture.invalid"\n'
        )
    data = example.read_config(multi)

    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected bind")

    monkeypatch.setattr(asyncio, "start_server", forbidden)
    asyncio.run(example.serve(data, enable=False, check=True))
    output = capsys.readouterr()
    assert "no listeners" in output.out and not output.err
    for row in data["cameras"]:
        assert not any(
            s in output.out
            for s in (row["serial"], row["media_key"], row["verification_code"], row["directory"])
        )
    assert "fixture-picture" not in output.out
    for directory in ("clips", "other"):
        assert not list((multi.parent / directory).iterdir())
    for enable, retain in ((True, False), (False, True)):
        with pytest.raises(ValueError, match="receive-only"):
            asyncio.run(example.serve(data, enable=enable, check=False, retain_media=retain))


@pytest.mark.parametrize(
    "extra", ['serial = "mixed"\n', "keep = 3\n", "enable = true\n", "retain_media = true\n"]
)
def test_no_mixed_or_implicit_settings(multi, extra):
    multi.write_text(extra + multi.read_text())
    with pytest.raises(ValueError):
        example.read_config(multi)


@pytest.mark.parametrize("all_halted", [True, False])
def test_daemon_waits_for_shutdown_or_all_recorders_to_halt(
    multi, media_support, monkeypatch, capsys, all_halted
):
    signals: list[Any] = []
    events: list[str] = []

    class Service:
        def __init__(self, cameras, **kwargs):
            self.cameras = cameras
            assert len(cameras) == 2
            assert cameras[0].motion.event_types == {"motion"}
            assert cameras[1].motion.event_types == {"person"}
            assert cameras[0].motion.media_key != cameras[1].motion.media_key
            assert all(not c.motion.retain_media for c in cameras)
            assert kwargs["max_conversions"] == 1

        async def start(self):
            events.append("started")
            self.cameras[0].motion.on_error("stopped")
            self.cameras[0].motion.on_error("stopped")
            self.cameras[1].motion.on_error("incomplete")

        async def stop(self):
            events.append("stopped")

    monkeypatch.setattr(example, "NativeRecordingHub", Service)
    instances: list[Any] = []
    original = example.make_hub

    def track(*args, **kwargs):
        service = original(*args, **kwargs)
        instances.append(service)
        return service

    monkeypatch.setattr(example, "make_hub", track)

    async def run():
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, "add_signal_handler", lambda sig, fn: signals.append(fn))
        monkeypatch.setattr(loop, "remove_signal_handler", lambda sig: True)
        task = asyncio.create_task(
            example.serve(example.read_config(multi), enable=False, check=False)
        )
        await asyncio.sleep(0)
        assert events == ["started"] and not task.done()
        if all_halted:
            instances[0].cameras[1].motion.on_error("stopped")
            with pytest.raises(RuntimeError, match="Recorder stopped"):
                await task
        else:
            signals[0]()
            await task
        assert events == ["started", "stopped"]

    asyncio.run(asyncio.wait_for(run(), 3))
    text = capsys.readouterr().err
    assert "Camera 1" in text and ("Camera 2" in text) is all_halted
    assert "Z0000000" not in text and "another-generated-key" not in text
