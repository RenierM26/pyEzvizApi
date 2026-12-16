"""Worker handoff to the real HA event loop. No camera, server or live network."""

import asyncio
import threading
from unittest.mock import MagicMock

from homeassistant.core import callback
from motion_clips import MotionClipWorker
import pytest

from pyezvizapi.streaming.motion import MotionClip, MotionRecorder


@pytest.mark.parametrize("failed", [False, True])
async def test_worker(hass, tmp_path, failed):
    loop = asyncio.get_running_loop()
    messages = []
    ended = asyncio.Event()

    @callback
    def consume(event):
        assert asyncio.get_running_loop() is loop
        messages.append(dict(event.data))
        if event.data["status"] != "saved":
            ended.set()

    unsub = hass.bus.async_listen("ezviz_motion_clip", consume)
    source = MagicMock()
    source.__enter__.return_value.streams.video = [object()]

    def open_source():
        assert threading.current_thread() is not threading.main_thread()
        if failed:
            raise ValueError("private source details")
        return source

    def record(container, video, notify):
        assert container is source.__enter__.return_value and video is container.streams.video[0]
        notify(MotionClip(tmp_path / "private.mp4", 5.25, 10, 2, False))

    recorder = MagicMock(spec=MotionRecorder)
    recorder.record.side_effect = record
    worker = MotionClipWorker(hass, "entry", recorder, open_source)
    worker.async_start()
    try:
        await asyncio.wait_for(ended.wait(), 5)
    finally:
        await worker.async_stop()
        unsub()
    if failed:
        assert messages == [{"status": "error", "entry_id": "entry"}]
    else:
        assert messages == [
            {
                "status": "saved",
                "entry_id": "entry",
                "pre_roll": 5.25,
                "post_roll": 10,
                "triggers": 2,
                "capped": False,
            },
            {"status": "ended", "entry_id": "entry"},
        ]
        source.__exit__.assert_called_once()
    recorder.stop.assert_called()
    with pytest.raises(RuntimeError):
        worker.async_start()


async def test_unload_discards_pending_notifications(hass, tmp_path):
    started = asyncio.Event()
    release = threading.Event()
    messages = []

    @callback
    def consume(event):
        messages.append(event)

    unsub = hass.bus.async_listen("ezviz_motion_clip", consume)
    source = MagicMock()
    source.__enter__.return_value.streams.video = [object()]

    def record(container, video, notify):
        hass.loop.call_soon_threadsafe(started.set)
        assert release.wait(4)
        notify(MotionClip(tmp_path / "late.mp4", 5, 10, 1, False))

    recorder = MagicMock(spec=MotionRecorder)
    recorder.record.side_effect = record
    recorder.stop.side_effect = release.set
    worker = MotionClipWorker(hass, "entry", recorder, lambda: source)
    worker.async_start()
    try:
        await asyncio.wait_for(started.wait(), 3)
        await worker.async_stop()
        await hass.async_block_till_done()
        assert not messages
        source.__exit__.assert_called_once()
    finally:
        release.set()
        unsub()
