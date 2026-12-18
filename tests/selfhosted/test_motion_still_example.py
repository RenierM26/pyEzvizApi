"""Synthetic checks of the application example. No network or camera required."""

from __future__ import annotations

import asyncio
from importlib import import_module
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

# examples/ is a source-only directory, not an installed package.
MotionStill = import_module("examples.motion_still").MotionStill


def event(**changes):
    return SimpleNamespace(
        **(
            {
                "serial": "TEST",
                "channel": 1,
                "source": "upload_request",
                "event_type": "motion",
            }
            | changes
        )
    )


class CallbackTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.camera = SimpleNamespace(
            endpoint=SimpleNamespace(serial="TEST"),
            capture_jpeg=Mock(return_value=b"still"),
        )
        self.consume = AsyncMock()
        self.worker = MotionStill(self.camera, self.consume, max_wait_ms=5000)

    async def test_select_only_the_first_stage_of_the_right_camera_and_channel(self):
        for e in (
            event(channel=2),
            event(serial="OTHER"),
            event(event_type="other"),
            event(source="channel99"),
            event(source="alarm_report"),
        ):
            self.worker.on_event(e)
        await self.worker.close()
        self.worker.on_event(event())
        await self.worker.close()
        self.camera.capture_jpeg.assert_not_called()
        self.consume.assert_not_awaited()

    async def test_worker_does_not_block_and_drops_overlaps(self):
        running = asyncio.Event()
        loop = asyncio.get_running_loop()
        release = threading.Event()
        main_thread = threading.get_ident()

        def fake_camera(*, channel):
            self.assertEqual(channel, 1)
            self.assertNotEqual(main_thread, threading.get_ident())
            loop.call_soon_threadsafe(running.set)
            self.assertTrue(release.wait(3))
            return b"still"

        self.camera.capture_jpeg.side_effect = fake_camera
        self.worker.on_event(event())
        try:
            await asyncio.wait_for(running.wait(), 2)
            self.worker.on_event(event())
        finally:
            release.set()
            await self.worker.close()
        self.assertEqual(self.worker.busy, 1)
        self.assertEqual(self.worker.delivered, 1)
        self.assertEqual(self.camera.capture_jpeg.call_count, 1)
        assert self.consume.await_args is not None
        data, wait, total = self.consume.await_args.args
        self.assertEqual(data, b"still")
        self.assertGreaterEqual(total, wait)
        self.assertGreaterEqual(wait, 0)

    async def test_picture_request_uses_the_same_explicit_lan_client(self):
        self.worker.on_event(event(source="picture_request"))
        await self.worker.close()
        self.camera.capture_jpeg.assert_called_once_with(channel=1)
        self.consume.assert_awaited_once()
        self.assertEqual(self.worker.delivered, 1)

    async def test_late_worker_never_calls_camera(self):
        self.worker = MotionStill(self.camera, self.consume)
        with patch("examples.motion_still.monotonic", side_effect=[1.0, 1.251]):
            self.worker.on_event(event())
            await self.worker.close()
        self.assertEqual(self.worker.expired, 1)
        self.camera.capture_jpeg.assert_not_called()
        self.consume.assert_not_awaited()

    async def test_no_retry_or_fallback_on_error(self):
        self.camera.capture_jpeg.side_effect = TimeoutError()
        self.worker.on_event(event())
        await self.worker.close()
        self.assertEqual(self.worker.failed, 1)
        self.camera.capture_jpeg.assert_called_once_with(channel=1)
        self.consume.assert_not_awaited()

    async def test_consumer_failure(self):
        self.consume.side_effect = OSError()
        self.worker.on_event(event())
        await self.worker.close()
        self.assertEqual((self.worker.delivered, self.worker.failed), (0, 1))

    async def test_validate_before_accepting_events(self):
        for arguments in (
            {"channel": 0},
            {"channel": True},
            {"max_wait_ms": float("nan")},
        ):
            with self.assertRaises(ValueError):
                MotionStill(self.camera, self.consume, **arguments)
        self.camera.endpoint.serial = ""
        with self.assertRaises(ValueError):
            MotionStill(self.camera, self.consume)


if __name__ == "__main__":
    unittest.main()
