"""Example config-entry worker for an existing, independently enrolled self-hosted camera.

Not loaded automatically. See docs/motion-clips.md for the consumer contract.
"""

from __future__ import annotations

from threading import Thread
from typing import TYPE_CHECKING

from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import callback

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from av.container import InputContainer
    from homeassistant.core import Event, HomeAssistant

    from pyezvizapi.streaming.motion import MotionClip, MotionRecorder


class MotionClipWorker:
    """One entry-owned reader. Supply a trusted source factory with finite timeouts."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry_id: str,
        recorder: MotionRecorder,
        open_source: Callable[[], InputContainer],
    ) -> None:
        self._hass = hass
        self._entry_id = entry_id
        self._recorder = recorder
        self._open = open_source
        self._thread = Thread(target=self._run, name="ezviz-motion")
        self._unsub: Callable[[], None] | None = None
        self._closing = False

    @callback
    def async_start(self) -> None:
        """Start once on the HA loop, before starting the self-hosted server."""
        if self._closing or self._unsub:
            raise RuntimeError("Start a fresh worker")
        self._unsub = self._hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, self.async_stop)
        try:
            self._thread.start()
        except BaseException:
            self._unsub()
            self._unsub = None
            raise

    def _run(self) -> None:
        try:
            with self._open() as source:
                (video,) = source.streams.video
                self._recorder.record(source, video, self._saved)
        except Exception:
            # Source errors can include credentials. Never forward exception details.
            self._hass.loop.call_soon_threadsafe(self._notify, "error", {})
        else:
            self._hass.loop.call_soon_threadsafe(self._notify, "ended", {})
        finally:
            self._recorder.stop()

    def _saved(self, clip: MotionClip) -> None:
        self._hass.loop.call_soon_threadsafe(
            self._notify,
            "saved",
            {
                "pre_roll": clip.pre_roll,
                "post_roll": clip.post_roll,
                "triggers": clip.triggers,
                "capped": clip.capped,
            },
        )

    @callback
    def _notify(self, status: str, details: Mapping[str, object]) -> None:
        if not self._closing:
            self._hass.bus.async_fire(
                "ezviz_motion_clip",
                {
                    "entry_id": self._entry_id,
                    "status": status,
                    **details,
                },
            )

    async def async_stop(self, event: Event | None = None) -> None:
        """Call on unload too. Do not close a PyAV source from another thread."""
        self._closing = True
        if self._unsub is not None:
            if event is None:
                self._unsub()
            self._unsub = None
        self._recorder.stop()
        if self._thread.is_alive():
            await self._hass.async_add_executor_job(self._thread.join, 15)
            if self._thread.is_alive():
                raise TimeoutError("Motion worker still owns its source")
