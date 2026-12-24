"""Synthetic alarm delivery. No real camera, notification transport or credentials."""

# ruff: noqa: SLF001

from __future__ import annotations

import asyncio
from dataclasses import replace
import json
import os
import sys
import threading

import pytest

from pyezvizapi.selfhosted import NativeMotionClip
from pyezvizapi.selfhosted.alerts import Alarm, AlarmOutbox

from . import _native_peer as wire, test_native_motion as auto
from ._camera import _send
from ._peer import SERIAL
from .test_camera_events import ALARM, EVENT, HINT, REF, REPORT, REQUEST
from .test_h80x_person_events import PERSON_UPLOAD
from .test_native_motion import contexts as contexts, media_support as media_support, movie as movie  # noqa: PLC0414
from .test_native_motion_example import example, settings as settings  # noqa: PLC0414

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX outbox")


async def accepted(alarm: Alarm) -> bool:
    return True


async def wait_for(box, count):
    async with asyncio.timeout(5):
        while box.counts().get("acknowledged", 0) < count:
            await asyncio.sleep(0.005)


def test_slow_sink_does_not_block_admission_or_distinct_reports(tmp_path):
    seen: list[Alarm] = []

    async def run():
        ready = asyncio.Event()

        async def deliver(alarm):
            await ready.wait()
            seen.append(alarm)
            return True

        async with AlarmOutbox(tmp_path, SERIAL, deliver) as box:
            box.on_event(HINT)
            box.on_event(replace(HINT, source="picture_request", event_type="person"))
            box.on_event(replace(EVENT, source="channel99"))
            box.on_event(replace(EVENT, serial="other"))
            for i in range(48):
                item = replace(EVENT, alarm_ref=f"synthetic-{i}")
                box.on_event(item)
                box.on_event(item)
            await box.flush()
            assert not seen and box.counts() == dict(
                upload_request=1,
                picture_request=1,
                unsupported=1,
                not_admitted=1,
                committed=48,
                duplicate=48,
            )
            ready.set()
            await wait_for(box, 48)

    asyncio.run(run())
    assert len(seen) == len({a.key for a in seen}) == 48
    assert all(a.timestamp == EVENT.timestamp and a.event_type == "motion" for a in seen)


@pytest.mark.parametrize("failure", ["exception", "no_ack", "timeout", "cancelled", "self_cancel"])
def test_retry_does_not_starve_newer_alarms(tmp_path, failure, caplog):
    seen: list[Alarm] = []

    async def deliver(alarm):
        seen.append(alarm)
        if len(seen) == 1:
            if failure == "exception":
                raise OSError("private failure")
            if failure == "cancelled":
                raise asyncio.CancelledError
            if failure == "self_cancel":
                task = asyncio.current_task()
                assert task is not None
                task.cancel()
                await asyncio.sleep(0)
            if failure == "timeout":
                await asyncio.Event().wait()
            return 1
        return True

    async def run():
        async with AlarmOutbox(tmp_path, SERIAL, deliver, retry_seconds=0.1, timeout=0.05) as box:
            box.on_event(EVENT)
            box.on_event(replace(EVENT, event_type="person"))
            await wait_for(box, 2)
            assert box.counts() == dict(committed=2, acknowledged=2, unconfirmed=1)
            assert len(seen) == 3 and seen[0] == seen[2] and seen[1].event_type == "person"
            assert seen[0].key != seen[1].key

    asyncio.run(run())
    assert "private failure" not in caplog.text and SERIAL not in caplog.text


def test_lost_ack_restart_and_replay(tmp_path):
    calls: list[Alarm] = []

    async def run():
        entered = asyncio.Event()

        async def sink(alarm):
            calls.append(alarm)
            if len(calls) == 1:
                entered.set()
                await asyncio.Event().wait()
            return True

        async with AlarmOutbox(tmp_path, SERIAL, sink) as box:
            box.on_event(EVENT)
            await asyncio.wait_for(entered.wait(), 3)
        async with AlarmOutbox(tmp_path, SERIAL, sink) as box:
            await wait_for(box, 1)
            box.on_event(EVENT)
            await box.flush()
            assert box.counts() == dict(acknowledged=1, duplicate=1)
        async with AlarmOutbox(tmp_path, SERIAL, sink) as box:
            box.on_event(EVENT)
        assert box.counts() == dict(duplicate=1)
        with pytest.raises(ValueError, match="another camera"):
            async with AlarmOutbox(tmp_path, "other", sink):
                pytest.fail("cross-camera replay")

    asyncio.run(run())
    assert len(calls) == 2 and calls[0] == calls[1]
    assert calls[0].key not in repr(calls)
    for f in tmp_path.iterdir():
        assert not f.stat().st_mode & 0o077 and SERIAL.encode() not in f.read_bytes()


def test_cancelled_close_releases_lock_for_replay(tmp_path, monkeypatch):
    async def run():
        box = AlarmOutbox(tmp_path, SERIAL, accepted)
        queued = asyncio.Event()
        release = threading.Event()
        submit = box._submit

        def observe(fn, *args):
            if fn == box._stack.close:
                # Keep the single SQLite worker busy until cancellation arrives.
                submit(release.wait, 5)
                queued.set()
            return submit(fn, *args)

        monkeypatch.setattr(box, "_submit", observe)

        async def record():
            async with box:
                box.on_event(EVENT)

        task = asyncio.create_task(record())
        try:
            await asyncio.wait_for(queued.wait(), 5)
            task.cancel()
            await asyncio.sleep(0)  # Deliver cancellation before releasing the worker.
        finally:
            release.set()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert box.counts() == {"committed": 1}
        async with AlarmOutbox(tmp_path, SERIAL, accepted) as reopened:
            await wait_for(reopened, 1)
            assert reopened.counts() == {"acknowledged": 1}

    asyncio.run(run())


def test_bounded_backlog_and_drain_without_ack(tmp_path):
    async def blocked(alarm):
        await asyncio.Event().wait()
        return False

    async def run():
        async with AlarmOutbox(tmp_path, SERIAL, blocked, capacity=1) as box:
            box.on_event(EVENT)
            box.on_event(replace(EVENT, channel=2))
            await box.flush()
            box.on_event(replace(EVENT, channel=2))
        assert box.counts() == dict(queue_full=1, store_full=1, committed=1)
        async with AlarmOutbox(tmp_path, SERIAL, accepted, capacity=1) as other:
            await wait_for(other, 1)
            other.on_event(replace(EVENT, channel=2))
            await wait_for(other, 2)
            other.on_event(EVENT)  # First acknowledgement is outside the retention limit.
            await wait_for(other, 3)
        with pytest.raises(RuntimeError):
            async with box:
                pytest.fail("reopened")

    asyncio.run(asyncio.wait_for(run(), 10))


@pytest.mark.parametrize("state", ["active", "unsafe", "link", "foreign", "hardlink"])
def test_private_exclusive_storage(tmp_path, state):
    async def run():
        if state == "active":
            async with (
                AlarmOutbox(tmp_path, SERIAL, accepted),
                AlarmOutbox(tmp_path, SERIAL, accepted),
            ):
                pytest.fail("second writer")
        path = tmp_path / "alerts.sqlite3"
        if state == "unsafe":
            tmp_path.chmod(0o755)
        elif state == "link":
            path.symlink_to("absent")
        else:
            foreign = tmp_path / "other"
            foreign.write_bytes(b"private")
            if state == "hardlink":
                path.hardlink_to(foreign)
        async with AlarmOutbox(tmp_path, SERIAL, accepted):
            pytest.fail("unsafe directory accepted")

    with pytest.raises(OSError):
        asyncio.run(run())


@pytest.mark.parametrize(
    "opts",
    [dict(capacity=True), dict(capacity=0), dict(timeout=float("nan")), dict(retry_seconds=0)],
)
def test_invalid_limits(tmp_path, opts):
    with pytest.raises(ValueError):
        AlarmOutbox(tmp_path, SERIAL, accepted, **opts)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")
def test_alarm_and_coverage_are_independent_of_verified_file(tmp_path, contexts, movie, caplog):
    client, tls = contexts
    alerts = tmp_path / "alerts"
    clips = tmp_path / "clips"
    for folder in (alerts, clips):
        folder.mkdir(mode=0o700)
    output: list[NativeMotionClip] = []
    warnings: list[str] = []
    errors: list[str] = []

    def warn(reason):
        warnings.append(reason)
        raise RuntimeError("private callback detail")

    async def run():
        cfg = auto.config(
            clips,
            trigger="native_request",
            finish_policy="on_idle",
            idle_seconds=0.5,
            on_coverage_warning=warn,
            on_clip=output.append,
            on_error=errors.append,
        )
        async with (
            AlarmOutbox(alerts, SERIAL, accepted) as box,
            auto.running(tls, cfg, on_event=box.on_event) as (s, p),
        ):
            await _send(p, REQUEST, 30, json.dumps(PERSON_UPLOAD), 1)
            await _send(p, REPORT, 31, json.dumps(ALARM), 1)
            await _send(p, REPORT, 32, json.dumps(ALARM), 1)
            reply, k = await wire.offer(s, p)
            for i, b in enumerate(movie):
                if i == 1:
                    for size in (1, auto.native.MAX_FORM_BYTES + 1048577):
                        header = wire.http(b"").replace(b"Length: 0", f"Length: {size}".encode())
                        assert (await wire.post(s, client, header)).startswith(b"HTTP/1.1 400 ")
                    await _send(
                        p,
                        REPORT,
                        33,
                        json.dumps(dict(ALARM, alarmId=REF.replace("093001", "093002"))),
                        1,
                    )
                meta = wire.metadata(s._window, k + i, b)
                body = wire.form(reply["uploadVideoUrlInfos"][i]["fields"]["ticket"], meta, b)
                assert (await wire.post(s, client, wire.http(body))).startswith(b"HTTP/1.1 200 ")
                if i == 1:
                    await wire.send(
                        p, auto.native.REPORT, wire.report(meta, checksum="wrong"), sequence=98
                    )
                    await wire.barrier(p)
                    assert warnings == ["too_short", "too_large", "confirmation"] and not output
                await wire.send(p, auto.native.REPORT, wire.report(meta), sequence=i + 2)
                await wire.barrier(p)
            await wait_for(box, 2)
            await asyncio.wait_for(auto.drained(s), 10)
            assert box.counts() == dict(upload_request=1, committed=2, acknowledged=2)
            assert s.native_http_size_counts() == dict(too_large=1, too_short=1)
            assert not errors and len(output) == 1 and output[0].info.video_points == 40

    asyncio.run(run())
    assert "private callback detail" not in caplog.text


def test_example_reports_uncertain_coverage(settings, media_support, capsys):
    config = example._motion(example.read_config(settings), None, prefix="Camera 1: ")
    for _ in range(3):
        config.on_coverage_warning("too_large")
    text = capsys.readouterr().err
    assert text.count("coverage uncertain") == 2 and "Camera 1:" in text and SERIAL not in text


def test_storage_failures_are_reported_and_later_items_still_work(tmp_path, monkeypatch, caplog):
    insert = AlarmOutbox._insert
    finish = AlarmOutbox._finish
    seen: list[str] = []

    def fail(*args):
        raise OSError("private storage detail")

    def flaky_finish(box, key, ack):
        if len(seen) == 1:
            fail()
        finish(box, key, ack)

    async def deliver(alarm):
        seen.append(alarm.key)
        return True

    async def run():
        async with AlarmOutbox(tmp_path, SERIAL, deliver, retry_seconds=0.01) as box:
            monkeypatch.setattr(AlarmOutbox, "_insert", fail)
            box.on_event(EVENT)
            await box.flush()
            assert box.counts() == {"write_failed": 1} and not seen
            monkeypatch.setattr(AlarmOutbox, "_insert", insert)
            monkeypatch.setattr(AlarmOutbox, "_finish", flaky_finish)
            box.on_event(EVENT)
            await wait_for(box, 1)
            assert len(seen) == 2 and seen[0] == seen[1]
            assert box.counts() == dict(
                write_failed=1, committed=1, storage_failure=1, acknowledged=1
            )

    asyncio.run(run())
    assert "private storage detail" not in caplog.text and SERIAL not in caplog.text
