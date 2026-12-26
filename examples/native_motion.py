"""Run the opt-in Linux native recorder, optionally with confirmed alarm pictures.

See docs/native-motion.md before use. No network configuration is performed.
"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable
from functools import partial
import logging
import os
from pathlib import Path
import signal
import ssl
import stat
import sys
import tomllib
from typing import Any
from urllib.parse import urlsplit

from pyezvizapi.devices.camera_events import CameraEventType
from pyezvizapi.selfhosted import (
    AlarmPicture,
    AlarmPictureListener,
    DeviceCapability,
    DeviceCategory,
    DevicePolicy,
    NativeCameraConfig,
    NativeMotionClip,
    NativeMotionConfig,
    NativeRecordingHub,
    NativeRecordingServer,
)
from pyezvizapi.streaming.native_recording import DEFAULT_MAX_PART_BYTES, DEFAULT_MAX_SET_BYTES


def _private(info: os.stat_result) -> None:
    if not (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and info.st_nlink == 1
        and not info.st_mode & 0o077
    ):
        raise PermissionError("Expected a private file")


def _settings(data: dict[str, Any], required: set[str], optional: set[str]) -> None:
    if (
        not isinstance(data, dict)
        or not required <= data.keys() <= required | optional
        or not all(isinstance(data[k], str) and data[k] for k in required)
    ):
        raise ValueError("Expected explicit recorder settings")


def read_config(path: Path) -> dict[str, Any]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        _private(info)
        if info.st_size > 16384:
            raise ValueError("Configuration too large")
        data = tomllib.load(stream)
    shared = {"listen_address", "upload_origin", "certificate", "private_key"}
    identity = {"serial", "verification_code", "media_key", "camera_address", "directory"}
    tuning = {
        "keep",
        "trigger",
        "finish_policy",
        "segment_parts",
        "save_before_gap",
        "idle_seconds",
        "match_seconds",
        "event_types",
        "max_set_bytes",
        "max_part_bytes",
    }
    if "cameras" in data:
        _settings(data, shared, {"cameras", "max_conversions", "pictures"})
        cameras = data["cameras"]
        if not isinstance(cameras, list) or not cameras:
            raise ValueError("Expected one or more camera tables")
        for camera in cameras:
            _settings(
                camera,
                identity,
                tuning | {"image_password", "c1c_ecdh", "enable_all_day_on_connect"},
            )
            if type(camera.get("enable_all_day_on_connect", False)) is not bool:
                raise ValueError("Expected a boolean enable_all_day_on_connect")
    else:
        _settings(data, shared | identity, tuning | {"pictures"})
    _private(Path(data["private_key"]).lstat())
    return data


def completed(clip: NativeMotionClip, *, prefix: str = "") -> None:
    # Do not print paths or device identifiers. This event runs on the server loop.
    print(
        f"{prefix}Verified MP4 ({clip.end_reason}): {clip.info.parts} parts, {clip.info.mp4_bytes} bytes",
        flush=True,
    )


def completed_picture(picture: AlarmPicture) -> None:
    # Runs on the DAS loop: only report counts here; never block on a consumer.
    print(
        f"Confirmed {picture.event.event_type} JPEG: "
        f"{picture.width} x {picture.height}, {len(picture.jpeg)} bytes",
        flush=True,
    )


def _event_types(settings: dict[str, Any]) -> frozenset[CameraEventType]:
    """Read one table independently; the SDK validates supported event names."""
    values = settings.get("event_types", ["motion"])
    if not isinstance(values, list) or any(type(kind) is not str for kind in values):
        raise ValueError("Expected an event_types array of strings")
    return frozenset(values)


def picture_options(
    data: dict[str, Any], tls: ssl.SSLContext
) -> tuple[AlarmPictureListener | None, str | None]:
    """Parse the explicit optional picture configuration, without binding or saving."""
    if "pictures" not in data:
        return None, None
    raw = data["pictures"]
    required = {"hostname"} if "cameras" in data else {"hostname", "image_password"}
    _settings(raw, required, {"port", "event_types"})
    port = raw.get("port", 443)
    if type(port) is not int:
        raise ValueError("Expected an integer picture port")
    return (
        AlarmPictureListener(
            hostname=raw["hostname"],
            host=data["listen_address"],
            port=port,
            ssl_context=tls,
            event_types=_event_types(raw),
            on_picture=completed_picture,
        ),
        raw.get("image_password"),
    )


def _tls(data: dict[str, Any]) -> ssl.SSLContext:
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(data["certificate"], data["private_key"], password=b"")
    return tls


def _motion(
    data: dict[str, Any],
    error: Callable[[str], None],
    *,
    retain_media: bool = False,
    prefix: str = "",
) -> NativeMotionConfig:
    warnings: dict[str, int] = {}

    def uncertain(reason: str) -> None:
        count = warnings[reason] = warnings.get(reason, 0) + 1
        if not count & (count - 1):
            print(
                f"{prefix}Recording coverage uncertain: {reason} ({count} refusals).",
                file=sys.stderr,
                flush=True,
            )

    motion = NativeMotionConfig(
        directory=Path(data["directory"]),
        media_key=data["media_key"],
        keep=data.get("keep", 20),
        retain_media=retain_media,
        trigger=data.get("trigger", "motion"),
        event_types=_event_types(data),
        idle_seconds=data.get("idle_seconds", 10),
        finish_policy=data.get("finish_policy", "on_idle"),
        segment_parts=data.get("segment_parts"),
        save_before_gap=data.get("save_before_gap", False),
        match_seconds=data.get("match_seconds", 30),
        on_clip=completed if not prefix else partial(completed, prefix=prefix),
        on_error=error,
        on_coverage_warning=uncertain,
    )
    motion.check_environment()
    return motion


def make_server(
    data: dict[str, Any],
    *,
    enable: bool,
    connected: Callable[[str, bool], None],
    error: Callable[[str], None],
    retain_media: bool = False,
) -> NativeRecordingServer:
    tls = _tls(data)
    pictures, image_password = picture_options(data, tls)
    grants = {DeviceCapability.RECEIVE_NATIVE_RECORDINGS}
    if pictures is not None:
        grants.add(DeviceCapability.RECEIVE_ALARM_PICTURES)
    if enable:
        grants.add(DeviceCapability.SET_CLOUD_RECORDING_ALL_DAY)
    motion = _motion(data, error, retain_media=retain_media)
    return NativeRecordingServer(
        data["serial"],
        data["verification_code"],
        host=data["listen_address"],
        peer_address=data["camera_address"],
        upload_origin=data["upload_origin"],
        http_port=urlsplit(data["upload_origin"]).port or 443,
        ssl_context=tls,
        policy=DevicePolicy(DeviceCategory.CAMERA, grants),
        c1c_ecdh=True,
        on_connection=connected,
        motion=motion,
        max_set_bytes=data.get("max_set_bytes", DEFAULT_MAX_SET_BYTES),
        max_part_bytes=data.get("max_part_bytes", DEFAULT_MAX_PART_BYTES),
        alarm_pictures=pictures,
        image_password=image_password,
    )


def make_hub(data: dict[str, Any], *, error: Callable[[int, str], None]) -> NativeRecordingHub:
    """One direct listener per service. Only explicitly selected cameras get enables."""
    tls = _tls(data)
    pictures, _ = picture_options(data, tls)
    cameras = []
    selected: dict[str, int] = {}
    last: dict[str, str | None] = {}

    def updated(serial: str) -> None:
        if serial not in selected:
            return
        status = hub.recording_enable_status(serial)
        if last.get(serial) != status:
            last[serial] = status
            if status is not None:
                print(f"Camera {selected[serial]}: all-day enable {status}.", flush=True)

    for index, row in enumerate(data["cameras"], 1):
        grants = {DeviceCapability.RECEIVE_NATIVE_RECORDINGS}
        if "image_password" in row:
            grants.add(DeviceCapability.RECEIVE_ALARM_PICTURES)
        enable = row.get("enable_all_day_on_connect", False)
        if enable is True:
            grants.add(DeviceCapability.SET_CLOUD_RECORDING_ALL_DAY)
            selected[row["serial"]] = index
            print(
                f"Camera {index}: configured to REPLACE the channel-1 schedule on every login.",
                flush=True,
            )
        cameras.append(
            NativeCameraConfig(
                subserial=row["serial"],
                verification_code=row["verification_code"],
                peer_address=row["camera_address"],
                c1c_ecdh=row.get("c1c_ecdh", True),
                enable_all_day_on_connect=enable,
                motion=_motion(row, partial(error, index), prefix=f"Camera {index}: "),
                policy=DevicePolicy(DeviceCategory.CAMERA, grants),
                image_password=row.get("image_password"),
                max_set_bytes=row.get("max_set_bytes", DEFAULT_MAX_SET_BYTES),
                max_part_bytes=row.get("max_part_bytes", DEFAULT_MAX_PART_BYTES),
            )
        )
    hub = NativeRecordingHub(
        cameras,
        on_update=updated if selected else None,
        host=data["listen_address"],
        upload_origin=data["upload_origin"],
        http_port=urlsplit(data["upload_origin"]).port or 443,
        ssl_context=tls,
        alarm_pictures=pictures,
        max_conversions=data.get("max_conversions", 1),
    )
    return hub


async def serve(
    data: dict[str, Any], *, enable: bool, check: bool, retain_media: bool = False
) -> None:
    ready, stop = asyncio.Event(), asyncio.Event()
    failed = False

    def connected(_serial: str, active: bool) -> None:
        ready.set() if active else ready.clear()

    def error(reason: str) -> None:
        nonlocal failed
        if reason == "stopped":
            failed = True
            stop.set()

    server: NativeRecordingHub | NativeRecordingServer
    if "cameras" in data:
        if enable or retain_media:
            raise ValueError(
                "Hub is receive-only by default; single-camera flags are not supported"
            )
        halted: set[int] = set()

        def camera_error(index: int, reason: str) -> None:
            if reason == "stopped":
                print(f"Camera {index}: recording halted; check private storage.", file=sys.stderr)
                halted.add(index)
                if len(halted) == len(data["cameras"]):
                    error(reason)

        server = make_hub(data, error=camera_error)
    else:
        server = make_server(
            data, enable=enable, connected=connected, error=error, retain_media=retain_media
        )
    if check:
        print("Private settings and TLS configuration parsed; no listeners or commands.")
        return
    if retain_media:
        print(
            "Diagnostic retention enabled for one raw set. Remove it privately after use.",
            flush=True,
        )
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, stop.set)
    try:
        await server.start()
        if enable and isinstance(server, NativeRecordingServer):
            async with asyncio.timeout(60):
                while not ready.is_set() and not stop.is_set():
                    try:
                        await asyncio.wait_for(ready.wait(), timeout=1)
                    except TimeoutError:
                        continue
            if not stop.is_set():
                # Once per invocation, never on a motion indication or reconnect.
                await server.set_cloud_recording_all_day(data["serial"], True, timeout=10)
                print("Enable acknowledged, not independently confirmed.", flush=True)
        await stop.wait()
        if failed:
            raise RuntimeError("Recorder stopped")
    finally:
        loop.remove_signal_handler(signal.SIGTERM)
        await server.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("config", type=Path, help="Owner-only TOML file; keep it outside Git")
    parser.add_argument(
        "--retain-media",
        action="store_true",
        help="Single camera only: keep one raw set even on conversion failure",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check", action="store_true", help="Parse settings and TLS without starting"
    )
    mode.add_argument(
        "--enable-all-day-once",
        action="store_true",
        help="Single camera only: REPLACE the channel-1 recording schedule on first connection",
    )
    args = parser.parse_args()
    # The underlying protocol logger may contain peer addresses or device identifiers.
    logging.getLogger("pyezvizapi.selfhosted.server").disabled = True
    try:
        asyncio.run(
            serve(
                read_config(args.config),
                enable=args.enable_all_day_once,
                check=args.check,
                retain_media=args.retain_media,
            )
        )
    except KeyboardInterrupt:
        return 0
    except Exception:
        print(
            "Recorder failed. Check private settings, dependencies, storage and device state.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
