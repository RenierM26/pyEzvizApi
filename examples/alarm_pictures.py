"""Receive one camera's original motion pictures behind a local TLS proxy.

See docs/selfhosted.md for routing, certificate and access requirements. Set
CAMERA_SERIAL, CAMERA_VERIFICATION_CODE and CAMERA_IMAGE_PASSWORD privately.
No routes are changed and no pictures are saved.
"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable
from ipaddress import IPv4Address, IPv4Network
import logging
import os
from zoneinfo import ZoneInfo

from pyezvizapi.selfhosted import (
    AlarmPicture,
    AlarmPictureListener,
    DeviceCapability,
    DeviceCategory,
    DevicePolicy,
    SelfHostedServer,
)


def consume(picture: AlarmPicture) -> None:
    """Replace this with a bounded, trusted consumer. Runs in a worker thread."""
    print(
        f"Confirmed motion: {picture.width} x {picture.height}, {len(picture.jpeg)} JPEG bytes",
        flush=True,
    )


def camera_server(
    host: str, hostname: str, zone: ZoneInfo, on_picture: Callable[[AlarmPicture], None]
) -> SelfHostedServer:
    """Bind LBS/DAS to a specific private IPv4 address; leave HTTP on loopback."""
    address = IPv4Address(host)
    networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    if not address.is_loopback and not any(address in IPv4Network(n) for n in networks):
        raise ValueError("Expected a private IPv4 address")
    serial = os.environ["CAMERA_SERIAL"]
    code = os.environ["CAMERA_VERIFICATION_CODE"]
    password = os.environ["CAMERA_IMAGE_PASSWORD"]
    if not code.strip() or not password:
        raise ValueError("Both camera credentials are required")
    policy = DevicePolicy(DeviceCategory.CAMERA, {DeviceCapability.RECEIVE_ALARM_PICTURES})
    return SelfHostedServer(
        {serial: code},
        host=host,
        das_address=host,
        profiles={serial: policy},
        image_passwords={serial: password},
        alarm_pictures=AlarmPictureListener(
            hostname=hostname, timezone=zone, on_picture=on_picture
        ),
    )


async def serve(host: str, hostname: str, zone: ZoneInfo) -> None:
    """Keep at most one picture in progress and one waiting; discard further arrivals."""
    pending: asyncio.Queue[AlarmPicture] = asyncio.Queue(maxsize=1)

    def on_picture(picture: AlarmPicture) -> None:
        # Synchronous on the DAS loop. Never wait for the consumer here.
        if not pending.full():
            pending.put_nowait(picture)

    server = camera_server(host, hostname, zone, on_picture)
    await server.start()
    try:
        while True:
            picture = await pending.get()
            try:
                await asyncio.to_thread(consume, picture)
            except Exception:
                # A consumer error can include the image, identifiers or credentials.
                logging.warning("Picture consumer failed")
            finally:
                pending.task_done()
                del picture
    finally:
        await server.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Private IPv4 address for LBS and DAS")
    parser.add_argument("--hostname", required=True, help="Dedicated HTTPS upload hostname")
    parser.add_argument(
        "--timezone", required=True, help="Camera timezone, e.g. Africa/Johannesburg"
    )
    args = parser.parse_args()
    try:
        asyncio.run(serve(args.host, args.hostname, ZoneInfo(args.timezone)))
    except (KeyError, ValueError):
        parser.error(
            "Check the private IPv4 address, upload hostname, timezone and camera environment"
        )
    except OSError:
        parser.exit(1, "Cannot start listeners; check the local address and ports.\n")
    except KeyboardInterrupt:
        # Ctrl+C is a normal exit; serve() stops the listeners in its finally block.
        return


if __name__ == "__main__":
    # Server diagnostics can contain device identifiers.
    logging.getLogger("pyezvizapi.selfhosted.server").setLevel(logging.ERROR)
    main()
