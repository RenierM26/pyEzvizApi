"""One-shot, metadata-only listener for investigating LAN alarm uploads."""

import argparse
from collections.abc import Sequence
import json
import sys

from pyezvizapi.streaming.local.alarm_receiver import LanAlarmReceiver, validate_capture_timeout


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1", help="local unicast IPv4 address")
    parser.add_argument("--port", type=int, default=0, help="local TCP port (0: OS chooses)")
    parser.add_argument("--peer", help="expected camera IPv4 address (required for LAN binds)")
    parser.add_argument("--timeout", type=float, default=30, help="total seconds to wait, max 300")
    parser.add_argument("--max-bytes", type=int, default=65536, help="capture limit, max 1048576")
    args = parser.parse_args(argv)
    try:
        validate_capture_timeout(args.timeout)
        with LanAlarmReceiver(
            bind_host=args.bind, port=args.port, expected_peer=args.peer, max_bytes=args.max_bytes
        ) as receiver:
            host, port = receiver.address
            print(f"Listening on TCP {host}:{port}", file=sys.stderr, flush=True)
            capture = receiver.receive(timeout=args.timeout)
    except TimeoutError:
        print("No matching TCP connection before timeout.", file=sys.stderr)
        return 1
    except (ValueError, OSError) as exc:
        parser.exit(2, f"{parser.prog}: {exc}\n")
    print(
        json.dumps({"peer": capture.peer, "bytes": len(capture.payload), "end": capture.end_reason})
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
