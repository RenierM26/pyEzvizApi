"""Diagnose mainland password-login inputs and public prerequisites without logging in."""

from __future__ import annotations

import argparse
from getpass import GetPassWarning, getpass
import json
import re
import sys
import warnings

from pyezvizapi.cloud.identity import mainland_account_input
from pyezvizapi.cloud.mainland_preflight import check_key, check_rollout


def _kind(value: str) -> str:
    if re.fullmatch(r"\+86[0-9]+", value):
        return "phone_plus86"
    if re.fullmatch(r"[0-9]+", value):
        return "digits_only"
    if "@" in value:
        return "email_like"
    return "other"


def _compare(first: str, second: str) -> dict[str, object]:
    a, b = mainland_account_input(first), mainland_account_input(second)
    if not a or not b:
        return {"status": "empty_account"}
    return {
        "status": "compared_locally",
        "identical_as_entered": first == second,
        "identical_after_android_trim": a == b,
        "v3_trim_changed": a != first,
        "v4_trim_changed": b != second,
        "v3_kind": _kind(a),
        "v4_kind": _kind(b),
    }


def main(argv: list[str] | None = None) -> int:
    """Select exactly one diagnostic so the online mode never accepts an identifier."""
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument(
        "--compare-inputs", action="store_true", help="compare two hidden entries offline"
    )
    modes.add_argument("--check-key", action="store_true", help="GET the public key only; no login")
    modes.add_argument(
        "--check-rollout",
        action="store_true",
        help="check the public v4 account-form rollout only; no login",
    )
    args = parser.parse_args(argv)
    if args.check_key:
        report = check_key()
    elif args.check_rollout:
        report = check_rollout()
    elif not sys.stdin.isatty():
        report = {"status": "private_terminal_required"}
    else:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", GetPassWarning)
                report = _compare(
                    getpass("Account spelling used for successful v3 (not password): "),
                    getpass("Account spelling used for failed v4 (not password): "),
                )
        except (EOFError, GetPassWarning, OSError, KeyboardInterrupt):
            report = {"status": "hidden_input_unavailable"}
    print(json.dumps(report))
    return (
        0 if report["status"] in ("compared_locally", "rsa_key_received", "rollout_checked") else 1
    )


if __name__ == "__main__":
    raise SystemExit(main())
