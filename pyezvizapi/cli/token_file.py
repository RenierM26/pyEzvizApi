"""Saved CLI account state: a missing file starts a login; an unreadable file does not."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pyezvizapi.exceptions import PyEzvizError


def load_token_file(path: str | None) -> dict[str, Any] | None:
    """Read an existing credential snapshot without treating corruption as a new account."""
    if path is None:
        return None
    if not path:
        raise PyEzvizError("--token-file requires a nonempty path")
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as error:
        raise PyEzvizError(f"Cannot read token file: {path}") from error
    if not isinstance(value, dict) or not value:
        raise PyEzvizError(f"Expected a nonempty JSON object in token file: {path}")
    return value
