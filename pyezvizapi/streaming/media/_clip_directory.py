"""Private, locked, single-writer clip namespaces shared by local MP4 recorders."""

from __future__ import annotations

import os
from pathlib import Path
import re
import secrets
import stat
from typing import Self


def _private(info: os.stat_result) -> bool:
    return info.st_uid == os.geteuid() and not info.st_mode & 0o077


class ClipDirectory:
    """Pin the private directory, not a user-derived path, for all mutations."""

    marker = "ezviz"
    date_pattern = ""

    def __init__(self, directory: Path, keep: int) -> None:
        self.directory = directory
        self.keep = keep

    def __enter__(self) -> Self:
        if os.name != "posix" or not self.directory.is_absolute():
            raise ValueError("Expected an absolute path to a private POSIX directory")
        import fcntl  # noqa: PLC0415 - optional POSIX worker, not required for SDK imports

        self._fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            self._check()
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._prefix = self._namespace()
        except BaseException:
            os.close(self._fd)
            raise
        return self

    def __exit__(self, *exc: object) -> None:
        os.close(self._fd)

    def _check(self) -> None:
        info = os.fstat(self._fd)
        if not _private(info) or not os.path.samestat(info, self.directory.lstat()):
            raise PermissionError("Expected the same owner-only directory")

    def _namespace(self) -> str:
        # An empty marker with a random name persists the retention scope across restarts.
        markers = [
            n
            for n in os.listdir(self._fd)
            if re.fullmatch(r"\." + self.marker + r"-[0-9a-f]{32}", n)
        ]
        if not markers:
            name = "." + self.marker + "-" + secrets.token_hex(16)
            os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self._fd))
        else:
            if len(markers) != 1:
                raise ValueError("Ambiguous motion clip directory")
            name = markers[0]
            info = os.stat(name, dir_fd=self._fd, follow_symlinks=False)
            if not self._managed(info) or info.st_size:
                raise PermissionError("Invalid motion clip marker")
        return name[1:] + "-"

    @staticmethod
    def _managed(info: os.stat_result) -> bool:
        return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and _private(info)

    def _clips(self) -> list[tuple[int, str, os.stat_result]]:
        # A sequence survives restarts, coarse file timestamps and clock changes.
        pattern = re.compile(
            self._prefix + r"([0-9a-f]{16})-" + self.date_pattern + r"[0-9a-f]{32}\.mp4"
        )
        clips = []
        for name in os.listdir(self._fd):
            if match := pattern.fullmatch(name):
                info = os.stat(name, dir_fd=self._fd, follow_symlinks=False)
                if self._managed(info):
                    clips.append((int(match[1], 16), name, info))
        return sorted(clips, reverse=True)

    def _prune(self, older: list[tuple[int, str, os.stat_result]]) -> None:
        for _, name, info in older[self.keep - 1 :]:
            current = os.stat(name, dir_fd=self._fd, follow_symlinks=False)
            if self._managed(current) and os.path.samestat(info, current):
                os.unlink(name, dir_fd=self._fd)

    def _next(self, stamp: str = "") -> tuple[str, list[tuple[int, str, os.stat_result]]]:
        self._check()
        older = self._clips()
        sequence = older[0][0] + 1 if older else 1
        if sequence >= 1 << 64:
            raise OverflowError("Motion clip sequence exhausted")
        name = f"{self._prefix}{sequence:016x}-{stamp}{secrets.token_hex(16)}.mp4"
        return name, older
