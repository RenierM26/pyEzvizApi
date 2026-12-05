"""Metadata-only alarm receiver CLI."""

import json
import socket
import subprocess
import sys

import pytest

from pyezvizapi.cli.alarm_receiver import main


def test_loopback_cli() -> None:
    cmd = [sys.executable, "-I", "-m", "pyezvizapi.cli.alarm_receiver", "--timeout", "5"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        assert proc.stderr is not None
        address = proc.stderr.readline().strip().removeprefix("Listening on TCP ")
        ip, port = address.rsplit(":", 1)
        with socket.create_connection((ip, int(port)), timeout=2) as sock:
            sock.sendall(b"private content")
        out, err = proc.communicate(timeout=8)
    assert proc.returncode == 0 and err == ""
    assert json.loads(out) == {"bytes": 15, "end": "eof", "peer": "127.0.0.1"}


def test_no_connection_exit(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--timeout", "0.03"]) == 1
    out, err = capsys.readouterr()
    assert out == "" and "No matching TCP connection" in err


def test_reject_wildcard() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--bind", "0.0.0.0"])
    assert exc.value.code == 2


def test_invalid_timeout_never_listens(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(socket, "create_server", lambda *a, **kw: pytest.fail("unexpected bind"))
    with pytest.raises(SystemExit) as exc:
        main(["--timeout", "nan"])
    assert exc.value.code == 2
    out, err = capsys.readouterr()
    assert out == "" and "timeout must be positive" in err
