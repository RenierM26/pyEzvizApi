"""Offline configuration, no listener or control operation against a real camera."""

from __future__ import annotations

import asyncio
from importlib import import_module
import json
import sys
from typing import Any

import pytest

from pyezvizapi.selfhosted import DeviceCapability as Cap
from tests.streaming._talk_tls import contexts as contexts  # noqa: PLC0414
from tests.streaming.test_native_recording import media_support as media_support  # noqa: PLC0414

from ._native_peer import ORIGIN
from ._peer import CODE, SERIAL

example = import_module("examples.native_motion")

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux recorder")


@pytest.fixture
def settings(tmp_path, contexts):
    directory = tmp_path / "clips"
    directory.mkdir(mode=0o700)
    key = tmp_path / "leaf-key.pem"
    key.chmod(0o600)
    data = {
        "serial": SERIAL,
        "verification_code": CODE,
        "media_key": "synthetic-media",
        "listen_address": "127.0.0.1",
        "camera_address": "127.0.0.2",
        "upload_origin": ORIGIN + ":8443",
        "certificate": str(tmp_path / "leaf.pem"),
        "private_key": str(key),
        "directory": str(directory),
    }
    path = tmp_path / "fixture.toml"
    path.write_text("".join(f"{k} = {json.dumps(v)}\n" for k, v in data.items()))
    path.chmod(0o600)
    return path


@pytest.mark.parametrize(
    "case", ["public", "link", "hardlink", "extra", "oversize", "tls_key", "missing"]
)
def test_private_configuration_required(settings, case):
    path = settings
    if case == "public":
        path.chmod(0o644)
    elif case == "link":
        path = settings.with_suffix(".link")
        path.symlink_to(settings)
    elif case == "hardlink":
        settings.with_suffix(".other").hardlink_to(settings)
    elif case == "extra":
        path.write_text(path.read_text() + "enable = true\n")
    elif case == "oversize":
        path.write_bytes(b"x" * 17000)
    elif case == "tls_key":
        (path.parent / "leaf-key.pem").chmod(0o644)
    elif case == "missing":
        path.write_text(path.read_text().replace("media_key", "missing"))
    with pytest.raises((ValueError, OSError)):
        example.read_config(path)


def test_check_has_no_network_or_file_side_effects(settings, monkeypatch, capsys, media_support):
    def forbidden(*args, **kwargs):
        pytest.fail("No network in offline validation")

    monkeypatch.setattr(asyncio, "start_server", forbidden)
    monkeypatch.setattr(sys, "argv", ["native_motion.py", "--check", str(settings)])
    # Do not alter logging in other tests in the same process.
    monkeypatch.setattr(
        example.logging.getLogger("pyezvizapi.selfhosted.server"), "disabled", False
    )
    assert example.main() == 0
    out = capsys.readouterr().out
    assert "no listeners" in out and SERIAL not in out and "synthetic-media" not in out
    assert not list((settings.parent / "clips").iterdir())
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--enable-all-day-once"])
    with pytest.raises(SystemExit):
        example.main()


@pytest.mark.parametrize("retain", [True, False])
def test_retain_media_is_explicit_and_check_does_not_write(
    settings, monkeypatch, capsys, media_support, retain
):
    options = []
    monkeypatch.setattr(
        example, "NativeRecordingServer", lambda *args, **kwargs: options.append(kwargs)
    )
    monkeypatch.setattr(
        example.logging.getLogger("pyezvizapi.selfhosted.server"), "disabled", False
    )
    flags = ["--retain-media"] if retain else []
    monkeypatch.setattr(sys, "argv", ["native_motion.py", "--check", *flags, str(settings)])
    assert example.main() == 0
    assert options[0]["motion"].retain_media is retain
    assert Cap.SET_CLOUD_RECORDING_ALL_DAY not in options[0]["policy"].capabilities
    assert not list((settings.parent / "clips").iterdir())
    assert str(settings) not in capsys.readouterr().out
    settings.write_text(settings.read_text() + "retain_media = true\n")
    with pytest.raises(ValueError):
        example.read_config(settings)


@pytest.mark.parametrize("enable", [True, False])
def test_no_implicit_control_or_replay_on_reconnect(settings, monkeypatch, enable, media_support):
    calls: list[tuple[str, bool]] = []
    actions: list[str] = []

    class FakeServer:
        def __init__(self, *args, **options: Any):
            assert options["http_port"] == 8443
            grants = options["policy"].capabilities
            assert Cap.RECEIVE_NATIVE_RECORDINGS in grants
            assert (Cap.SET_CLOUD_RECORDING_ALL_DAY in grants) is enable
            self.connected = options["on_connection"]

        async def start(self):
            actions.append("start")
            self.connected(SERIAL, True)
            loop = asyncio.get_running_loop()
            loop.call_soon(self.connected, SERIAL, False)
            loop.call_soon(self.connected, SERIAL, True)
            loop.call_later(0.01, shutdown[0])

        async def set_cloud_recording_all_day(self, serial, value, *, timeout):
            calls.append((serial, value))
            assert timeout > 0

        async def stop(self):
            actions.append("stop")

    shutdown: list[Any] = []
    monkeypatch.setattr(example, "NativeRecordingServer", FakeServer)

    async def run():
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, "add_signal_handler", lambda sig, fn: shutdown.append(fn))
        monkeypatch.setattr(loop, "remove_signal_handler", lambda sig: True)
        async with asyncio.timeout(2):
            await example.serve(example.read_config(settings), enable=enable, check=False)

    asyncio.run(run())
    assert actions == ["start", "stop"]
    assert calls == ([(SERIAL, True)] if enable else [])


def test_example_person_selection_is_explicit_and_does_not_enable_commands(
    settings, monkeypatch, media_support
):
    options = []
    monkeypatch.setattr(
        example, "NativeRecordingServer", lambda *args, **kwargs: options.append(kwargs)
    )
    settings.write_text(settings.read_text() + 'event_types = ["person"]\n')
    data = example.read_config(settings)
    example.make_server(data, enable=False, connected=lambda *_: None, error=lambda _: None)
    assert options[0]["motion"].event_types == frozenset({"person"})
    assert Cap.SET_CLOUD_RECORDING_ALL_DAY not in options[0]["policy"].capabilities
    assert not list((settings.parent / "clips").iterdir())


@pytest.mark.parametrize("value", ["person", [True], [["person"]], ["unknown"], 1])
def test_example_rejects_invalid_event_selection(settings, value, media_support):
    data = example.read_config(settings)
    data["event_types"] = value
    with pytest.raises(ValueError):
        example.make_server(data, enable=False, connected=lambda *_: None, error=lambda _: None)


def test_combined_example_opts_in_to_picture_receive_without_recording_writes(
    settings, monkeypatch, capsys, media_support
):
    options = []
    monkeypatch.setattr(
        example, "NativeRecordingServer", lambda *args, **kwargs: options.append(kwargs)
    )
    monkeypatch.setattr(
        example.logging.getLogger("pyezvizapi.selfhosted.server"), "disabled", False
    )
    settings.write_text(
        settings.read_text()
        + '\n[pictures]\nhostname = "relay.fixture.invalid"\n'
        + 'image_password = "independent-image-secret"\nevent_types = ["person"]\n'
    )
    monkeypatch.setattr(sys, "argv", ["native_motion.py", "--check", str(settings)])
    assert example.main() == 0
    config = options[0]
    listener = config["alarm_pictures"]
    assert listener.hostname == "relay.fixture.invalid"
    assert listener.host == "127.0.0.1" and listener.port == 443
    assert listener.ssl_context is config["ssl_context"]
    assert listener.event_types == frozenset({"person"})
    assert listener.on_picture is example.completed_picture
    assert config["image_password"] == "independent-image-secret"
    assert config["motion"].media_key == "synthetic-media"
    assert config["motion"].event_types == frozenset({"motion"})
    assert config["policy"].capabilities == frozenset(
        {Cap.RECEIVE_NATIVE_RECORDINGS, Cap.RECEIVE_ALARM_PICTURES}
    )
    output = capsys.readouterr().out
    assert "no listeners" in output
    assert "independent-image-secret" not in output and "synthetic-media" not in output
    assert not list((settings.parent / "clips").iterdir())


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        [],
        {},
        {"hostname": "relay.fixture.invalid"},
        {"hostname": "relay.fixture.invalid", "image_password": ""},
        {"hostname": "relay.fixture.invalid", "image_password": True},
        {"hostname": "relay.fixture.invalid", "image_password": "image", "port": True},
        {"hostname": "relay.fixture.invalid", "image_password": "image", "port": -1},
        {"hostname": "relay.fixture.invalid", "image_password": "image", "extra": 1},
        {"hostname": "https://relay.fixture.invalid", "image_password": "image"},
        {"hostname": "relay.fixture.invalid", "image_password": "image", "event_types": "person"},
        {"hostname": "relay.fixture.invalid", "image_password": "image", "event_types": [True]},
        {"hostname": "relay.fixture.invalid", "image_password": "image", "event_types": ["other"]},
    ],
)
def test_combined_example_rejects_incomplete_or_unexpected_picture_configuration(
    settings, value, media_support
):
    data = example.read_config(settings)
    data["pictures"] = value
    with pytest.raises(ValueError):
        example.make_server(data, enable=False, connected=lambda *_: None, error=lambda _: None)


def test_combined_example_keeps_picture_selection_independent(settings, media_support):
    data = example.read_config(settings)
    data["pictures"] = {"hostname": "relay.fixture.invalid", "image_password": "image"}
    data["event_types"] = ["person"]
    server = example.make_server(
        data, enable=False, connected=lambda *_: None, error=lambda _: None
    )
    listener = server._alarm_pictures  # noqa: SLF001
    assert listener is not None and listener.event_types == frozenset({"motion"})
