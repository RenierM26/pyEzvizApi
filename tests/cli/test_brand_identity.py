"""Named brands work for both new CLI logins and token-only commands."""

import json
from unittest.mock import Mock

import pytest

from pyezvizapi.cli import mqtt_listener
import pyezvizapi.cli.main as cli
from pyezvizapi.exceptions import EzvizAuthVerificationCode


@pytest.mark.parametrize("restore", [False, True])
def test_cli_selects_brand_and_reuses_token(tmp_path, monkeypatch, restore):
    path = tmp_path / "token.json"
    options = ["--token-file", str(path), "--save-token"]
    if restore:
        path.write_text(
            json.dumps(
                {"brand": "beansview", "api_url": "api.example.invalid", "session_id": "saved"}
            )
        )
    else:
        options.extend(["--brand", "beansview", "-u", "user", "-p", "synthetic"])
    monkeypatch.setattr(cli, "_login", lambda *_args, **_kwargs: None)
    selected = []

    def devices(_args, client):
        selected.append(client.export_token()["brand"])
        return 0

    monkeypatch.setattr(cli, "_handle_devices", devices)
    result = cli.main([*options, "devices", "status"])
    assert result == 0 and selected == ["beansview"]
    assert json.loads(path.read_text())["brand"] == "beansview"


def test_cli_mismatch_leaves_saved_token_untouched(tmp_path):
    path = tmp_path / "token.json"
    original = json.dumps({"api_url": "api.example.invalid", "session_id": "legacy"})
    path.write_text(original)
    result = cli.main(
        ["--token-file", str(path), "--save-token", "--brand", "beansview", "devices", "status"]
    )
    assert result == 1 and path.read_text() == original


def test_standalone_push_refuses_mixed_identity_before_prompt(tmp_path, monkeypatch):
    path = tmp_path / "token.json"
    path.write_text(json.dumps({"brand": "beansview", "push_profile": "android-channel99"}))
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("unexpected prompt"))
    assert mqtt_listener.main(["--token-file", str(path)]) == 1


def test_cli_mqtt_migrates_and_saves_a_branded_login(tmp_path, monkeypatch):
    path = tmp_path / "beans.json"
    client = Mock()

    def construct(*args, **kwargs):
        assert kwargs["brand"] == "beansview"
        client.enable_channel99.side_effect = lambda: kwargs["on_token_updated"](
            {"brand": "beansview", "push_profile": "beansview-channel99", "session_id": "saved"}
        )
        return client

    monkeypatch.setattr(cli, "EzvizClient", construct)
    monkeypatch.setattr(cli.time, "sleep", Mock(side_effect=KeyboardInterrupt))
    result = cli.main(
        ["--brand", "beansview", "-u", "user", "-p", "test", "--token-file", str(path), "mqtt"]
    )
    assert result == 0 and json.loads(path.read_text())["push_profile"] == "beansview-channel99"
    client.login.assert_not_called()
    client.get_mqtt_client.return_value.connect.assert_called_once()
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("restore", [False, True])
def test_standalone_push_selects_or_restores_beans_view_without_reprompt(
    tmp_path, monkeypatch, restore
):
    path = tmp_path / "token.json"
    args = ["--token-file", str(path)]
    if restore:
        path.write_text(
            json.dumps(
                {"brand": "beansview", "session_id": "saved", "push_profile": "beansview-channel99"}
            )
        )
    else:
        args.extend(["--brand", "beansview", "-u", "user", "-p", "synthetic"])
    client = Mock()
    client.get_mqtt_client.return_value.raise_if_failed.side_effect = KeyboardInterrupt
    factory = Mock(return_value=client)
    monkeypatch.setattr(mqtt_listener, "EzvizClient", factory)
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("unexpected prompt"))
    result = mqtt_listener.main(args)
    assert result == 0
    options = factory.call_args.kwargs
    assert (options["brand"] or options["token"]["brand"]) == "beansview"
    client.enable_channel99.assert_called_once()
    client.get_mqtt_client.return_value.connect.assert_called_once()


def test_standalone_branded_migration_preserves_mfa_leading_zeros(tmp_path, monkeypatch):
    client = Mock()
    client.enable_channel99.side_effect = [EzvizAuthVerificationCode(), None]
    client.get_mqtt_client.return_value.raise_if_failed.side_effect = KeyboardInterrupt
    monkeypatch.setattr(mqtt_listener, "EzvizClient", Mock(return_value=client))
    monkeypatch.setattr("builtins.input", lambda *_: " 001234 ")
    result = mqtt_listener.main(
        ["--brand", "beansview", "--token-file", str(tmp_path / "bv.json"), "-u", "u", "-p", "p"]
    )
    assert result == 0
    assert [call.kwargs for call in client.enable_channel99.call_args_list] == [
        {},
        {"sms_code": "001234"},
    ]
