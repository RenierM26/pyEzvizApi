"""Named brands work for both new CLI logins and token-only commands."""

import json

import pytest

from pyezvizapi.cli import mqtt_listener
import pyezvizapi.cli.main as cli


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


def test_standalone_push_refuses_branded_token_without_prompt(tmp_path, monkeypatch):
    path = tmp_path / "token.json"
    path.write_text(json.dumps({"brand": "beansview", "session_id": "saved"}))
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("unexpected prompt"))
    assert mqtt_listener.main(["--token-file", str(path)]) == 1


def test_cli_push_rejects_brand_before_mfa_discovery(tmp_path, caplog):
    old = tmp_path / "token.json"
    old.write_text(
        json.dumps({"api_url": "api.example.invalid", "session_id": "saved", "brand": "beansview"})
    )
    result = cli.main(["--token-file", str(old), "--mfa-country-code", "27", "mqtt"])
    assert result == 1 and "not supported for Beans View" in caplog.text
