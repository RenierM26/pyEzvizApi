"""Named brands work for both new CLI logins and token-only commands."""

import json
from unittest.mock import Mock

import pytest

from pyezvizapi.cli import mqtt_listener
import pyezvizapi.cli.main as cli
from pyezvizapi.cloud.challenges import CaptchaChallenge
from pyezvizapi.exceptions import EzvizAuthVerificationCode, EzvizLoginError


@pytest.mark.parametrize("restore", [False, True])
@pytest.mark.parametrize(
    "brand,host", [("beansview", "apiieu.ezvizlife.com"), ("ezviz-cn", "api.ys7.com")]
)
def test_cli_selects_brand_and_reuses_token(tmp_path, monkeypatch, restore, brand, host):
    path = tmp_path / "token.json"
    options = ["--token-file", str(path), "--save-token"]
    if restore:
        path.write_text(json.dumps({"brand": brand, "api_url": host, "session_id": "saved"}))
    else:
        options.extend(["--brand", brand, "-u", "user", "-p", "synthetic"])
    monkeypatch.setattr(cli, "_login", lambda *_args, **_kwargs: None)
    selected = []

    def devices(_args, client):
        selected.append(client.export_token()["brand"])
        return 0

    monkeypatch.setattr(cli, "_handle_devices", devices)
    result = cli.main([*options, "devices", "status"])
    assert result == 0 and selected == [brand]
    saved = json.loads(path.read_text())
    assert saved["brand"] == brand and saved["api_url"] == host


@pytest.mark.parametrize("brand", ["beansview", "ezviz-cn"])
def test_cli_mismatch_leaves_saved_token_untouched(tmp_path, brand):
    path = tmp_path / "token.json"
    original = json.dumps({"api_url": "api.example.invalid", "session_id": "legacy"})
    path.write_text(original)
    result = cli.main(
        ["--token-file", str(path), "--save-token", "--brand", brand, "devices", "status"]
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
@pytest.mark.parametrize(
    "brand,host", [("beansview", "apiieu.ezvizlife.com"), ("ezviz-cn", "api.ys7.com")]
)
def test_standalone_push_selects_or_restores_brand_without_reprompt(
    tmp_path, monkeypatch, restore, brand, host
):
    path = tmp_path / "token.json"
    args = ["--token-file", str(path)]
    if restore:
        path.write_text(
            json.dumps(
                {
                    "brand": brand,
                    "session_id": "saved",
                    "push_profile": f"{brand}-channel99",
                    "api_url": host,
                }
            )
        )
    else:
        args.extend(["--brand", brand, "-u", "user", "-p", "synthetic"])
    client = Mock()
    client.get_mqtt_client.return_value.raise_if_failed.side_effect = KeyboardInterrupt
    factory = Mock(return_value=client)
    monkeypatch.setattr(mqtt_listener, "EzvizClient", factory)
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("unexpected prompt"))
    result = mqtt_listener.main(args)
    assert result == 0
    options = factory.call_args.kwargs
    assert (options["brand"] or options["token"]["brand"]) == brand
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


@pytest.mark.parametrize("code", [6002, 1011, 1012])
def test_standalone_never_prompts_for_unsent_code(tmp_path, monkeypatch, code):
    client = Mock()
    client.enable_channel99.side_effect = EzvizAuthVerificationCode(code=code, code_sent=False)
    monkeypatch.setattr(mqtt_listener, "EzvizClient", Mock(return_value=client))
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("no code to enter"))
    result = mqtt_listener.main(
        [
            "-u",
            "user",
            "-p",
            "test",
            "--brand",
            "beansview",
            "--token-file",
            str(tmp_path / "token.json"),
        ]
    )
    assert result == 1
    client.enable_channel99.assert_called_once_with()
    client.get_mqtt_client.assert_not_called()
    client.cancel_captcha.assert_called_once_with()


@pytest.mark.parametrize("delivery", [False, True])
def test_standalone_handles_human_image_and_selected_otp(tmp_path, monkeypatch, delivery):
    client = Mock()
    challenge = CaptchaChallenge(b"synthetic image", "image/png")
    client.get_captcha.return_value = challenge
    client.get_mqtt_client.return_value.raise_if_failed.side_effect = KeyboardInterrupt
    image = EzvizLoginError(
        "Image required", reason="captcha_required", code=1101 if delivery else 1099
    )
    sent = EzvizAuthVerificationCode(code=6002, code_sent=True)
    client.enable_channel99.side_effect = [image, None] if delivery else [image, sent, None]
    monkeypatch.setattr(mqtt_listener, "EzvizClient", Mock(return_value=client))
    answers = Mock(side_effect=["aB01", "001234"])
    monkeypatch.setattr("builtins.input", answers)
    result = mqtt_listener.main(
        [
            "--brand",
            "beansview",
            "-u",
            "user",
            "-p",
            "test",
            "--mfa-channel",
            "sms",
            "--mfa-account",
            "synthetic",
            "--mfa-country-code",
            "27",
            "--token-file",
            str(tmp_path / "bv.json"),
        ]
    )
    assert result == 0 and answers.call_count == 2
    client.get_mfa_channels.assert_called_once_with("27")
    client.get_captcha.assert_called_once_with(for_mfa=delivery)
    options = {"mfa_channel": 1, "mfa_account": "synthetic"}
    if delivery:
        client.send_mfa_code.assert_called_once_with(
            captcha=challenge, captcha_code="aB01", **options
        )
    else:
        client.send_mfa_code.assert_not_called()
        assert client.enable_channel99.call_args_list[1].kwargs == {
            "captcha": challenge,
            "captcha_code": "aB01",
            **options,
        }
    assert client.enable_channel99.call_args.kwargs == {"sms_code": "001234", **options}
    client.cancel_captcha.assert_called_once_with()


@pytest.mark.parametrize("standalone", [False, True])
@pytest.mark.parametrize("explicit_legacy", [False, True])
def test_mainland_push_forwards_identity_and_only_explicit_version(
    tmp_path, monkeypatch, standalone, explicit_legacy
):
    path = tmp_path / "cn-token.json"
    args = ["--brand", "ezviz-cn", "--token-file", str(path), "-u", "user", "-p", "synthetic"]
    if explicit_legacy:
        args.extend(["--login-api", "v3"])
    client = Mock()
    client.get_mqtt_client.return_value.raise_if_failed.side_effect = KeyboardInterrupt
    factory = Mock(return_value=client)
    module = mqtt_listener if standalone else cli
    monkeypatch.setattr(module, "EzvizClient", factory)

    assert module.main(args if standalone else [*args, "mqtt"]) == 0
    assert factory.call_args.args[2] is None  # Do not override the SDK's mainland host.
    assert factory.call_args.kwargs["brand"] == "ezviz-cn"
    if explicit_legacy:
        assert factory.call_args.kwargs["login_api"] == "v3"
    else:
        assert "login_api" not in factory.call_args.kwargs
    client.enable_channel99.assert_called_once()
    client.get_mqtt_client.return_value.connect.assert_called_once()


def test_standalone_mainland_refuses_foreign_cache_before_prompt(tmp_path, monkeypatch):
    path = tmp_path / "international.json"
    original = json.dumps({"session_id": "saved", "push_profile": "android-channel99"})
    path.write_text(original)
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("unexpected prompt"))
    factory = Mock(side_effect=AssertionError("unexpected client"))
    monkeypatch.setattr(mqtt_listener, "EzvizClient", factory)
    assert mqtt_listener.main(["--brand", "ezviz-cn", "--token-file", str(path)]) == 1
    assert path.read_text() == original


@pytest.mark.parametrize("standalone", [False, True])
@pytest.mark.parametrize("invalid", [b'{"session_id": "private-marker"', b'["private-marker"]', b"null", b"", b"{}", b"\xff"])
def test_unreadable_token_never_starts_fresh_login(
    tmp_path, monkeypatch, caplog, standalone, invalid
):
    path = tmp_path / "token.json"
    path.write_bytes(invalid)
    module = mqtt_listener if standalone else cli
    monkeypatch.setattr(module, "EzvizClient", lambda *_a, **_kw: pytest.fail("fresh login"))
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("unexpected prompt"))
    options = ["--brand", "ezviz-cn", "--token-file", str(path)]
    # Even explicitly supplied credentials must not replace the stored snapshot.
    args = options if standalone else [*options, "-u", "account", "-p", "synthetic", "mqtt"]
    assert module.main(args) == 1
    assert path.read_bytes() == invalid
    assert "token file" in caplog.text and "private-marker" not in caplog.text


@pytest.mark.parametrize("standalone", [False, True])
def test_listener_requires_nonempty_token_path_before_prompt(monkeypatch, standalone):
    monkeypatch.setattr("builtins.input", lambda *_: pytest.fail("unexpected prompt"))
    args = ["--brand", "ezviz-cn", "--token-file", ""]
    assert (mqtt_listener.main(args) if standalone else cli.main([*args, "mqtt"])) == 1
