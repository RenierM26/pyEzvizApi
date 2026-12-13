"""Bounded human-completed CAPTCHA and OTP handling shared by both CLI paths."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
import sys
import tempfile
from typing import Any

from pyezvizapi.cloud.challenges import CHANNEL_NAMES, CaptchaChallenge, _CaptchaPurpose
from pyezvizapi.cloud.login import verification_code
from pyezvizapi.exceptions import EzvizAuthVerificationCode, EzvizLoginError, PyEzvizError


def add_account_arguments(parser: argparse.ArgumentParser) -> None:
    """Let the SDK choose the host and login version for the selected or saved brand."""
    parser.add_argument(
        "--brand",
        choices=("ezviz", "beansview", "ezviz-cn"),
        help="Account brand (default: saved token brand or ezviz; ezviz-cn is mainland China)",
    )
    parser.add_argument("-u", "--username", help="EZVIZ username")
    parser.add_argument("-p", "--password", help="EZVIZ password")
    parser.add_argument("-r", "--region", help="API hostname (default: account brand's host)")
    parser.add_argument(
        "--login-api",
        choices=("v3", "v4", "v5", "v6"),
        help="Password login version (ezviz-cn: rollout by default, or pin v4/v3; others: v6 or v5)",
    )


def add_mfa_arguments(parser: argparse.ArgumentParser) -> None:
    """Offer the same verification options on both CLI entry points."""
    parser.add_argument(
        "--mfa-channel",
        choices=("email", "sms", "voice", "whatsapp", "zalo"),
        default=None,
        help="Login verification channel (historical default: email)",
    )
    parser.add_argument(
        "--mfa-country-code",
        default=None,
        help="Telephone country code for channel discovery (e.g. 27); required for voice/WhatsApp/Zalo",
    )
    parser.add_argument(
        "--mfa-account",
        default=None,
        help="Explicit bound MFA contact if the login response does not provide it",
    )


def _answer_captcha(challenge: CaptchaChallenge) -> str:
    """Expose only a temporary private image path, never contacts or request tokens."""
    suffix = {"image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif"}[
        challenge.content_type
    ]
    with tempfile.NamedTemporaryFile(
        prefix="ezviz-captcha-", suffix=suffix, delete=False
    ) as stream:
        image_path = Path(stream.name)
        stream.write(challenge.image)
    try:
        print(f"Open this CAPTCHA image: {image_path}", file=sys.stderr)
        return input("Enter the four image characters (Ctrl-C cancels): ")
    finally:
        image_path.unlink(missing_ok=True)


def _otp(error: EzvizAuthVerificationCode | None = None) -> str | None:
    if error is not None and error.code in (6002, 1011, 1012) and not error.code_sent:
        if error.reason == "security_verification_required":
            raise PyEzvizError(
                "Complete terminal/security verification in the official app."
            ) from None
        if error.reason == "verification_phone_unavailable":
            raise error
        raise PyEzvizError(
            "No MFA code requested; select a bound --mfa-channel/--mfa-account "
            "or complete security verification in the EZVIZ app."
        ) from None
    return verification_code(input("MFA code required, please input MFA code.\n"))


def _channel_options(channel: str | None, account: str | None) -> dict[str, Any]:
    options: dict[str, Any] = {}
    if channel is not None:
        names = {name: code for code, name in CHANNEL_NAMES.items()}
        if channel not in names:
            raise PyEzvizError("Unknown MFA channel")
        options["mfa_channel"] = names[channel]
    if account is not None:
        options["mfa_account"] = account
    return options


class _AuthStep(Enum):
    INITIAL = "initial"
    LOGIN_IMAGE = "login_image"
    OTP = "otp"


@dataclass
class _AuthAttempt:
    step: _AuthStep = _AuthStep.INITIAL
    challenge: CaptchaChallenge | None = field(default=None, repr=False)
    answer: str | None = field(default=None, repr=False)
    sms_code: str | None = field(default=None, repr=False)

    def submit(self, authenticate: Callable[..., object], options: dict[str, Any]) -> None:
        if self.step is _AuthStep.INITIAL:
            authenticate(**options)
        elif self.step is _AuthStep.LOGIN_IMAGE:
            authenticate(captcha=self.challenge, captcha_code=self.answer, **options)
        else:
            authenticate(sms_code=self.sms_code, **options)


def login_with_verification(
    authenticate: Callable[..., object],
    *,
    mfa_channel: str | None = None,
    mfa_account: str | None = None,
    fetch_captcha: Callable[..., CaptchaChallenge] | None = None,
    send_mfa: Callable[..., bool] | None = None,
    answer_captcha: Callable[[CaptchaChallenge], str] = _answer_captcha,
    cancel_captcha: Callable[[], None] | None = None,
) -> None:
    """At most one image per purpose and one OTP; no retries of submitted OTP errors."""
    options = _channel_options(mfa_channel, mfa_account)
    attempt = _AuthAttempt()
    try:
        # Only forward transitions: INITIAL -> LOGIN_IMAGE -> OTP -> done.
        # Delivery CAPTCHA goes directly to OTP, so neither purpose can repeat.
        while True:
            try:
                attempt.submit(authenticate, options)
                return
            except EzvizAuthVerificationCode as error:
                if attempt.step is _AuthStep.OTP:
                    raise
                attempt.sms_code = _otp(error)
                attempt.step = _AuthStep.OTP
            except EzvizLoginError as error:
                if (
                    error.reason != "captcha_required"
                    or attempt.step is _AuthStep.OTP
                    or fetch_captcha is None
                ):
                    raise
                purpose = (
                    _CaptchaPurpose.MFA_DELIVERY
                    if error.code in (1101, 1141)
                    else _CaptchaPurpose.LOGIN
                )
                if purpose is _CaptchaPurpose.LOGIN and attempt.step is _AuthStep.LOGIN_IMAGE:
                    raise
                if purpose is _CaptchaPurpose.MFA_DELIVERY and send_mfa is None:
                    raise
                challenge = fetch_captcha(for_mfa=purpose is _CaptchaPurpose.MFA_DELIVERY)
                answer = answer_captcha(challenge)
                if purpose is _CaptchaPurpose.MFA_DELIVERY:
                    assert send_mfa is not None
                    if not send_mfa(captcha=challenge, captcha_code=answer, **options):
                        raise PyEzvizError("MFA code request was not accepted") from None
                    attempt.sms_code = _otp()
                    attempt.step = _AuthStep.OTP
                else:
                    attempt.challenge = challenge
                    attempt.answer = answer
                    attempt.step = _AuthStep.LOGIN_IMAGE
    finally:
        if cancel_captcha is not None:
            cancel_captcha()
