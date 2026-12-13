# Mainland China sign-in

[Documentation index](../README.md) · [Channel-99 push](../channel99.md#mainland-china-accounts)

For a mainland EZVIZ account on `api.ys7.com`, select `brand="ezviz-cn"` in
Python or `--brand ezviz-cn` on the CLI. Changing the host alone leaves the
international login protocol in place. Use a separate private token store:
an unmarked token is international, not a mainland token.

- **Signing in normally?** Leave out `login_api` or `--login-api` for
  [automatic selection](#how-the-sdk-chooses-a-login-form). There is no
  `--login-api auto` option.
- **Want notifications?** Start with the [mainland listener](../channel99.md#mainland-china-accounts).
  You do not need an ordinary login first.
- **Investigating a refusal?** Start with the [diagnostics](#diagnostics-without-login).
  They do not submit credentials. Use the check below only if you need a
  fresh password test.

## Check login without push

This is a **live login test**. Run it once in a private terminal.
It uses neither a token file nor the push listener. It tests service discovery
after the server issues a session, without listing devices. For a controlled
v3 comparison, set `login_api="v3"` in the constructor **before** running it
instead of trying multiple routes after a refusal.

```python
import sys
import warnings
from getpass import GetPassWarning, getpass

from pyezvizapi.client import EzvizClient

if not sys.stdin.isatty():
    raise SystemExit("Run this check in a private terminal.")
with warnings.catch_warnings():
    warnings.simplefilter("error", GetPassWarning)
    client = EzvizClient(
        getpass("Mainland EZVIZ account: "),
        getpass("Password: "),
        brand="ezviz-cn",
        # login_api="v3",  # Only for an explicit v3 test.
    )

try:
    client.login()
except Exception as error:
    stage = "discovery" if client.export_token().get("session_id") else "login"
    code = getattr(error, "code", None)
    print(stage, type(error).__name__, code if type(code) is int else "n/a")
    raise SystemExit(1) from None
else:
    print("Login and discovery succeeded.")
finally:
    client.close_session()
```

The stage check works because this client starts **without a saved session**.
A discovery failure here means login succeeded. Ordinary discovery does not
require a push endpoint. The script closes the client without saving credentials
or handling challenges; use a separate application flow for verification.

## Interpreting a refusal

- **HTTP 200, `meta.code=1226`**: the server answered the login POST but did
  not issue a session. The SDK raises `EzvizLoginError` with
  `reason="incorrect_credentials"`. The mainland Android app maps this to
  `101226` and highlights the account field, not the password field. This does
  not prove the account is absent, the password is wrong, or which form the
  service expects. Use the same account spelling as in the app. Both clients
  trim the account but neither adds nor removes `+86`. Do not pre-hash the password.
- **`6002`**: the service requires terminal verification, not a different
  password route. See [trusted-device verification](#trusted-device-verification).
- **Rate limit or lockout**: stop. Do not cycle through account spellings,
  client profiles or login versions.

In [issue #507](https://github.com/RenierM26/pyEzvizApi/issues/507#issuecomment-7614741689),
an earlier SDK revision returned `1226` even without `pushRegisterJson`, before
discovery or MQTT. In a [live retest on `404586a`](https://github.com/RenierM26/pyEzvizApi/issues/507#issuecomment-7674396362),
the same reporter successfully signed in and completed discovery **both with
and without Channel-99** using `login_api="v3"`. The SDK kept `clientType: 3`
and `msgType=1`. The test did not cover automatic route selection or
trusted-device approval. The cause of the earlier refusal remains unknown.

For a support report, share the SDK revision, selected mode (default or pinned),
stage, exception type and numeric codes. Do not post account details, tokens,
verification codes, request dumps, encrypted fields or raw logs.

## How the SDK chooses a login form

Automatic selection reads three rollout flags before submitting the password.
The suffix of `POST /v3/users/login/vN`, not the leading `/v3/`, identifies
the login version.

| Flags returned by the server | Default SDK request |
| --- | --- |
| `302634` nonzero or absent, or lookup unavailable/malformed | v4, RSA-wrapped account and timestamped password digest |
| `302634=0` and `304` nonzero | v2, account and password digest over HTTPS |
| `302634=0`, `304` zero or absent, and `340=1` | v3, account and password digest over HTTPS |
| `302634=0`, `304` zero or absent, and `340` not 1 or absent | v4, RSA-wrapped timestamped password digest, account over HTTPS |

`login_api="v4"` / `--login-api v4` pins the version but still checks whether
v4 wraps the account. Pinning `login_api="v3"` / `--login-api v3`
skips both rollout and key lookup. It does **not** switch to an iOS client
profile. Only automatic selection can choose v2.
The SDK does not reproduce the app's local failed-login counter, replay
credentials after a key error, or switch versions after any login refusal.
The login requests stay on `api.ys7.com`; mainland login redirects are refused.
The route table is based on `GrayConfigHelper` and
`UserOperationRemoteDataSource` in the mainland Android build noted below.

After a successful mainland password login, the SDK can save the server's
opaque `userConfig` in its existing private token snapshot. It reuses it for
a matching account, user ID and installation only. Refresh does not look up
the password-login flags. The SDK cannot read the phone's saved configuration;
do not copy it from the phone or share its value.

### Saved sessions

The SDK reads the login identity from `sessionInfo` and stores an integer
`userId` as a string for both ordinary and push logins. Password login returns
`rfSessionId`. Refresh (`PUT /v3/apigateway/login`) sends the saved refresh
credential as `refreshSession` in both the header and form, and reads
`refreshSessionId` from the response. [Save the complete token](../python-api.md#reuse-and-persist-the-complete-token)
rather than reconstructing it from individual fields. The token restores the
brand, not a pinned password version.

## Trusted-device verification

A `6002` challenge is not a session. When a password login returns a usable
trusted-device challenge, `EzvizAuthVerificationCode.available_channels`
contains `4`. After explicit owner confirmation, call
`client.request_mainland_terminal_code()` on the same client. The owner
obtains the code on their trusted EZVIZ device and enters it privately.
Pass the digit string (including leading zeros) to
`client.complete_mainland_terminal_login(code)`. If the attempt began with
`enable_channel99()`, successful completion keeps that push profile. Otherwise
it completes an ordinary login.

The SDK holds the temporary challenge only in memory for up to five minutes
and clears it on a new login, close or logout. It makes one code request and
one code submission per challenge. It doesn't automatically deliver or resend
a code, and a refresh-only challenge cannot start this flow. This follows the
app's trusted-device choice in `VerifyTerminalViewModel`, not its SMS flow.
Use the official app to request other mainland verification methods; the CLI
cannot request a trusted-device code interactively. Do not change the login
version to evade a challenge.

## Diagnostics without login

These optional diagnostics make **no login attempts**:

```bash
python -m pyezvizapi.cli.mainland_diagnostic --compare-inputs
python -m pyezvizapi.cli.mainland_diagnostic --check-key
python -m pyezvizapi.cli.mainland_diagnostic --check-rollout
```

Start with `--compare-inputs` in a private terminal. Enter only the two account
spellings at its hidden prompts, **not passwords**. It works offline; the JSON
reports input categories and whether the strings match before/after Android
trimming. It compares what you enter now, not a record of previous requests.

Run the optional `--check-key` on the same machine as the SDK. It sends one
HTTPS GET to the mainland public-key endpoint, without an account, session,
device ID, or redirect. It reports numeric status codes, RSA size and the
approximate difference between the local clock and the HTTP Date header
(positive means local clock ahead; `null` means no usable comparison).
If the difference is large, check OS time synchronization independently.
A successful probe checks the **current public-key endpoint**, not whether the
login service accepted the key or the timestamp in an earlier attempt.
This check is relevant to v4, not an explicit v3 request.

**What can the rollout diagnostic tell you?** `--check-rollout` makes one
HTTPS GET to `api.ys7.com/v3/configurations/gray/info` for the login-only
subset `grayTypes=304,340,302634`, with an empty `userConfig`. It does not use
`/logon` or `grayBizCode`. It sends no account, password, session, or
installation ID. Share only the JSON line.

- `rollout` describes flag 302634: `zero`, `nonzero`, or `absent`.
- `login_api_flag` and `legacy_password_flag` describe 304 and 340:
  `zero`, `one`, `nonzero` (another nonzero value), or `absent`.
- `sdk_route` is the request the default SDK would choose with **that
  anonymous response**, including the encrypted-v4 default if lookup failed.
  A missing flag is not a zero. Inspect `status` before interpreting the flags.

This cannot tell which form a particular signed-in or previously signed-in
phone chose, or why a prior `1226` occurred. The app requests a larger batch and
may already have a different `userConfig` or cached settings. No additional
login or private app configuration is needed to run the diagnostic.

## Android and SDK request differences

The comparison below is based on the [mainland Android app](https://appdownload.ys7.com/shipin7.apk)
(`com.videogo` 7.9.9.261119) and offline SDK requests, not a live capture
or a trace of the official iOS app.

| Initial password request | Mainland Android | SDK with `ezviz-cn` |
| --- | --- | --- |
| `clientType` header / `msgType` form field | `3` / `1` | `3` / `1`, including pinned v3 |
| `appId` / `clientNo` / `clientVersion` | `ys7` / `web_site` / `7.9.9.261119` | Same |
| `osVersion` / `netType` | Phone OS / current network | `13` / `WIFI` |
| `User-Agent` | OkHttp default `okhttp/4.11.0` | `okhttp/3.12.1` |
| `clientName` / `cuName` | Phone model or blank / saved name or Base64 of model | `Hassio` / `SGFzc2lv` |
| `featureCode` | Device or installation identity | [SDK installation identity](persisted-client-identity.md) |
| `bizType` / `smsCode` | Omitted / empty | Empty / omitted |
| Coordinates | Stored values or `0.0` | Omitted |
| `pushRegisterJson` | App registration list | Omitted for ordinary login; [numeric channel 99](../channel99.md#mainland-registration) when enabled |

`clientType` identifies the client. The initial `msgType=1` is the SMS default,
not a request to send a code or a login-version selector. A trusted-device
submission uses `msgType=4` and `bizType=TERMINAL_BIND` on the original route.

The account interceptor (`com.videogo.http.core.client.CommonParamInterceptor`)
is distinct from the embedded player interceptor that sets `customno`. The SDK
omits `customno`, `language`, `lang` and `ssid` on the mainland password POST
and push-token PUT only. It does not clear shared headers for refresh or
discovery. The live retest did not isolate the effect of `customno` or any
other individual header.
