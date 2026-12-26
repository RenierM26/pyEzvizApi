# Getting started

[Documentation index](README.md)

## Choose a release or a source checkout

For a new environment, we recommend Python 3.14. This checkout supports
Python 3.13 and newer. On Python 3.12, install
`python -m pip install "pyezvizapi==2.9.1"` until you can upgrade Python
and recreate your virtual environment. For a PyPI install, read the docs at the
[matching release tag](https://github.com/RenierM26/pyEzvizApi/releases).
For a source checkout, record `git rev-parse HEAD` when asking for support:
the version in `pyproject.toml` may still match the last release.

```bash
python -m venv .venv
# POSIX shells; Windows PowerShell: .venv\Scripts\Activate.ps1
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install pyezvizapi
```

### Optional dependencies

- To split [stacked lens snapshots](image-decryption.md#stacked-jpeg-snapshots),
  install the native `libturbojpeg` library and run `python -m pip install 'pyezvizapi[images]'`.
  Download, decryption and selection of separate JPEGs need neither.
- `python -m pip install 'pyezvizapi[streaming]'` adds PyAV for PyAV-backed
  streaming APIs.
- FFmpeg and FFprobe are separate system programs. See the [media path table](media.md)
  to check whether the route you want needs them.

To work from source, clone the [repository](https://github.com/RenierM26/pyEzvizApi)
and follow [development setup](../CONTRIBUTING.md#development-environment).

## CLI login and status

```bash
pyezvizapi -u YOUR_USERNAME -p YOUR_PASSWORD --save-token devices status
pyezvizapi --token-file ezviz_token.json --json devices status
pyezvizapi --token-file ezviz_token.json --json device_infos --serial CAMERA_SERIAL
```

Global flags precede the command. Credentials in arguments can appear in shell
history and process listings; do not use real credentials in shared examples.
The first command may prompt for an MFA code. See [CLI login verification](cli.md#login-verification)
to select a delivery method. If you are integrating the library rather than
using the CLI, start with [Python login and polling](python-api.md#authenticate-and-read-status);
the Python client does not read or write the CLI token file automatically.

## Token and region rules

- The default token file is `ezviz_token.json` in the current working directory.
  Use an explicit private path for scheduled jobs so their working directory
  does not select a different account accidentally.
- If a token file is unreadable or does not contain a nonempty JSON object, the CLI
  stops before authenticating. Restore your backup or select a new private path
  for an intentional fresh login.
- A loaded token containing `session_id` takes precedence over supplied
  username/password. Use a distinct token-file path for an intentional fresh
  login; do not overwrite a working MFA/elevated token casually.
- `--save-token` enables ordinary CLI token persistence. `mqtt` always installs
  durable persistence; channel-99 tokens also persist rotation on other commands
  without `--save-token`.
- CLI token writes are atomic and owner-only where supported. Protect the parent
  directory and use appropriate host permissions/ACLs; exported tokens contain secrets.
- The international default is `apiieu.ezvizlife.com`. For mainland China, use
  [the explicit mainland profile](auth/mainland-china.md) instead. For other
  regions, set `-r/--region` before the command when needed. A saved token retains its own API
  routing; a region flag is not an account migration tool.
- Push migration requires account credentials/MFA, the complete persisted token
  and host-consistent `FEATURE_CODE`; see [channel-99](channel99.md).

## Common problems

| Symptom | Check |
| --- | --- |
| `unrecognized arguments: --json` | Move global options before the command |
| `Provide --token-file ... or --username/--password` | Correct token path, current directory and credentials |
| Existing token still used after changing credentials | Loaded session-token precedence; choose a different private token path |
| Auth expiry or MFA request | Preserve the error category; reauthenticate or request MFA, rather than retrying blindly |
| Push asks for `enable_channel99()` | Legacy profile must migrate; polling can remain available |
| Push asks for `on_token_updated` | Install a synchronous durable whole-token save callback |
| Removed module import fails | Use the [canonical replacement](ha-compatibility.md), not a new shim |
| FFmpeg/PyAV missing | Install only the dependencies required by the selected [media path](media.md) |

Raw pagelist/device-info output and debug logs can identify accounts and cameras.
Redact before posting a [support report](../SUPPORT.md).
