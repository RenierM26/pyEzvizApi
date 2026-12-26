# Upgrading to pyEzvizApi 3.0.0

Two changes may require action before you upgrade: the Python minimum and
the image decoder used for vertically stacked snapshots. See the
[full changelog](../CHANGELOG.md) for new features and fixes.

## Choose the right Python environment

- **Python 3.12:** stay on `pyezvizapi==2.9.1` until you upgrade Python.
- **Python 3.13 or newer:** use a fresh virtual environment if you changed
  interpreters. We recommend Python 3.14. Install the SDK with
  `python -m pip install --upgrade pyezvizapi==3.0.0` and run
  `python -m pip check`. Keep any extras you use, such as `[streaming]`.

## Check how your camera delivers images

**Separate JPEGs or tagged images:** the base SDK is enough. For multi-lens
alarms, use `download_alarm_image_records` and `select_alarm_image` with the
same alarm. Match channel IDs, not picture positions: channel 2 may come
first. Keep the original response if you need to decode it later. The
legacy byte downloader does not retain channel metadata.

**One JPEG with vertically stacked views:** Pillow no longer provides the
splitter. Install the [native TurboJPEG library](image-decryption.md#stacked-jpeg-snapshots)
for your platform, then run these commands in the standalone SDK environment:

```bash
python -m pip install --upgrade "pyezvizapi[images]==3.0.0"
python -c "from turbojpeg import TurboJPEG; TurboJPEG()"
```

If the views have different heights, pass the verified top-to-bottom
`vertical_layout` to `select_alarm_image`. The final image dimensions alone
cannot tell you where one view ends and the next begins. See
[selecting an alarm image](image-decryption.md#selecting-an-alarm-image).

## Review application behavior

- Channel-99 helpers reject conflicting device IDs. Raw callbacks still
  receive the event. Check the identities before updating device state,
  motion or the last image, not just when selecting a lens.
- The CLI stops on an unreadable or empty saved token file. Check the path
  and permissions or sign in using a new path; keep existing tokens private.
- The self-hosted device state API returns read-only snapshots. Fetch a new
  snapshot after an update instead of waiting for an old one to change.
- An `enabled`-only [Image Flip](image-controls.md#iot-image-flip) update
  now reads the current settings first. If that read fails, no write is sent.

For [Home Assistant](home-assistant.md), let the integration manage its
dependencies. An SDK release does not change an integration's version pin
or its handling of raw notifications.
