"""Each download must slice the original alarm image payload only once."""

from struct import pack

import pytest

from pyezvizapi._shared import image_records
from pyezvizapi._shared.image_records import _window
from pyezvizapi.devices.images import decode_alarm_records
from tests.devices.test_alarm_images import URL, client_for
from tests.shared.test_app_image_records import KINDS, PASSWORD, encrypt, envelope

JPEG = b"\xff\xd8first\xff\xd9"
SECOND = b"\xff\xd8second\xff\xd9"


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("encrypted", [False, True])
@pytest.mark.parametrize("as_records", [False, True])
def test_download_slices_each_block_once(monkeypatch, kind, encrypted, as_records):
    footer = b"metadata"
    raw = JPEG + SECOND
    payload = raw + footer + pack(">II", len(raw), len(footer)) + b"$"
    blocks = [encrypt(payload) if encrypted else payload]
    if kind != "hikpic":
        blocks.append(JPEG)
    body = envelope(kind, blocks, channels=[0, 0])
    expected = decode_alarm_records(body, PASSWORD)
    client, calls = client_for(monkeypatch, body)
    windows = []

    def record_window(data, start, size):
        result = _window(data, start, size)
        windows.append(result)
        return result

    monkeypatch.setattr(image_records, "_window", record_window)
    options = {"encryption_key": PASSWORD} if encrypted else {}
    if as_records:
        result = client.download_alarm_image_records(URL, **options)
        assert result == expected
        assert result[0].detection_data == result[1].detection_data == footer
        assert result[0].channel_id == (None if kind == "hikpic" else 0)
        assert result[0].trailer and result[0].record_header
        assert [record.image_data for record in result] == [JPEG, SECOND, *blocks[1:]]
    else:
        assert client.download_alarm_image(URL, **options) == raw + b"".join(blocks[1:])
    assert len(calls) == 1
    assert windows == blocks
