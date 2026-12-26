"""Keep physical alarm records separate from display layouts and sensor counts."""

import json
from types import SimpleNamespace

import numpy as np
import pytest
import turbojpeg as tj

from pyezvizapi import ImageKeyMode, ImageRecord
from pyezvizapi.client import EzvizClient
from pyezvizapi.devices import images
from pyezvizapi.devices.camera import EzvizCamera
from pyezvizapi.exceptions import PyEzvizError
from tests._images import jpeg
from tests.shared.test_app_image_records import HEX_KEY, PASSWORD, encrypt, envelope

URL = "https://camera.example.test/alarm"


def alarm(channel=1, info=None):
    ext = {} if info is None else {"customerInfo": info}
    return {"channel": channel, "ext": ext}


def horizontal(order):
    return {"image_layout": "horizontal", "jointChan": order}


def client_for(monkeypatch, body):
    client = EzvizClient(token={"session_id": "offline", "api_url": "api.example.test"})
    calls = []

    def fetch(method, url, **options):
        calls.append((method, url, options))
        return SimpleNamespace(content=body)

    monkeypatch.setattr(client, "_http_request", fetch)
    monkeypatch.setattr(client, "get_cam_key", lambda *a, **kw: pytest.fail("unexpected lookup"))
    return client, calls


@pytest.fixture
def frames():
    return jpeg((256, 144), (20, 20, 20)), jpeg((192, 108), (210, 210, 210))


@pytest.mark.parametrize("kind", ["mutichhikpic", "mutichhiklit", "hiklittlepic"])
def test_preserve_order_and_occurrences_through_download(monkeypatch, frames, kind):
    first, second = frames
    body = envelope(kind, [second, first, second], [2, 0, 0])
    client, calls = client_for(monkeypatch, body)
    records = client.download_alarm_image_records(URL, "offline")
    assert calls == [("GET", URL, {"retry_401": False, "max_retries": 0})]
    assert [r.channel_id for r in records] == [2, 0, 0]
    assert all(r.record_header and r.trailer for r in records)
    assert images.select_alarm_image(records, alarm("0")) == first
    assert images.select_alarm_image(records, alarm(0), image_index=1) == second
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(records, alarm(0), image_index=2)
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(records, alarm(1))
    assert client.download_alarm_image(URL) == second + first + second
    assert client.download_alarm_image(URL, decrypt=False) == body


def test_download_encrypted_records_resolves_once_and_respects_explicit_keys(monkeypatch, frames):
    client, calls = client_for(
        monkeypatch, envelope("mutichhikpic", [encrypt(f) for f in frames], [2, 1])
    )
    with pytest.raises(PyEzvizError):
        client.download_alarm_image_records(URL)
    with pytest.raises(PyEzvizError):
        client.download_alarm_image_records(URL, "offline", key_mode="hex")
    for options in ({"encryption_key": PASSWORD}, {"key_candidates": ("other", PASSWORD)}):
        records = client.download_alarm_image_records(URL, "offline", **options)
        assert images.select_alarm_image(records, alarm(1)) == frames[1]

    def lookup(*args, **kwargs):
        calls.append((args, kwargs))
        return PASSWORD

    monkeypatch.setattr(client, "get_cam_key", lookup)
    assert (
        client.download_alarm_image_records(URL, "offline", smscode=123, max_retries=2) == records
    )
    assert calls[-1] == (("offline",), {"smscode": 123, "max_retries": 2})
    assert len(calls) == 6


def test_alarm_channel_is_not_a_lens_count(monkeypatch, frames):
    def unexpected():
        pytest.fail("a single camera image must not be split")

    monkeypatch.setattr(images, "_jpeg_codec", unexpected)
    for raw in (
        frames[0],
        envelope("hikpic", [frames[0]]),
        envelope("mutichhikpic", [frames[0]], [2]),
    ):
        client, _ = client_for(monkeypatch, raw)
        records = client.download_alarm_image_records(URL)
        assert images.select_alarm_image(records, alarm(2)) == frames[0]
        with pytest.raises(PyEzvizError):
            images.select_alarm_image(records, alarm(2), image_index=1)


@pytest.mark.parametrize(
    "ext", [None, {}, {"customerInfo": ""}, {"customerInfo": "0"}, {"customerInfo": {"other": 1}}]
)
def test_no_layout_hint_does_not_create_an_order(frames, ext):
    message = {"channel": 1, "ext": ext}
    assert images.select_alarm_image(images.decode_image_records(frames[0]), message) == frames[0]
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(images.decode_image_records(b"".join(frames)), message)


@pytest.mark.parametrize("second_size", [(1920, 1080), (1280, 720)])
def test_joint_channels_confirm_tagged_pictures_without_layout(monkeypatch, second_size):
    # H9c messages encode both customerInfo and its jointChan list as strings.
    info = json.dumps({"jointChan": "[2,1]"})
    message = dict(alarm(2, info), pic=URL)
    normalized = EzvizCamera._normalize_unified_message(object.__new__(EzvizCamera), message)  # noqa: SLF001
    first = jpeg((1920, 1080), (20, 20, 20))
    second = jpeg(second_size, (210, 210, 210))
    body = envelope("mutichhikpic", [encrypt(first), encrypt(second)], [2, 1])
    client, _ = client_for(monkeypatch, body)
    records = client.download_alarm_image_records(normalized["picUrl"], encryption_key=PASSWORD)

    assert [r.channel_id for r in records] == [2, 1]
    assert images.select_alarm_image(records, normalized) == first
    assert images.select_alarm_image(records, alarm(1, info)) == second
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(records, alarm(3, info))
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(records, normalized, image_index=1)


def test_joint_channels_without_layout_require_every_tag_in_order(frames):
    records = images.decode_image_records(
        envelope("mutichhikpic", frames, [2, 0]), preserve_zero_channel=True
    )
    message = alarm(0, {"jointChan": [2, 0]})
    assert images.select_alarm_image(records, message) == frames[1]

    untagged = images.decode_image_records(b"".join(frames))
    for invalid in (records[::-1], records[:1], untagged, [records[0], untagged[1]]):
        with pytest.raises(PyEzvizError):
            images.select_alarm_image(invalid, message)
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(records, message, vertical_layout=[(2, 144), (0, 108)])
    repeated = [records[0], records[0]]
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(repeated, alarm(2, {"jointChan": [2, 2]}))


@pytest.mark.parametrize("layout", [None, "", "vertical", False])
def test_joint_channels_do_not_override_explicit_invalid_layout(frames, layout):
    records = images.decode_image_records(envelope("mutichhikpic", frames, [2, 1]))
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(records, alarm(2, {"jointChan": [2, 1], "image_layout": layout}))


@pytest.mark.parametrize("encoded", [False, True])
def test_joint_channel_order_survives_unified_alarm_and_download(monkeypatch, frames, encoded):
    info = horizontal("[2,1]" if encoded else [2, 1])
    message = dict(alarm("1", json.dumps(info) if encoded else info), pic=URL)
    normalized = EzvizCamera._normalize_unified_message(object.__new__(EzvizCamera), message)  # noqa: SLF001
    for data in (b"".join(frames), envelope("mutichhikpic", frames, [2, 1])):
        client, _ = client_for(monkeypatch, data)
        records = client.download_alarm_image_records(normalized["picUrl"])
        assert images.select_alarm_image(records, normalized) == frames[1]
        assert images.select_alarm_image(records, alarm(2, info)) == frames[0]
        with pytest.raises(PyEzvizError):
            images.select_alarm_image(records, alarm(3, info))


@pytest.mark.parametrize("channel", [None, True, -1, 1.0, "01", " 1", ""])
def test_no_implicit_channel(frames, channel):
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(images.decode_image_records(frames[0]), alarm(channel))


@pytest.mark.parametrize(
    "info",
    [
        None,
        {},
        "broken-json",
        "[]",
        {"jointChan": [1, 2]},
        {"image_layout": "horizontal"},
        {"image_layout": "vertical", "jointChan": [1, 2]},
        horizontal("bad"),
        horizontal([1, 1]),
        horizontal([1, 2, 3]),
        horizontal([1]),
        horizontal([True, 2]),
        horizontal([1, 2.0]),
        horizontal([1, -2]),
        horizontal({}),
        horizontal('[1,"01"]'),
    ],
)
def test_multiple_unindexed_records_require_unambiguous_evidence(frames, info):
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(images.decode_image_records(b"".join(frames)), alarm(1, info))


def test_mismatches_do_not_fall_back_to_a_different_view(frames):
    records = images.decode_image_records(envelope("mutichhikpic", frames, [2, 1]))
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(records, alarm(1, horizontal([1, 2])))
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(records[:1], alarm(2, horizontal([2, 1])))
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(
            images.decode_image_records(frames[0]), alarm(1, horizontal([1, 2]))
        )
    with pytest.raises(PyEzvizError):
        images.select_alarm_image([records[0], *images.decode_image_records(frames[1])], alarm(2))


@pytest.mark.parametrize("bad_index", [-1, True, 0.0])
def test_invalid_image_index(frames, bad_index):
    records = images.decode_image_records(envelope("mutichhikpic", frames, [2, 1]))
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(records, alarm(1), image_index=bad_index)


@pytest.mark.parametrize("channel", [True, 1.0, -1])
def test_invalid_record_channel(frames, channel):
    with pytest.raises(PyEzvizError):
        images.select_alarm_image([ImageRecord(frames[0], channel_id=channel)], alarm(1))


def test_unknown_raw_input_cannot_be_selected():
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(images.decode_image_records(b"not an image"), alarm(1))


def test_binary_row_counts_are_not_an_explicit_layout(frames):
    with pytest.raises(PyEzvizError):
        images.split_composite_image(frames[0], 2, row_heights=bytes([72, 72]))


@pytest.mark.parametrize(
    "heights",
    [
        (1440, 720),
        (720, 1440),
        (1080, 1080),
        (1080, 720),
        (720, 1080),
        (1296, 1080),
        (1440, 1080),
        (2160, 1080),
        (1080, 1440, 720),
        (720, 1080, 1440),
        (721, 539, 31),
    ],
)
def test_explicit_vertical_layout_keeps_exact_rows_and_lens_identity(heights):
    codec = tj.TurboJPEG()
    width = 65
    channels = (2, 0, 5)[: len(heights)]
    layout = list(zip(channels, heights, strict=True))
    pixels = np.concatenate(
        [
            np.full((height, width, 3), 28 + index * 96, dtype=np.uint8)
            for index, height in enumerate(heights)
        ]
    )
    data = codec.encode(pixels, quality=98, jpeg_subsample=tj.TJSAMP_420)
    records = images.decode_image_records(data)
    assert images.select_alarm_image(records, alarm(2)) == data
    parts = images.split_composite_image(data, len(heights), row_heights=heights)
    original = codec.decode(data)
    top = 0
    for (channel, height), part in zip(layout, parts, strict=True):
        assert images.select_alarm_image(records, alarm(channel), vertical_layout=layout) == part
        assert codec.decode_header(part)[:2] == (width, height)
        np.testing.assert_allclose(codec.decode(part), original[top : top + height], atol=4)
        top += height


@pytest.mark.parametrize(
    "layout",
    [
        [],
        [(1, 144)],
        [(1, 90), (1, 54)],
        [(2, 90), (3, 54)],
        [(1, 90), (2, 53)],
        [(1, 90), (2, 55)],
        [(1, 144), (2, 0)],
        [(1, 145), (2, -1)],
        [(1, True), (2, 143)],
        [(1, 90.0), (2, 54)],
        [(1, 90), (2,)],
        [(1, 1)] * 65,
    ],
)
def test_reject_invalid_vertical_layout(frames, layout):
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(
            images.decode_image_records(frames[0]), alarm(), vertical_layout=layout
        )


def test_explicit_crop_never_substitutes_full_image_or_overrides_tags(frames):
    layout = [(1, 90), (2, 54)]
    for data in (
        b"not jpeg",
        b"\xff\xd8",
        frames[0][:-30],
        b"".join(frames),
        envelope("mutichhikpic", [frames[0]], [1]),
    ):
        with pytest.raises(PyEzvizError):
            images.select_alarm_image(
                images.decode_image_records(data), alarm(), vertical_layout=layout
            )
    raw = images.decode_image_records(frames[0])
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(raw, alarm(1, horizontal([1, 2])), vertical_layout=layout)
    with pytest.raises(PyEzvizError):
        images.split_composite_image(frames[0], 2, row_heights=[144])
    zero = images.decode_image_records(envelope("mutichhikpic", [frames[0]], [0]))
    with pytest.raises(PyEzvizError):
        images.select_alarm_image(zero, alarm(1))


@pytest.mark.parametrize(
    "info",
    [
        '{"jointChan":[1,2],"jointChan":[2,1],"image_layout":"horizontal"}',
        "x" * 65537,
        {"image_layout": "horizontal", "jointChan": "bad"},
    ],
    ids=["duplicate-key", "oversized", "broken-order"],
)
def test_bad_layout_never_discloses_contents(frames, info):
    with pytest.raises(PyEzvizError) as caught:
        images.select_alarm_image(images.decode_image_records(b"".join(frames)), alarm(1, info))
    assert str(info) not in str(caught.value)


@pytest.mark.parametrize("data", [b"", b"unknown", b"mutichhikpic"])
def test_bad_response_does_not_masquerade_as_an_image(monkeypatch, data):
    client, _ = client_for(monkeypatch, data)
    with pytest.raises(PyEzvizError):
        client.download_alarm_image_records(URL)


def test_hex_key_mode_by_name_keeps_the_channel(monkeypatch, frames):
    data = envelope("mutichhikpic", [encrypt(frames[0], HEX_KEY, ImageKeyMode.HEX)], [2])
    client, _ = client_for(monkeypatch, data)
    with pytest.raises(PyEzvizError, match="explicitly supplied"):
        client.download_alarm_image_records(URL, "offline", key_mode="hex")
    records = client.download_alarm_image_records(
        URL, "offline", key_mode="hex", encryption_key=HEX_KEY
    )
    assert images.select_alarm_image(records, alarm(2)) == frames[0]
