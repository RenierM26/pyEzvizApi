"""Select one push alarm for independent viewers, using synthetic responses."""

import base64
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import FrozenInstanceError
import json

import pytest

from pyezvizapi.devices.images import AlarmPicture, decode_alarm_records, select_alarm_image
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.push.notifications import decode_notification
from tests._images import jpeg
from tests.shared.test_app_image_records import envelope


@pytest.fixture
def frames():
    return jpeg((64, 32), (20, 20, 20)), jpeg((48, 24), (210, 210, 210))


def encoded(info: str) -> str:
    return base64.b64encode(info.encode()).decode()


@pytest.mark.parametrize(
    "alternate",
    [None, 3, "", "https://example.invalid/", "!", "/w==", encoded("[]"), encoded("{" * 50000)],
)
def test_no_attribution_from_unrelated_fields(alternate):
    assert AlarmPicture.from_push({"media_url_alt2": alternate, "image": "ignored"}) is None
    picture = AlarmPicture.from_push({"channel_no": 2, "media_url_alt2": alternate})
    assert picture == AlarmPicture(2)


@pytest.mark.parametrize("source", [1, "1", None, True, 2.0, "02", " 2", -1])
def test_untagged_image_cannot_be_claimed_by_the_viewer(frames, source):
    records = decode_alarm_records(frames[1])
    picture = AlarmPicture.from_push({"channel_no": source})
    assert picture is not None
    assert picture.select(records, channel=2) is None


def test_source_and_requested_channel_are_distinct(frames):
    single = decode_alarm_records(frames[1])
    picture = AlarmPicture.from_push({"channel_no": "2", "image": "private-url"})
    assert picture is not None and picture.channel == "2"
    assert "private-url" not in repr(picture)
    assert picture.select(single, channel=1) is None
    assert picture.select(single, channel=2) == frames[1]
    assert picture.select(single, channel=1) is None
    # The existing lower-level selector still uses the provided alarm channel.
    assert select_alarm_image(single, {"channel": 1}) == frames[1]
    tagged = decode_alarm_records(envelope("mutichhikpic", list(frames), [1, 2]))
    assert picture.select(tagged, channel=1) == frames[0]
    assert picture.select(tagged, channel=2) == frames[1]


def test_zero_channel_is_preserved_not_inferred(frames):
    records = decode_alarm_records(envelope("mutichhikpic", list(frames), [0, 0]))
    assert [r.channel_id for r in records] == [0, 0]
    assert AlarmPicture("0").select(records, channel=0) == frames[0]
    assert AlarmPicture(0).select(records, channel=0, image_index=1) == frames[1]
    assert AlarmPicture(1).select(records, channel=0) is None
    assert AlarmPicture(False).select(records, channel=0) is None
    assert AlarmPicture(None).select(decode_alarm_records(frames[0]), channel=0) is None
    with pytest.raises(PyEzvizError):
        AlarmPicture(0).select(records, channel=1)


@pytest.mark.parametrize("channel", [False, True, 1.0, -1, "01", "1000000", None])
def test_reject_invalid_requested_channel(frames, channel):
    with pytest.raises(PyEzvizError):
        AlarmPicture(1).select(decode_alarm_records(frames[0]), channel=channel)


@pytest.mark.parametrize("invalid", [True, 1.0, "1"])
def test_identity_includes_exact_source_and_nested_json_types(invalid):
    picture = AlarmPicture(1, {"jointChan": [2, 1]})
    assert picture != AlarmPicture(invalid, {"jointChan": [2, 1]})
    assert picture != AlarmPicture(1, {"jointChan": [2, invalid]})
    assert picture != AlarmPicture(1, {"jointChan": [1, 2]})
    assert picture != AlarmPicture(1, '{"jointChan":[2,1]}')
    assert picture != 1


def test_layout_is_a_snapshot_not_a_view_of_event_data(frames):
    order = [2, 1]
    info = {"image_layout": "horizontal", "jointChan": order, "note": "private"}
    ext = {"channel_no": 2, "customerInfo": info, "msgId": "different"}
    picture = AlarmPicture.from_push(ext)
    assert picture is not None
    assert "private" not in repr(picture)
    equivalent = AlarmPicture(2, dict(reversed(list(info.items()))))
    assert picture == equivalent
    assert len({picture, equivalent}) == 1
    assert isinstance(picture.customer_info, Mapping)
    assert deepcopy(picture) == picture
    with pytest.raises(TypeError):
        picture.customer_info["jointChan"][0] = 1
    order.reverse()
    assert picture != AlarmPicture.from_push(ext)
    assert picture.select(decode_alarm_records(b"".join(frames)), channel=1) == frames[1]
    with pytest.raises(FrozenInstanceError):
        setattr(picture, "channel", 1)  # noqa: B010


def test_channel99_uses_encoded_layout_only_as_a_fallback(frames):
    layout = {"image_layout": "horizontal", "jointChan": "[2,1]"}
    alternate = encoded("  " + json.dumps(layout))
    payload = {"ext": f"1,2026-11-08 12:00:00,CAM001,2,1,,,{alternate}"}
    ext = decode_notification(json.dumps(payload).encode())["ext"]
    picture = AlarmPicture.from_push(ext)
    assert picture is not None and picture.channel == 2
    records = decode_alarm_records(b"".join(frames))
    assert picture.select(records, channel=1) == frames[1]
    assert picture.select(records, channel=2) == frames[0]
    layout["jointChan"] = "[1,2]"
    direct = AlarmPicture.from_push({**ext, "customerInfo": layout})
    assert direct is not None and direct.select(records, channel=1) == frames[0]


def test_layout_without_source_needs_evidence_for_each_lens(frames):
    picture = AlarmPicture.from_push({"customerInfo": {"jointChan": "[2,1]"}})
    assert picture is not None
    assert picture.select(decode_alarm_records(frames[0]), channel=1) is None
    tagged = decode_alarm_records(envelope("mutichhikpic", list(frames), [2, 1]))
    assert picture.select(tagged, channel=1) == frames[1]
    with pytest.raises(PyEzvizError):
        picture.select(decode_alarm_records(b"".join(frames)), channel=1)
    with pytest.raises(PyEzvizError):
        AlarmPicture(2, {"jointChan": [1, 2]}).select(tagged, channel=2)


@pytest.mark.parametrize("info", ['{"jointChan":[2,1],"jointChan":[1,2]}', '{"invalid":'])
def test_invalid_csv_object_does_not_become_a_plain_single_image(frames, info):
    picture = AlarmPicture.from_push({"channel_no": 1, "media_url_alt2": encoded(info)})
    assert picture is not None
    with pytest.raises(PyEzvizError):
        picture.select(decode_alarm_records(frames[0]), channel=1)


def test_recursive_metadata_is_rejected_without_leaking_values():
    info: dict[str, object] = {}
    info["private"] = info
    with pytest.raises(PyEzvizError, match="nested too deeply") as exc:
        AlarmPicture(1, info)
    assert "private" not in str(exc.value)
