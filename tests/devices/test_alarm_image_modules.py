"""Inventory and alarm metadata retain distinct JSON types across adapters."""

from dataclasses import replace

import pytest

from pyezvizapi._shared.image_records import ImageRecord
from pyezvizapi.devices import alarm_images, images
from pyezvizapi.devices.snapshot import DeviceState
from pyezvizapi.exceptions import PyEzvizError


def test_existing_image_imports_are_the_same_objects() -> None:
    assert images.AlarmPicture is alarm_images.AlarmPicture
    assert images.select_alarm_image is alarm_images.select_alarm_image


def test_refrozen_layout_survives_inventory_and_alarm_adapters() -> None:
    layout = {"image_layout": "horizontal", "jointChan": [2, 1]}
    state = DeviceState("offline", "camera", {"layout": layout})
    picture = images.AlarmPicture(2, replace(state).values["layout"])
    detached = state.as_dict()["layout"]
    assert isinstance(detached["jointChan"], list)
    detached["jointChan"].reverse()
    assert picture == images.AlarmPicture(2, layout)
    assert picture != images.AlarmPicture(2, detached)
    records = [ImageRecord(b"\xff\xd8A\xff\xd9"), ImageRecord(b"\xff\xd8B\xff\xd9")]
    assert picture.select(records, channel=1) == records[1].image_data


def test_frozen_tuple_does_not_become_a_valid_json_layout() -> None:
    state = DeviceState("offline", "camera", {"image_layout": "horizontal", "jointChan": (2, 1)})
    picture = images.AlarmPicture(2, state.values)
    assert isinstance(state.as_dict()["jointChan"], tuple)
    assert picture != images.AlarmPicture(2, {"image_layout": "horizontal", "jointChan": [2, 1]})
    records = [ImageRecord(b"\xff\xd8A\xff\xd9"), ImageRecord(b"\xff\xd8B\xff\xd9")]
    with pytest.raises(PyEzvizError, match="Invalid alarm picture order"):
        picture.select(records, channel=1)
