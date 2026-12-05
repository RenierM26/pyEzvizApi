"""Legacy motion sensitivity and OSD date format use distinct advertised fields."""

import pytest

from pyezvizapi.exceptions import PyEzvizError
from tests.streaming.local.test_lan_osd_fields import camera as camera, picture  # noqa: PLC0414


def advertise(client, monkeypatch, bounds='min="0" max="5"', options="xx-xx-xxxxDMY,xxxx-xx-xxYMD"):
    xml = f'<VideoPicAbility><OSD><OSDType opt="{options}"/></OSD><MotionDetection><sensitivityLevel {bounds}/></MotionDetection></VideoPicAbility>'
    monkeypatch.setattr(client, "device_ability", lambda _: xml.encode())


def record(level=4, handle=1, date=4):
    raw = bytearray(picture())
    raw[0x560:0x562] = bytes([level, handle])
    raw[0x794] = date
    return bytes(raw)


@pytest.mark.parametrize("setting", ["sensitivity", "date"])
def test_control_roundtrip(camera, monkeypatch, setting):
    client, reads, writes = camera
    advertise(client, monkeypatch)
    before = record()
    if setting == "sensitivity":
        after = record(level=3)

        def apply():
            client.set_motion_sensitivity(3)
    else:
        reads.append(before)
        assert client.timestamp_date_format() == "DD-MM-YYYY"
        after = record(date=0)

        def apply():
            client.set_timestamp_date_format("YYYY-MM-DD")

    reads.extend([before, after, after])
    apply()
    apply()
    (w,) = writes
    assert (w.command_id, w.body_tail) == (0x110011, b"\0\0\0\1" + after)
    assert not reads


@pytest.mark.parametrize(
    "bounds",
    [
        "",
        'min="0"',
        'max="5"',
        'min="5" max="2"',
        'min="-1" max="5"',
        'min="x" max="5"',
        'min="0" max="100"',
        'min="0" max="2"',
    ],
)
def test_missing_invalid_or_insufficient_range(camera, monkeypatch, bounds):
    client, _, writes = camera
    advertise(client, monkeypatch, bounds=bounds)
    with pytest.raises(PyEzvizError):
        client.set_motion_sensitivity(3)
    assert not writes


@pytest.mark.parametrize(("level", "handle"), [(255, 1), (0, 1), (4, 0), (4, 2), (6, 1)])
def test_no_change_to_disabled_or_unknown_motion(camera, monkeypatch, level, handle):
    client, reads, writes = camera
    advertise(client, monkeypatch)
    reads.append(record(level=level, handle=handle))
    with pytest.raises(PyEzvizError):
        client.set_motion_sensitivity(3)
    assert not writes


@pytest.mark.parametrize("level", [0, 255, -1, True, 1.0, 6])
def test_invalid_sensitivity_before_io(camera, level):
    client, _, writes = camera
    with pytest.raises(PyEzvizError):
        client.set_motion_sensitivity(level)
    assert not writes


@pytest.mark.parametrize(
    ("name", "token", "code"),
    [
        ("YYYY-MM-DD", "xxxx-xx-xxYMD", 0),
        ("MM-DD-YYYY", "xx-xx-xxxxMDY", 1),
        ("DD-MM-YYYY", "xx-xx-xxxxDMY", 4),
        ("MM/DD/YYYY", "xx/xx/xxxxM/D/Y", 6),
        ("YYYY/MM/DD", "xxxx/xx/xxY/M/D", 7),
        ("DD/MM/YYYY", "xx/xx/xxxxD/M/Y", 8),
    ],
)
def test_advertised_numeric_date_codes(camera, monkeypatch, name, token, code):
    client, reads, writes = camera
    advertise(client, monkeypatch, options=token)
    reads.extend([record(date=code)] * 2)
    assert client.timestamp_date_format() == name
    client.set_timestamp_date_format(name)
    assert not writes


@pytest.mark.parametrize(
    ("code", "request_format", "options"),
    [
        (9, "YYYY-MM-DD", "xxxx-xx-xxYMD"),
        (1, "YYYY-MM-DD", "xxxx-xx-xxYMD"),
        (0, "DD-MM-YYYY", "xxxx-xx-xxYMD"),
        (0, "DD-MM-YYYY", ""),
        (0, "unknown", ""),
    ],
)
def test_unsupported_dates(camera, monkeypatch, code, request_format, options):
    client, reads, writes = camera
    advertise(client, monkeypatch, options=options)
    reads.append(record(date=code))
    with pytest.raises(PyEzvizError):
        client.set_timestamp_date_format(request_format)
    assert not writes
