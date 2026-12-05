"""Offline qualification of fixed automatic-exposure preset writes."""

from dataclasses import replace

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk import api as hc


@pytest.fixture
def camera(monkeypatch):
    client = hc.HcNetSdkPurePythonClient(hc.HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "dummy")
    record = bytearray(range(152))
    record[:4] = (152).to_bytes(4, "big")
    record[28] = 1
    record[32:36] = (20000).to_bytes(4, "big")
    caps = hc.EzvizLanIpcFrontParameterAbility(
        has_camera_para=True, exposure_mode_range="0,1", exposure_set_range="4,5"
    )
    writes = []

    def read(request):
        assert request == hc.ezviz_lan_video_effect_get_config_request(1, 1)
        return bytes(record)

    def write(template):
        assert template.command_id == 0x111095
        writes.append(template.body_tail)
        record[:] = template.body_tail

    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: caps)
    monkeypatch.setattr(client, "dvr_config", read)
    monkeypatch.setattr(client, "execute_template", write)
    return client, record, caps, writes


@pytest.mark.parametrize(
    ("code", "target"),
    list(enumerate([40000, 20000, 10000, 4000, 2000, 1333, 1000, 500, 250, 100, 10], start=4)),
)
def test_exact_preset_write_noop_and_restore(camera, monkeypatch, code, target):
    client, record, caps, writes = camera
    start_code, start_time = (4, 40000) if code == 5 else (5, 20000)
    record[32:36] = start_time.to_bytes(4, "big")
    before = bytes(record)
    caps = replace(caps, exposure_set_range=f"{start_code},{code}")
    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: caps)
    expected = before[:32] + target.to_bytes(4, "big") + before[36:]
    set_ceiling = client.set_camera_automatic_exposure_ceiling_us
    assert set_ceiling(target).raw == expected
    assert set_ceiling(target).automatic_exposure_ceiling_us == target
    assert set_ceiling(start_time).raw == before
    assert writes == [expected, before]


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("has_camera_para", False),
        ("exposure_mode_range", "0"),
        ("exposure_mode_range", None),
        ("exposure_mode_range", "1,bad"),
        ("exposure_set_range", None),
        ("exposure_set_range", "5,14"),  # target not advertised
        ("exposure_set_range", "4,8"),  # start not advertised
        ("exposure_set_range", "4,5,bad"),
        ("exposure_set_range", "0,1,2,3"),
        ("mode", 0),
        ("mode", 255),
        ("start", 4111),
        ("target", 1334),
        ("target", 4),  # enum is not a time
        ("target", True),
        ("target", 40000.0),
        ("declared", 0),
        ("declared", 151),
        ("length", 151),
        ("length", 153),
    ],
)
def test_refuses_unqualified_write(camera, monkeypatch, field, invalid):
    client, record, caps, writes = camera
    target = 40000
    if field == "mode":
        record[28] = invalid
    elif field == "target":
        target = invalid
    elif field == "start":
        record[32:36] = invalid.to_bytes(4, "big")
    elif field == "declared":
        record[:4] = invalid.to_bytes(4, "big")
    elif field == "length":
        record[:] = (record + b"\x00")[:invalid]
    else:
        caps = replace(caps, **{field: invalid})
        monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: caps)
    with pytest.raises(PyEzvizError):
        client.set_camera_automatic_exposure_ceiling_us(target)
    assert writes == []


@pytest.mark.parametrize("fault", ["ignored", "custom", "trailing"])
def test_independent_full_record_verification(camera, monkeypatch, fault):
    client, record, _, _ = camera
    calls = []

    def write(template):
        calls.append(template)
        if fault != "ignored":
            record[:] = template.body_tail
            if fault == "custom":
                record[36] ^= 1
            else:
                record.append(0)

    monkeypatch.setattr(client, "execute_template", write)
    with pytest.raises(PyEzvizError, match=r"read-back|layout"):
        client.set_camera_automatic_exposure_ceiling_us(40000)
    assert len(calls) == 1
