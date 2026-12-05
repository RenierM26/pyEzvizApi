"""Check capability guards and exact wire-record preservation without any device."""

from dataclasses import replace

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk import api as hc

R = hc.EzvizLanIpcFrontParameterRange(minimum=0, maximum=100)
CASES = [
    ("dnr_mode", 108, "digital_noise_reduction_enable_range", "0,1,2", None),
    ("dnr_spatial_level", 110, "digital_noise_spectral_level", R, (108, 2)),
    ("dnr_temporal_level", 111, "digital_noise_temporal_level", R, (108, 2)),
    ("day_to_night_threshold", 76, "day_to_night_filter_level_range", "0,1,4", (72, 2)),
    ("night_to_day_threshold", 77, "night_to_day_filter_level_range", "0,1,4", (72, 2)),
    ("day_night_filter_time", 78, "day_night_filter_time", R, (72, 2)),
    ("backlight_mode", 84, "backlight_mode_range", "0,1,2,3,4,5", (52, 0)),
    ("wdr_level", 53, "wdr_level_1_range", R, (52, 1)),
    ("gain_level", 12, "gain_level", R, (28, 1)),
]


@pytest.mark.parametrize(("name", "offset", "cap", "options", "guard"), CASES)
@pytest.mark.parametrize(
    "case", ["save", "noop", "missing", "invalid", "type", "wrong_mode", "drift"]
)
def test_guarded_local_imaging(monkeypatch, name, offset, cap, options, guard, case):
    if case == "wrong_mode" and guard is None:
        pytest.skip("control has no active-mode requirement")
    client = hc.HcNetSdkPurePythonClient(hc.HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "dummy")
    raw = bytearray(range(152))
    raw[:4] = (152).to_bytes(4, "big")
    raw[offset] = int(case == "noop")
    if guard:
        raw[guard[0]] = guard[1] if case != "wrong_mode" else 255
    expected = raw.copy()
    expected[offset] = 1
    ability = hc.EzvizLanIpcFrontParameterAbility(has_camera_para=True)
    if case != "missing":
        ability = replace(ability, **{cap: options})
    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: ability)
    monkeypatch.setattr(client, "dvr_config", lambda _: bytes(raw))
    writes = []

    def write(t):
        writes.append(t.body_tail)
        raw[:] = t.body_tail
        if case == "drift":
            raw[-1] ^= 1

    monkeypatch.setattr(client, "execute_template", write)
    setter = getattr(client, "set_camera_" + name)
    if case in ("save", "noop"):
        assert setter(1).raw == expected
    else:
        with pytest.raises(PyEzvizError):
            setter({"type": True, "invalid": 254}.get(case, 1))
    assert writes == ([expected] if case in ("save", "drift") else [])


@pytest.mark.parametrize("size", [13, 18, 20, 29, 30, 39, 40, 152])
def test_gain_and_shutter_complete_fields_only(size):
    raw = bytearray(152)
    raw[:4] = size.to_bytes(4, "big")
    raw[16:20] = (24).to_bytes(4, "big")
    raw[29] = 7
    raw[36:40] = (8000).to_bytes(4, "big")
    cfg = hc.ezviz_lan_camera_param_config(raw)
    assert cfg.max_gain_db == (24 if size >= 20 else None)
    assert cfg.auto_aperture_level == (7 if size >= 30 else None)
    assert cfg.custom_shutter_setting == (8000 if size >= 40 else None)


def test_wdr_and_hue_are_independent_ranges():
    caps = hc.ezviz_lan_ipc_front_parameter_ability(
        "<CAMERAPARA><BrightnessLevel><Min>0</Min><Max>100</Max></BrightnessLevel>"
        "<WDR><WDREnabled><Range>0,1</Range></WDREnabled>"
        "<WDRLevel1><Min>1</Min><Max>100</Max></WDRLevel1></WDR></CAMERAPARA>"
    )
    assert caps.wdr_mode_range == "0,1"
    assert (caps.wdr_level_1_range.minimum, caps.wdr_level_1_range.maximum) == (1, 100)
    assert not caps.hue_level_range.supported


@pytest.mark.parametrize(
    "body", ["<Max>100</Max>", "<Min>x</Min><Max>100</Max>", "<Min>8</Min><Max>3</Max>"]
)
def test_incomplete_range_is_not_a_write_authorization(body):
    caps = hc.ezviz_lan_ipc_front_parameter_ability(
        f"<CAMERAPARA><GainLevel>{body}</GainLevel></CAMERAPARA>"
    )
    assert not caps.gain_level.supported


@pytest.mark.parametrize("at_readback", [False, True])
def test_camera_effect_requires_exact_wire_record_even_after_write(monkeypatch, at_readback):
    client = hc.HcNetSdkPurePythonClient(hc.HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "dummy")
    before = (152).to_bytes(4, "big") + bytes(148)
    after = before[:4] + b"\x01" + before[5:]
    reads = [before, after + b"extra"] if at_readback else [before + b"extra"]
    monkeypatch.setattr(client, "dvr_config", lambda _: reads.pop(0))
    writes: list[hc.HcNetSdkCommandPortControlTemplate] = []
    monkeypatch.setattr(client, "execute_template", writes.append)
    with pytest.raises(PyEzvizError, match="layout"):
        client.set_camera_video_effect("brightness", 1)
    assert not reads
    assert [t.body_tail for t in writes] == ([after] if at_readback else [])


@pytest.mark.parametrize("options", ["001,003", "1,3,256", "1,3,0000"])
@pytest.mark.parametrize("name", ["frequency", "white_balance", "normal_dnr", "schedule"])
def test_mode_list_byte_syntax(monkeypatch, options, name):
    client = hc.HcNetSdkPurePythonClient(hc.HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "dummy")
    caps = hc.EzvizLanIpcFrontParameterAbility(
        has_camera_para=True,
        white_balance_mode_range=options,
        power_line_frequency_mode_range=options,
        digital_noise_reduction_enable_range=options,
        digital_noise_reduction_level=R,
        day_night_filter_type_range=options,
    )
    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: caps)
    record = bytearray(152)
    record[:4] = (152).to_bytes(4, "big")
    record[116], record[20], record[108] = 1, 3, 1
    record[72], record[74], record[75] = 3, 7, 19
    reads = []
    def read(request: hc.HcNetSdkDvrConfigRequest) -> bytes:
        reads.append(request)
        return bytes(record)

    monkeypatch.setattr(client, "dvr_config", read)
    monkeypatch.setattr(client, "execute_template", lambda _: pytest.fail("unexpected write"))
    call = {
        "frequency": lambda: client.set_camera_power_line_frequency(60),
        "white_balance": lambda: client.set_camera_white_balance_locked(True),
        "normal_dnr": lambda: client.set_camera_normal_dnr_level(0),
        "schedule": lambda: client.set_camera_day_night_schedule(begin=(7, 0, 0), end=(19, 0, 0)),
    }[name]
    if options == "001,003":
        assert call().raw == record
        assert len(reads) == 1
    else:
        with pytest.raises(PyEzvizError, match="advertise"):
            call()
        assert not reads


def test_missing_normal_dnr_range_does_not_authorize_zero(monkeypatch):
    client = hc.HcNetSdkPurePythonClient(hc.HcNetSdkLanEndpoint("CAM123", "192.0.2.10"), "dummy")
    caps = hc.ezviz_lan_ipc_front_parameter_ability(
        "<CAMERAPARA><DigitalNoiseReduction><DigitalNoiseReductionEnable>"
        "<Range>1</Range></DigitalNoiseReductionEnable></DigitalNoiseReduction></CAMERAPARA>"
    )
    assert caps.digital_noise_reduction_enable_range == "1"
    monkeypatch.setattr(client, "ipc_front_parameter_ability", lambda: caps)
    monkeypatch.setattr(client, "dvr_config", lambda _: pytest.fail("unexpected CCD read"))
    with pytest.raises(PyEzvizError, match="advertise"):
        client.set_camera_normal_dnr_level(0)
