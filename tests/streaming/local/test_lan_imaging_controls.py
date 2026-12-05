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
    monkeypatch.setattr(
        client, "camera_param_config", lambda: hc.ezviz_lan_camera_param_config(raw)
    )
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
