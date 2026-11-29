"""EZVIZ chime, voice and microphone volume capability and update rules."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum, IntEnum
import json
import math
from typing import TYPE_CHECKING, Any

from pyezvizapi._shared.coercion import coerce_int, decode_json
from pyezvizapi.constants import SoundMode, SupportExt
from pyezvizapi.devices import audio_schedules, payload as device_payload
from pyezvizapi.devices.capabilities import SupportExtView
from pyezvizapi.devices.features import (
    optionals_mapping,
    resolve_channel,
)
from pyezvizapi.exceptions import PyEzvizError

if TYPE_CHECKING:
    from pyezvizapi.client import EzvizClient

# Preserve the SDK's audio helper entry points while sharing the implementation.
get_alarm_sound_plan_enabled = audio_schedules.get_alarm_sound_plan_enabled
set_alarm_sound_plan_enabled = audio_schedules.set_alarm_sound_plan_enabled
reported_alarm_sound_mode = device_payload.reported_alarm_sound_mode


def volume_capability(camera_data: dict[str, Any], key: SupportExt) -> bool:
    """Require an enabled numeric flag, never mere presence or truthiness."""
    value = SupportExtView.from_camera_data(camera_data).get(str(key.value))
    if isinstance(value, str):
        try:
            value = int(value.strip())
        except ValueError:
            return False
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    # Native voice-volume UI requires 203 == 1; RN chime UI uses enabled 185.
    return value == 1 if key is SupportExt.SupportChangeVolume else value > 0


def volume_config(camera_data: dict[str, Any], key: str) -> dict[str, Any] | None:
    """Decode a complete reported volume object, retaining unrecognized fields."""
    config = decode_json(optionals_mapping(camera_data).get(key))
    return dict(config) if isinstance(config, Mapping) else None


def alarm_volume_max(camera_data: dict[str, Any]) -> float:
    """The app's DBScreen ChimeMusic slider is 0-7, not a percentage."""
    category = camera_data.get("device_category")
    if category is None and isinstance(infos := camera_data.get("deviceInfos"), Mapping):
        category = infos.get("deviceCategory")
    return 7 if category == "DBScreen" else 100


def alarm_volume_config(camera_data: dict[str, Any]) -> dict[str, Any] | None:
    """Return the reported alarm chime object without changing its payload."""
    return volume_config(camera_data, "ChimeMusic")


def reported_volume(config: dict[str, Any] | None, maximum: float) -> float | None:
    """Keep missing/invalid readings unknown, including boolean enable flags."""
    value = config.get("volume") if config else None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        return None
    return float(value)


def _alarm_volume_from_config(
    camera_data: dict[str, Any], config: dict[str, Any] | None
) -> float | None:
    """Apply chime capability and range policy to an already decoded object."""
    if not volume_capability(camera_data, SupportExt.SupportDeviceRing):
        return None
    return reported_volume(config, alarm_volume_max(camera_data))


def alarm_volume_getter(camera_data: dict[str, Any]) -> float | None:
    """Require app-backed support as well as a valid observed chime value."""
    return _alarm_volume_from_config(camera_data, alarm_volume_config(camera_data))


def set_alarm_volume(
    client: EzvizClient,
    serial: str,
    value: float,
    camera_data: dict[str, Any],
) -> Any:
    """Update alarm volume while preserving reported sibling fields."""
    config = alarm_volume_config(camera_data)
    if config is None or _alarm_volume_from_config(camera_data, config) is None:
        raise PyEzvizError("Camera does not report a supported alarm chime volume")
    if isinstance(value, bool) or not math.isfinite(value):
        raise PyEzvizError("Alarm chime volume must be a finite number")
    payload = {
        **config,
        "volume": max(0, min(int(alarm_volume_max(camera_data)), round(value))),
    }
    return _write_audio_config(client, serial, camera_data, "ChimeMusic", payload)


def _voice_volume_from_config(
    camera_data: dict[str, Any], config: dict[str, Any] | None
) -> float | None:
    """Apply voice capability and muted/slider range rules to a decoded object."""
    if not volume_capability(camera_data, SupportExt.SupportChangeVolume):
        return None
    value = reported_volume(config, 100)
    return None if value is not None and 0 < value < 10 else value


def alarm_voice_volume_getter(camera_data: dict[str, Any]) -> float | None:
    """Report voice volume independently of ChimeMusic and microphone gain."""
    return _voice_volume_from_config(camera_data, volume_config(camera_data, "CustomVoice_Volume"))


def set_alarm_voice_volume(
    client: EzvizClient,
    serial: str,
    value: float,
    camera_data: dict[str, Any],
) -> Any:
    """Update alarm voice volume while preserving reported sibling fields."""
    config = volume_config(camera_data, "CustomVoice_Volume")
    if config is None or _voice_volume_from_config(camera_data, config) is None:
        raise PyEzvizError("Camera does not report a supported alarm voice volume")
    # App voice sliders select 10-100. A reported zero remains a valid muted
    # reading, but changing volume must not silently select a sound mode.
    if isinstance(value, bool) or not math.isfinite(value) or not 10 <= value <= 100:
        raise PyEzvizError("Alarm voice volume must be between 10 and 100")
    return _write_audio_config(
        client, serial, camera_data, "CustomVoice_Volume", {**config, "volume": round(value)}
    )


def _microphone_volume_from_config(config: dict[str, Any] | None) -> float | None:
    """Retain the legacy microphone reader's tolerant integer coercion."""
    value = coerce_int(config.get("microphone_volume")) if config else None
    return float(value) if value is not None and 0 <= value <= 100 else None


def microphone_volume_getter(camera_data: dict[str, Any]) -> float | None:
    """Return the reported microphone gain using the existing coercion policy."""
    return _microphone_volume_from_config(volume_config(camera_data, "CustomVoice_Volume"))


def set_microphone_volume(
    client: EzvizClient,
    serial: str,
    value: float,
    camera_data: dict[str, Any],
) -> Any:
    """Update microphone volume while preserving reported sibling fields."""
    config = volume_config(camera_data, "CustomVoice_Volume")
    if config is None or _microphone_volume_from_config(config) is None:
        raise PyEzvizError("Camera does not report a microphone volume")
    if isinstance(value, bool) or not math.isfinite(value):
        raise PyEzvizError("Microphone volume must be a finite number")
    payload = {**config, "microphone_volume": max(0, min(100, round(value)))}

    return _write_audio_config(client, serial, camera_data, "CustomVoice_Volume", payload)


def set_doorbell_ringtone_volume(
    client: EzvizClient, serial: str, value: int, camera_data: dict[str, Any]
) -> None:
    """Set standard ringtone-picker volume; callers must verify model/UI eligibility."""
    if type(value) is not int or not 0 <= value <= 7:
        raise PyEzvizError("Doorbell ringtone volume must be an integer from 0 to 7")
    support = SupportExtView.from_camera_data(camera_data)
    config = _doorbell_ringtone_config(camera_data, support)
    config["Volume"] = value
    _write_doorbell_ringtone(client, serial, camera_data, config)


def set_doorbell_ringtone_tone(
    client: EzvizClient, serial: str, tone: int, camera_data: dict[str, Any]
) -> None:
    """Select a built-in standard-picker tone; callers must verify model/UI eligibility."""
    support = SupportExtView.from_camera_data(camera_data)
    maximum = 5 if str(support.get("241")).strip() == "2" else 3
    if type(tone) is not int or not 1 <= tone <= maximum:
        raise PyEzvizError(f"Doorbell ringtone tone must be an integer from 1 to {maximum}")
    config = _doorbell_ringtone_config(camera_data, support)
    config["Type"] = tone
    _write_doorbell_ringtone(client, serial, camera_data, config)


def set_sd7_ringtone_tone(
    client: EzvizClient, serial: str, tone: int, camera_data: dict[str, Any]
) -> None:
    """Select a built-in tone on a caller-confirmed SD7 device."""
    if type(tone) is not int or not 1 <= tone <= 9:
        raise PyEzvizError("SD7 ringtone tone must be an integer from 1 to 9")
    config = _doorbell_ringtone_config(camera_data, SupportExtView.from_camera_data(camera_data))
    config["Type"] = tone
    _write_doorbell_ringtone(client, serial, camera_data, config)


def set_doorbell_ringer_enabled(
    client: EzvizClient, serial: str, enabled: bool, camera_data: dict[str, Any]
) -> None:
    """Apply the capability-649 shortcut: off is volume 0, on is volume 4."""
    if not isinstance(enabled, bool):
        raise PyEzvizError("Doorbell ringer state must be boolean")
    support = SupportExtView.from_camera_data(camera_data)
    if not support.has("649", ("1",)):
        raise PyEzvizError("Doorbell does not advertise the ringer shortcut")
    config = volume_config(camera_data, "device_bell")
    if config is None or type(config.get("Volume")) is not int or config["Volume"] < 0:
        raise PyEzvizError("Doorbell does not report a usable ringer volume")
    config["Volume"] = 4 if enabled else 0
    _write_doorbell_ringtone(client, serial, camera_data, config)


def set_doorbell_custom_ringtone(
    client: EzvizClient, serial: str, voice_id: int, camera_data: dict[str, Any]
) -> None:
    """Select an existing custom ringtone ID verified by the caller for this device."""
    if type(voice_id) is not int or voice_id <= 0:
        raise PyEzvizError("Custom ringtone ID must be a positive integer")
    support = SupportExtView.from_camera_data(camera_data)
    if not support.has("486", ("1",)):
        raise PyEzvizError("Doorbell does not advertise custom ringtones")
    config = _doorbell_ringtone_config(camera_data, support)
    config.update(Type=10, CustomRingIndex=voice_id)
    _write_doorbell_ringtone(client, serial, camera_data, config)


def _doorbell_ringtone_config(
    camera_data: dict[str, Any], support: SupportExtView
) -> dict[str, Any]:
    config = volume_config(camera_data, "device_bell")
    if (
        not support.has("241", ("1", "2"))
        or config is None
        or any(
            type(config.get(key)) is not int or config[key] < 0
            for key in ("Type", "Volume", "CustomRingIndex")
        )
    ):
        raise PyEzvizError("Doorbell does not report a usable ringtone configuration")
    return config


def _write_doorbell_ringtone(
    client: EzvizClient, serial: str, camera_data: dict[str, Any], config: dict[str, Any]
) -> None:
    _write_audio_config(client, serial, camera_data, "device_bell", config)


def _write_audio_config(
    client: EzvizClient,
    serial: str,
    camera_data: dict[str, Any],
    key: str,
    config: dict[str, Any],
) -> dict[str, Any]:
    """Write a complete audio configuration with the app's query-based request."""
    return client.set_device_key_value(
        serial, resolve_channel(camera_data), key, json.dumps(config, separators=(",", ":"))
    )


class DoorbellTalkMode(IntEnum):
    """App Talk Mode picker values, not SDK streaming routes."""

    INTERCOM = 0
    VOICE_CALL = 1


def reported_doorbell_talk_mode(camera_data: dict[str, Any]) -> DoorbellTalkMode | None:
    """Return the reported doorbell Talk Mode; unknown is not Intercom."""
    config = volume_config(camera_data, "talkMode")
    mode = config.get("mode") if config else None
    if type(mode) is str and mode in ("0", "1"):
        mode = int(mode)
    return DoorbellTalkMode(mode) if type(mode) is int and mode in (0, 1) else None


def set_doorbell_talk_mode(
    client: EzvizClient, serial: str, mode: DoorbellTalkMode, camera_data: dict[str, Any]
) -> None:
    """Write the advertised doorbell Talk Mode on the supplied device channel."""
    if not isinstance(mode, DoorbellTalkMode):
        raise ValueError("mode must be a DoorbellTalkMode")
    if not volume_capability(camera_data, SupportExt.SupportSwitchTalkmode):
        raise PyEzvizError("Device does not advertise the Talk Mode picker")
    _write_audio_config(client, serial, camera_data, "talkMode", {"mode": int(mode)})


class SpeakerVolumeTarget(Enum):
    """Distinct entries of the app's VolumeCfgList property."""

    INTERCOM = "talk"
    RF_CHIME = "CH2"


def _valid_speaker_volume(target: SpeakerVolumeTarget, volume: object) -> bool:
    if type(volume) is not int:
        return False
    if target is SpeakerVolumeTarget.INTERCOM:
        return 1 <= volume <= 100
    return 0 <= volume <= 2


def _speaker_volume_rows(client: EzvizClient, serial: str) -> list[dict[str, Any]]:
    response = client.get_device_feature_value(
        serial, "Video", "SoundSetting", "VolumeCfgList", local_index="1"
    )
    rows = response.get("data")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise PyEzvizError("Invalid speaker volume configuration list")
    return rows


def _speaker_volume_row(
    rows: list[dict[str, Any]], target: SpeakerVolumeTarget
) -> dict[str, Any] | None:
    matches = [row for row in rows if row.get("audioType") == target.value]
    if len(matches) > 1:
        raise PyEzvizError("Ambiguous speaker volume configuration")
    row = matches[0] if matches else None
    return row if row is not None and row.get("bSupport") is True else None


def _speaker_volume_value(rows: list[dict[str, Any]], target: SpeakerVolumeTarget) -> int | None:
    row = _speaker_volume_row(rows, target)
    value = row.get("volume") if row is not None else None
    return value if _valid_speaker_volume(target, value) else None


def get_speaker_volumes(client: EzvizClient, serial: str) -> dict[SpeakerVolumeTarget, int | None]:
    """Read both speaker volumes in one request; unknown readings are None."""
    rows = _speaker_volume_rows(client, serial)
    return {target: _speaker_volume_value(rows, target) for target in SpeakerVolumeTarget}


def get_speaker_volume(client: EzvizClient, serial: str, target: SpeakerVolumeTarget) -> int | None:
    """Read an app speaker volume from the exact Video/1 property.

    Check the product profile first. Missing, disabled and invalid values are
    unknown; a cloud error is propagated and never triggers a LAN fallback.
    """
    if not isinstance(target, SpeakerVolumeTarget):
        raise ValueError("target must be a SpeakerVolumeTarget")
    return _speaker_volume_value(_speaker_volume_rows(client, serial), target)


def set_speaker_volume(
    client: EzvizClient, serial: str, target: SpeakerVolumeTarget, volume: int
) -> None:
    """Patch just the supported row in the complete app volume list."""
    if not isinstance(target, SpeakerVolumeTarget):
        raise ValueError("target must be a SpeakerVolumeTarget")
    if not _valid_speaker_volume(target, volume):
        raise ValueError(f"Invalid volume for {target.name}")
    with client._audio_config_lock:  # noqa: SLF001 - serialize whole-list writes
        rows = _speaker_volume_rows(client, serial)
        row = _speaker_volume_row(rows, target)
        if row is None:
            raise PyEzvizError("Device does not advertise the requested speaker volume")
        if type(row.get("volume")) is int and row["volume"] == volume:
            return
        value = [{**item, "volume": volume} if item is row else item for item in rows]
        client.set_iot_feature(
            serial, "Video", "1", "SoundSetting", "VolumeCfgList", {"value": value}
        )


_BASIC_ALARM_SOUND_MODES = (SoundMode.SOFT, SoundMode.INTENSE, SoundMode.SILENT)
_EP8_FAMILY = ("EP8x", "HP8", "CP8")
_DOORBELL_WARNING_EXCLUSIONS = (
    "DB2C",
    "Doorbell 2 Pro",
    "Doorbell 2",
    "HPD7",
    "EPD7",
    "HPD7 Battery",
    "CPD7 Battery",
    "TPD7",
    "TPD9",
    "CPD7",
    "HPD5",
    "CPD5",
    "TPD5 PoE",
    "DB2 Pro",
    "EP3x",
    "HP3",
    "CP3",
    *_EP8_FAMILY,
)


def alarm_sound_options(camera_data: Mapping[str, Any]) -> tuple[SoundMode, ...]:
    """Return basic warning tones offered by the Android picker for this snapshot."""
    snapshot = dict(camera_data)
    if not volume_capability(snapshot, SupportExt.SupportAlarmVoice):
        return ()
    info = snapshot.get("deviceInfos")
    info = info if isinstance(info, Mapping) else {}
    category = snapshot.get("device_category") or info.get("deviceCategory")
    subcategory = snapshot.get("device_sub_category") or info.get("deviceSubCategory")
    if subcategory in _EP8_FAMILY or (
        volume_capability(snapshot, SupportExt.SupportSmartBodyDetect)
        and (category in ("CatEye", "DBScreen") or subcategory in _DOORBELL_WARNING_EXCLUSIONS)
    ):
        return (SoundMode.SOFT, SoundMode.SILENT)
    return _BASIC_ALARM_SOUND_MODES


def set_alarm_sound_mode(
    client: EzvizClient, serial: str, mode: SoundMode, camera_data: Mapping[str, Any]
) -> None:
    """Set an advertised basic warning tone using the legacy form transport."""
    if not isinstance(mode, SoundMode):
        raise ValueError("mode must be a SoundMode")
    if mode not in alarm_sound_options(camera_data):
        raise PyEzvizError("Device does not advertise the requested basic alarm sound mode")
    client.alarm_sound(serial, mode.value)


def set_base_station_siren(
    client: EzvizClient,
    serial: str,
    camera_data: dict[str, Any],
    *,
    enabled: bool | None = None,
    duration: int | None = None,
) -> None:
    """Refresh siren settings before writing, preserving current relations."""
    if enabled is None and duration is None:
        raise ValueError("Specify enabled or duration")
    if enabled is not None and type(enabled) is not bool:
        raise ValueError("enabled must be a bool")
    if duration is not None and (type(duration) is not int or duration not in range(5, 61, 5)):
        raise ValueError("duration must be 5-60 seconds in five-second steps")
    _require_station_identity(serial, camera_data)
    with client._audio_config_lock:  # noqa: SLF001 - serialize whole-object writes
        config = _fresh_siren_config(client, serial)
        _siren_relation_rows(config)  # Refuse to write a partial status object.
        changes = {}
        if enabled is not None:
            changes["enable"] = int(enabled)
        if duration is not None:
            changes["duration"] = duration
        _write_audio_config(
            client, serial, camera_data, "alarm_whistle_info", {**config, **changes}
        )


def _require_station_identity(serial: str, camera_data: Mapping[str, Any]) -> None:
    info = camera_data.get("deviceInfos", camera_data)
    if isinstance(info, Mapping) and info.get("deviceSerial", serial) != serial:
        raise ValueError("Station inventory must match the requested serial")


def _fresh_siren_config(client: EzvizClient, serial: str) -> dict[str, Any]:
    station = client.get_device_infos(serial)
    if not station:
        raise PyEzvizError("Missing or invalid base-station inventory")
    _require_station_identity(serial, station)
    config = _base_station_siren_config(station)
    if type(config.get("duration")) is not int or config["duration"] < 0:
        raise PyEzvizError("Missing or invalid base-station siren duration")
    return config


def _base_station_siren_config(camera_data: dict[str, Any]) -> dict[str, Any]:
    if not volume_capability(camera_data, SupportExt.SupportBaseStationSiren):
        raise PyEzvizError("Device does not advertise base-station siren settings")
    config = volume_config(camera_data, "alarm_whistle_info")
    if (
        config is None
        or type(config.get("enable")) not in (int, bool)
        or config["enable"] not in (0, 1)
    ):
        raise PyEzvizError("Missing or invalid base-station siren configuration")
    return config


@dataclass(frozen=True, slots=True)
class SirenCamera:
    """A linked child's display and wire identities, from the same inventory."""

    serial: str
    name: str
    relation_id: str


def _siren_child_resource(serial: str, rows: list[Mapping[str, Any]]) -> Mapping[str, Any]:
    global_rows = [
        row for row in rows if type(row.get("globalState")) is int and row["globalState"] == 1
    ]
    candidates = global_rows or rows
    if len(candidates) != 1:
        raise PyEzvizError(f"Multiple resources for siren child {serial}; cannot select a relation")
    return candidates[0]


def base_station_siren_camera_options(
    serial: str, resource_infos: Iterable[Mapping[str, Any]]
) -> tuple[SirenCamera, ...]:
    """Use the full account's resource rows, preferring each child's global row.

    The app writes localIndex to relation[].dev_serial, not deviceSerial.
    Do not use a per-station-only inventory, which can omit child resources.
    """
    resources: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    children: set[str] = set()
    for row in resource_infos:
        child = row.get("deviceSerial")
        if not isinstance(child, str) or not child or child == serial:
            continue
        resources[child].append(row)
        if row.get("superDeviceSerial") == serial and row.get("isValid", 1) == 1:
            children.add(child)

    options = []
    relation_ids: set[str] = set()
    for child in sorted(children):
        rows = [
            row
            for row in resources[child]
            if (row.get("superDeviceSerial") == serial and row.get("isValid", 1) == 1)
            or (type(row.get("globalState")) is int and row["globalState"] == 1)
        ]
        row = _siren_child_resource(child, rows)
        relation = row.get("localIndex")
        if not isinstance(relation, str) or not relation.strip() or relation in relation_ids:
            raise PyEzvizError("Missing or ambiguous base-station siren relation ID")
        relation_ids.add(relation)
        name = row.get("resourceName")
        options.append(
            SirenCamera(child, name if isinstance(name, str) and name else child, relation)
        )
    return tuple(options)


def reported_base_station_siren_relation_ids(camera_data: dict[str, Any]) -> tuple[str, ...]:
    """Read the reported relation IDs; an empty list means no linked cameras."""
    return tuple(_siren_relation_rows(_base_station_siren_config(camera_data)))


def _siren_relation_rows(config: dict[str, Any]) -> dict[str, dict[str, Any]]:
    relation = config.get("relation")
    if not isinstance(relation, list):
        raise PyEzvizError("Missing or invalid base-station siren relations")
    rows = {}
    for row in relation:
        key = row.get("dev_serial") if isinstance(row, dict) else None
        if not isinstance(key, str) or not key.strip() or key in rows:
            raise PyEzvizError("Invalid or ambiguous base-station siren relation")
        rows[key] = row
    return rows


def set_base_station_siren_cameras(
    client: EzvizClient,
    serial: str,
    camera_serials: Sequence[str],
    camera_data: dict[str, Any],
    *,
    resource_infos: Iterable[Mapping[str, Any]],
) -> None:
    """Replace only the relation list; pass an empty sequence to unlink all.

    Use full account resources to resolve child IDs. Station status is re-read. This does not enable
    or sound the siren. Only uniquely matched children can be selected.
    """
    if isinstance(camera_serials, str) or any(
        not isinstance(child, str) or not child for child in camera_serials
    ):
        raise ValueError("Pass a sequence of camera serials")
    _require_station_identity(serial, camera_data)
    selected = set(camera_serials)
    if len(selected) != len(camera_serials):
        raise ValueError("Do not select the same camera twice")
    options = {
        option.serial: option.relation_id
        for option in base_station_siren_camera_options(serial, resource_infos)
    }
    if not selected <= options.keys():
        raise PyEzvizError("Selected camera is not an unambiguous child of this base station")
    ids = {options[child] for child in selected}
    with client._audio_config_lock:  # noqa: SLF001 - serialize whole-object writes
        config = _fresh_siren_config(client, serial)
        existing = _siren_relation_rows(config)
        if ids != existing.keys():
            config["relation"] = [
                existing.get(relation, {"dev_serial": relation}) for relation in sorted(ids)
            ]
            _write_audio_config(client, serial, camera_data, "alarm_whistle_info", config)
