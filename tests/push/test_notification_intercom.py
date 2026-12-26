"""Synthetic app-shaped notifications through the production channel-99 receiver."""

from datetime import UTC, datetime
import json
from typing import Any
from unittest.mock import patch

import pytest
import requests

from pyezvizapi.constants import MAINLAND_CHANNEL99_PROFILE
from pyezvizapi.devices.intercom_events import normalize_intercom_event
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.push.mqtt import EXT_FIELD_NAMES, MQTTClient
from pyezvizapi.push.notifications import decode_notification


def alarm(*, code="10242", method="Card", subtype="92"):
    return {"alert": "Ignored translation", "ext": ",".join([
        "1", "2026-11-15 12:40:00", "INTERCOM", "0", code, "", "", "",
        method, "0", "", "0", "", "0", "", "alarm-id", "", "Monitor", "", subtype,
    ])}


@pytest.mark.parametrize(("method", "expected"), [("Card", "rfid"), ("Monitor", "monitor"), ("Future", None)])
def test_actual_csv_to_unlock_normalizer_preserves_method(method, expected):
    decoded = decode_notification(json.dumps(alarm(method=method)).encode())
    event = normalize_intercom_event(decoded, zone=UTC)
    assert event is not None
    assert (event.serial, event.event_id, event.method, event.channel) == ("INTERCOM", "alarm-id", expected, 0)
    assert event.occurred_at == datetime(2026, 11, 15, 12, 40, tzinfo=UTC)
    assert decoded["ext"]["resource_type"] == method  # historical alias remains
    assert decoded["ext"]["sequence_number"] == 92
    assert decoded["ext"]["subType"] == 92


def test_csv_subtype_is_available_without_reinterpreting_unknown_alarm_codes():
    for code in ("0", "99999"):
        payload = decode_notification(json.dumps(alarm(code=code, subtype="2701")).encode())
        event = normalize_intercom_event(payload)
        assert (event is not None) == (code == "0")
        if event is not None:
            assert event.event_type == "ring"
            assert event.method is None
            assert event.occurred_at is None  # no guessed local zone


def test_call_notification_has_separate_identity_and_status_not_false_alarm():
    payload = {"ext": ",".join([
        "14", "2026-11-15+12:40:00", "INTERCOM", "0", "2701", "call-id",
        "1", "image", "0", "checksum", "0", "analysis", "", "Monitor", "", "custom",
    ])}
    decoded = decode_notification(json.dumps(payload).encode())
    ext = decoded["ext"]
    assert ext["channel_type"] == 14
    assert ext["time"] == "2026-11-15 12:40:00"
    assert ext["device_serial"] == "INTERCOM"
    assert ext["calling_type"] == 2701
    assert ext["calling_id"] == "call-id"
    assert ext["calling_status"] == 1
    assert ext["image"] == "image"
    assert ext["custom_info"] == "custom"
    assert "msgId" not in ext and "alert_type_code" not in ext
    assert normalize_intercom_event(decoded) is None


@pytest.mark.parametrize("family", ["2", "3", "4", "10", "13", "15", "unknown"])
def test_other_csv_families_cannot_acquire_alarm_semantics(family):
    raw = alarm(code="2701")["ext"].split(",")
    raw[0] = family
    decoded = decode_notification(json.dumps({"ext": ",".join(raw)}).encode())
    assert "alert_type_code" not in decoded["ext"]
    assert "msgId" not in decoded["ext"]
    assert normalize_intercom_event(decoded) is None


@pytest.mark.parametrize("encoded", [False, True])
def test_json_ext_stays_a_json_object_instead_of_becoming_csv(encoded):
    ext = {"x-type": "devStatus", "version": "v4", "deviceSerial": "INTERCOM", "localIndex": "0", "key": "switch_611", "value": False}
    decoded = decode_notification(json.dumps({"ext": json.dumps(ext) if encoded else ext}).encode())
    assert decoded["ext"] == ext
    assert normalize_intercom_event(decoded) is None


@pytest.mark.parametrize("payload", [b"bad", b"\xff", b"null", b"[]", b"1", b'"str"', b'{"ext":"{bad"}'])
def test_invalid_notification_has_safe_error(payload):
    with pytest.raises(PyEzvizError, match=r"^Unable to decode MQTT message$"):
        decode_notification(payload)


def test_bad_message_does_not_shutdown_or_prevent_the_next_callback():
    seen: list[dict[str, Any]] = []
    client = MQTTClient({"username": "test"}, requests.Session(), on_message_callback=seen.append)
    with patch.object(client, "stop") as stop:
        client._handle_payload(b"\xff")  # noqa: SLF001 -- exercise production receiver boundary
        client._handle_payload(b"[]")  # noqa: SLF001
        client._handle_payload(json.dumps(alarm()).encode())  # noqa: SLF001
        stop.assert_not_called()
    assert len(seen) == 1
    assert list(client.messages_by_device) == ["INTERCOM"]
    event = normalize_intercom_event(seen[0])
    assert event is not None and event.method == "rfid"


def test_mqtt_compatibility_method_delegates_to_pure_decoder():
    client = MQTTClient({"username": "test"}, requests.Session())
    raw = json.dumps(alarm()).encode()
    assert client.decode_mqtt_message(raw) == decode_notification(raw)
    assert EXT_FIELD_NAMES[8] == "resource_type"


def test_json_control_serial_is_cached_but_invalid_serial_cannot_break_receiver():
    seen: list[dict[str, Any]] = []
    client = MQTTClient({"username": "test"}, requests.Session(), on_message_callback=seen.append)
    for serial in ("INTERCOM", ["not-a-serial"]):
        client._handle_payload(json.dumps({"ext": {"x-type": "devStatus", "deviceSerial": serial}}).encode())  # noqa: SLF001
    assert list(client.messages_by_device) == ["INTERCOM"]
    assert len(seen) == 2


@pytest.mark.parametrize("family", [2, 14, "14", True, "bad"])
def test_normalizer_rejects_old_misdecoded_non_alarm_pushes(family):
    assert normalize_intercom_event({"ext": {"channel_type": family, "device_serial": "INTERCOM", "msgId": "not-an-alarm-id", "alert_type_code": 2701}}) is None


@pytest.mark.parametrize(("file_id", "expected"), [("", "alarm-10"), ("legacy-15", "legacy-15")])
def test_alarm_id_fallback_preserves_existing_identity(file_id: str, expected: str) -> None:
    parts = alarm(code="2701")["ext"].split(",")
    parts[10], parts[15] = "alarm-10", file_id
    payload = decode_notification(
        json.dumps({"ext": ",".join(parts)}).encode(), profile=MAINLAND_CHANNEL99_PROFILE
    )
    ext = payload["ext"]
    assert ext["alarmId"] == ext["file_id"] == "alarm-10"
    assert ext["alarmFileId"] == ext["msgId"] == file_id
    assert ext["analysisType"] == ext["is_dev_video"] == 0
    assert ext["analysisResult"] == ext["metadata"] == ""
    event = normalize_intercom_event(payload)
    assert event is not None and event.event_id == expected and event.event_type == "ring"


def test_alarm_id_fallback_does_not_invent_an_event() -> None:
    ext = {"device_serial": "LOCK", "alert_type_code": 2701, "alarmId": "id", "file_id": "id"}
    assert normalize_intercom_event({"ext": ext}) is None
    cases: tuple[dict[str, object], ...] = (
        {"channel_type": 3},
        {"channel_type": 14},
        {"alert_type_code": 10016},
        {"alarmId": ""},
        {"alarmId": []},
        {"alarmId": " ", "file_id": " "},
        {"file_id": "other"},
        {"deviceSerial": "OTHER"},
        {"x-type": "devStatus"},
        {"alarmId": None, "file_id": "file"},
    )
    for changes in cases:
        assert normalize_intercom_event({"ext": {"channel_type": 1, **ext, **changes}}) is None


@pytest.mark.parametrize(
    ("extra", "fields"),
    [
        ("", {}),
        (",0", {"subType": 0}),
        (",encoded-info,,0", {"calling_type": 0}),
        (",2701,,4", {"subType": 2701, "calling_type": 4}),
        (",not-a-code,,bad", {}),
    ],
)
def test_device_push_has_its_own_layout(extra: str, fields: dict[str, int]) -> None:
    raw = "3,10016,2026-11-15 12:40:00,LOCK,0" + extra
    payload = decode_notification(
        json.dumps({"ext": raw}).encode(), profile=MAINLAND_CHANNEL99_PROFILE
    )
    assert payload["ext"] == {
        "channel_type": "3",
        "raw_fields": raw.split(",")[1:],
        "device_event_code": 10016,
        "time": "2026-11-15 12:40:00",
        "device_serial": "LOCK",
        "channel_no": 0,
        **fields,
    }
    assert normalize_intercom_event(payload) is None


@pytest.mark.parametrize(
    "raw",
    [
        "3",
        "3,42,time,LOCK",
        "3,bad,time,LOCK,1",
        "3,1,time,,1",
        "3,1,time,not a serial,1",
        "3,1,time,LOCK,bad",
        "3,1,time,LOCK,1_0",
    ],
)
def test_incomplete_device_push_stays_opaque(raw: str) -> None:
    payload = decode_notification(
        json.dumps({"ext": raw}).encode(), profile=MAINLAND_CHANNEL99_PROFILE
    )
    assert payload["ext"] == {"channel_type": "3", "raw_fields": raw.split(",")[1:]}


@pytest.mark.parametrize(("wire", "expected"), [("", None), ("-1", -1), ("2", 2)])
def test_device_channel_without_guessing(wire: str, expected: int | None) -> None:
    raw = "3,0,time,LOCK-PAIR," + wire
    ext = decode_notification(
        json.dumps({"ext": raw}).encode(), profile=MAINLAND_CHANNEL99_PROFILE
    )["ext"]
    assert ext["device_serial"] == "LOCK-PAIR"
    assert ext["device_event_code"] == 0
    assert ext["channel_no"] == expected


def test_alarm_id_fallback_on_short_csv_without_media_slots() -> None:
    payload = decode_notification(
        b'{"ext":"1,time,LOCK,1,2701,,,,,,alarm-10"}', profile=MAINLAND_CHANNEL99_PROFILE
    )
    assert "alarmFileId" not in payload["ext"]
    event = normalize_intercom_event(payload)
    assert event is not None and event.event_id == "alarm-10"
    assert normalize_intercom_event({"deviceSerial": "OTHER", **payload}) is None


@pytest.mark.parametrize(
    ("tail", "channel", "subtype"),
    [
        ("", -1, None),
        (",1", -1, None),
        (",1,,,", -1, None),
        (",1,7", 1, None),
        (",0,private,42", 0, 42),
        (",1,7,0,4", 1, 0),
        (",1,7,bad,4", 1, None),
    ],
)
def test_international_device_layout(tail: str, channel: int, subtype: int | None) -> None:
    raw = "3,10016,time,LOCK" + tail
    ext = decode_notification(json.dumps({"ext": raw}).encode())["ext"]
    assert ext["device_serial"] == "LOCK" and ext["channel_no"] == channel
    assert ext.get("subType") == subtype
    assert "calling_type" not in ext
    assert ext["raw_fields"] == raw.split(",")[1:]


def test_international_alarm_does_not_infer_slot_10_identity() -> None:
    payload = decode_notification(b'{"ext":"1,time,LOCK,1,2701,,,,,,file-10"}')
    assert payload["ext"]["file_id"] == "file-10"
    assert "alarmId" not in payload["ext"]
    assert normalize_intercom_event(payload) is None


@pytest.mark.parametrize(
    ("tail", "international", "mainland"),
    [
        ("", None, None),
        (",mainland", None, "mainland"),
        (",,international", "international", ""),
    ],
)
def test_call_custom_info_does_not_borrow_another_slot(
    tail: str, international: str | None, mainland: str | None
) -> None:
    raw = "14,time,LOCK,1,0,call,1,url,0,,0,analysis,name,caller" + tail
    frame = json.dumps({"ext": raw}).encode()
    assert decode_notification(frame)["ext"]["custom_info"] == international
    cn = decode_notification(frame, profile=MAINLAND_CHANNEL99_PROFILE)["ext"]
    assert cn["custom_info"] == cn["reserved_alt"] == mainland


@pytest.mark.parametrize(
    "ext",
    [
        {"channel_type": 1, "device_serial": "LOCK", "deviceSerial": "OTHER"},
        {"channel_type": 1, "device_serial": " "},
        {"channel_type": 1},
        {"x-type": "devStatus", "deviceSerial": "LOCK"},
    ],
)
def test_outer_alarm_fields_cannot_turn_an_ambiguous_push_into_a_ring(
    ext: dict[str, object],
) -> None:
    payload = {"deviceSerial": "LOCK", "alarmType": 2701, "msgId": "alarm-id", "ext": ext}
    assert normalize_intercom_event(payload) is None


def test_blank_existing_id_is_not_a_stable_alarm_identity() -> None:
    payload = decode_notification(
        b'{"ext":"1,time,LOCK,1,2701,,,,,,alarm-id,,,,, "}', profile=MAINLAND_CHANNEL99_PROFILE
    )
    assert normalize_intercom_event(payload) is None


@pytest.mark.parametrize("mainland", [False, True])
def test_device_update_codes_use_the_same_integer_bounds_as_other_messages(mainland: bool) -> None:
    def decode(raw: str) -> dict[str, Any]:
        frame = json.dumps({"ext": raw}).encode()
        if mainland:
            return decode_notification(frame, profile=MAINLAND_CHANNEL99_PROFILE)["ext"]
        return decode_notification(frame)["ext"]

    for raw in ("3,2147483648,time,LOCK,0,0", "3,0,time,LOCK,2147483648,0"):
        assert decode(raw) == {"channel_type": "3", "raw_fields": raw.split(",")[1:]}
    update = decode("3,2147483647,time,LOCK,0,2147483648,2147483648,2147483648")
    assert update["device_event_code"] == 2147483647 and update["channel_no"] == 0
    assert "subType" not in update and "calling_type" not in update


@pytest.mark.parametrize("code", ["2_701", "\uff12\uff17\uff10\uff11"])
def test_non_ascii_or_separated_digits_cannot_create_a_ring(code: str) -> None:
    for payload in (alarm(code=code), alarm(code="0", subtype=code)):
        decoded = decode_notification(json.dumps(payload).encode())
        assert normalize_intercom_event(decoded) is None
