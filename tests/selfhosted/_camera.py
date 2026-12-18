"""Synthetic DAS messages and independent assertions for camera commands."""

# Synthetic protocol bytes are explicit test expectations.
from __future__ import annotations

import json
import struct
from xml.sax.saxutils import quoteattr

from pyezvizapi.push.longlink import codec as client
from pyezvizapi.selfhosted import DevicePolicy, DeviceProfile, SelfHostedServer, codec

from ._peer import CODE, SERIAL, FakePlug, _mqtt_string, _read

START = f"<Request><DevSerial>{SERIAL}</DevSerial><Authorization/>"
OP = "TEST<&>"
HEAD = '<?xml version="1.0" encoding="utf-8"?><Request><OperationCode>TEST&lt;&amp;&gt;</OperationCode>'
ACK = "<Response><Result>0</Result></Response>"
ANSWER = '<Response><Result>0</Result><Algorithm Channel="1" Type="0" Value="5"/></Response>'
PICTURE_REQUEST = "/2000/20747"
# Invented flag value: its integer type, not its meaning, is the contract.
PICTURE_DATA = {
    "devSerial": SERIAL,
    "channel": 1,
    "alarmType": "motiondetect",
    "cloudEnable": 5,
    "alarmEnable": 1,
}


async def _connect(
    server: SelfHostedServer,
    device: FakePlug,
    profile: DeviceProfile | DevicePolicy = DeviceProfile.CAMERA_SETTINGS_TRIAL,
) -> None:
    server.add_device(SERIAL, CODE, profile=profile)
    device.auth_i_0102 = True
    await device.authenticate()
    assert await device.connect() == codec.CONNACK_ACCEPTED


async def _command(device: FakePlug, route: str, fields: str = "") -> int:
    assert device.reader and device.session_key
    first, payload = await _read(device.reader)
    assert first == 0x30
    prefix = _mqtt_string(f"/{SERIAL}/{route}".encode())
    assert payload.startswith(prefix)
    plain = client.decrypt(device.session_key, payload[len(prefix) :])
    size = int.from_bytes(plain[:2], "big")
    meta = json.loads(plain[2 : 2 + size])
    seq = meta.pop("Seq")
    assert type(seq) is int
    assert meta == {"CmdVer": "2.0", "isCrypto": 0, "Compress": ""}
    assert plain[2 + size :] == (HEAD + fields + "</Request>").encode()
    return seq


async def _send(
    device: FakePlug, topic: str, seq: int, body: str, role: object = 2, version: str = "v1.0.0"
) -> None:
    assert device.reader and device.writer and device.session_key
    meta = json.dumps({"CmdVer": version, "Seq": seq, "MsgType": role}).encode()
    cipher = client.encrypt(device.session_key, struct.pack(">H", len(meta)) + meta + body.encode())
    data = _mqtt_string(topic.encode()) + cipher
    # Retained QoS 0. PINGRESP confirms the previous message was processed.
    device.writer.write(b"\x31" + client.header(3, len(data))[1:] + data + b"\xc0\0")
    await device.writer.drain()
    assert await _read(device.reader) == (0xD0, b"")


async def _switch_command(device: FakePlug) -> int:
    assert device.reader and device.session_key
    first, payload = await _read(device.reader)
    req = codec.decode_publish(first, payload, device.session_key)
    assert req.topic == f"/{SERIAL}/1001/18699" and req.sequence is not None
    return req.sequence


def _switches(*pairs: tuple[int, int], special: bool = False) -> str:
    label = "" if special else "<Type>SWITCHENABLE</Type>"
    items = "".join(f'<Switch Channel="0" Type="{k}" Enable="{v}"/>' for k, v in pairs)
    return f"{START}{label}<Params>{items}</Params></Request>"


def _status(name: str, raw: str) -> str:
    return f'{START}<Status Type="{name}" Value={quoteattr(raw)}/></Request>'
