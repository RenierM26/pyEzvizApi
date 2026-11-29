"""Independent ARMv7 vectors and a loopback-only legacy V2 exchange."""

from dataclasses import replace
from functools import partial
from ipaddress import IPv4Address
import json
from pathlib import Path
import socket
import struct

import pytest

from pyezvizapi.streaming.cloud._tts_v2 import (
    V2Control,
    V2TalkError,
    V2TalkFrame,
    V2TcpAudio,
    V2UdpAudio,
    V2UdpMapping,
    V2UdpOffer,
    build_v2_talk_keepalive,
    build_v2_talk_start,
    build_v2_talk_start_ack,
    build_v2_talk_stop,
    build_v2_udp_binding_probe,
    parse_v2_audio_offer,
    parse_v2_talk_provisional,
    parse_v2_talk_reply,
    parse_v2_udp_binding_reply,
    read_v2_talk_frame,
)

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "stream"
_VECTORS = json.loads((_FIXTURES / "tts_v2_binding_armv7_vectors.json").read_text())
_AUDIO = (
    b'<audio><media_num>1</media_num><media_des><item encode="7" sample="2"'
    b' bitrate="32000" tracks="1" payload="97"/></media_des></audio>'
)
_HOST = "127.0.0.1"
_TIMEOUT = 2.0


def _frame(kind, sequence, selector, body):
    return struct.pack("!BBHHH", 0x24, kind, len(body), sequence, selector) + body


def _tcp_receive(sock):
    frame = read_v2_talk_frame(sock.recv)
    assert frame is not None
    return frame


def _read_frame(wire):
    def recv(size):
        nonlocal wire
        part, wire = wire[:size], wire[size:]
        return part

    frame = read_v2_talk_frame(recv)
    assert frame is not None
    assert not wire
    return frame


def _provisional(case):
    return _read_frame(bytes.fromhex(case["wire"]))


def _parse_provisional(frame, case):
    return parse_v2_talk_provisional(
        frame, expected_sequence=case["sequence"], expected_request_stamp=case["stamp"]
    )


@pytest.mark.parametrize("case", _VECTORS, ids=lambda row: str(row["route"]))
def test_native_provisional_and_datagram_vectors(case):
    reply = _parse_provisional(_provisional(case), case)
    assert reply.sequence == case["sequence"]
    assert reply.session_id == case["session"].encode()
    assert reply.request_stamp == case["stamp"]
    assert reply.delay == case["delay"]
    assert reply.udp == V2UdpOffer(
        case["route"], case["label"].encode(), case["address_type"], case["address"], case["rtp_port"]
    )
    assert reply.udp.rtcp_port == case["rtp_port"] + 1
    assert build_v2_udp_binding_probe(reply.udp).hex() == case["probe"]
    assert parse_v2_udp_binding_reply(bytes.fromhex(case["reply"]), route_id=case["route"]) == (
        V2UdpMapping(IPv4Address(case["mapped_addr"]), case["mapped_port"])
    )
    assert "route_label" not in repr(reply.udp)
    assert case["session"] not in repr(reply)
    assert case["address"] not in repr(reply)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("kind", 2),
        ("selector", V2Control.START_REPLY),
        ("sequence", 65535),
        ("body", b"\x0a\x00"),
        ("body", b"\x00" * 4097),
    ],
)
def test_reject_wrong_or_incomplete_provisional(field, value):
    case = _VECTORS[0]
    with pytest.raises(V2TalkError):
        _parse_provisional(replace(_provisional(case), **{field: value}), case)


def test_provisional_not_a_final_accept_or_a_different_start():
    case = _VECTORS[0]
    frame = _provisional(case)
    with pytest.raises(V2TalkError, match="timestamp"):
        _parse_provisional(frame, {**case, "stamp": 1})
    with pytest.raises(V2TalkError, match="Unmatched"):
        parse_v2_talk_reply(
            frame, expected_sequence=case["sequence"], expected_command=V2Control.START_REPLY
        )


def _proto_blob(tag, value):
    # Fixture builder independent of the SDK encoder, bounded to two length octets.
    size = len(value)
    assert 1 <= tag <= 15 and size < 16384
    prefix = bytes((size,)) if size < 128 else bytes((0x80 | (size & 0x7F), size >> 7))
    return bytes((tag << 3 | 2,)) + prefix + value


def _offer(session, transport):
    return (
        b"<session><session_info " + session + b"/><transport_info " + transport + b"/></session>"
    )


_SESSION = b'ssn_des="synthetic" session_id="123"'
_TRANSPORT = b'transport="2" addr_type="3" port="23002"'


def _provisional_with_media(xml):
    body = b"\x0a\x01s\x18\x01" + _proto_blob(4, xml) + b"\x28\x00\x30\x00"
    return V2TalkFrame(0, 200, 0x1F6, body)


@pytest.mark.parametrize(
    "xml",
    [
        b"<audio/>",
        b"<session/>",
        b'<!DOCTYPE session [<!ENTITY a "sensitive">]><session/>',
        _offer(_SESSION, _TRANSPORT).replace(b"123", b"16777216"),
        _offer(_SESSION, _TRANSPORT).replace(b"123", b"-1"),
        _offer(_SESSION, _TRANSPORT).replace(b"123", b"4294967296"),
        _offer(_SESSION, _TRANSPORT).replace(b"23002", b"65535"),
        _offer(_SESSION, _TRANSPORT).replace(b"23002", b"0"),
        _offer(_SESSION, _TRANSPORT).replace(b'transport="2"', b'transport="1"'),
        _offer(_SESSION, _TRANSPORT).replace(b'addr_type="3"', b'addr_type="2"'),
        _offer(_SESSION, _TRANSPORT).replace(b'addr_type="3"', b'addr_type="1"'),
        _offer(_SESSION, _TRANSPORT).replace(b"synthetic", b"x" * 129),
        _offer(_SESSION, _TRANSPORT).replace(b"synthetic", b"x&#10;y"),
        _offer(_SESSION, _TRANSPORT).replace(b"synthetic", b""),
        _offer(_SESSION, _TRANSPORT + b' addr="a b"'),
        _offer(_SESSION, _TRANSPORT + b' addr="' + b"x" * 254 + b'"'),
        _offer(_SESSION, _TRANSPORT).replace(b"</session>", b"<transport_info/></session>"),
    ],
)
def test_reject_invalid_udp_offer(xml):
    with pytest.raises(V2TalkError):
        parse_v2_talk_provisional(
            _provisional_with_media(xml), expected_sequence=200, expected_request_stamp=0
        )


def test_offer_can_name_the_current_signal_peer_without_address():
    reply = parse_v2_talk_provisional(
        _provisional_with_media(_offer(_SESSION, _TRANSPORT)),
        expected_sequence=200,
        expected_request_stamp=0,
    )
    assert reply.udp.address_type == 3
    assert reply.udp.advertised_address == ""


@pytest.mark.parametrize(
    "label",
    [b"", b"space here", b"line\nbreak", b"null\0byte", b"\xff", b"x" * 129, "string"],
)
def test_probe_never_emits_out_of_subset_labels(label):
    with pytest.raises(V2TalkError):
        build_v2_udp_binding_probe(V2UdpOffer(42, label, 3, "", 1234))


@pytest.mark.parametrize(
    ("position", "value"),
    [
        (3, 1), (4, 0), (5, 0x11), (7, 0x0B), (8, 0), (12, 0),
        (24, 0x80), (25, 0x22), (27, 7), (28, 1), (29, 2),
    ],
)
def test_binding_reply_refuses_wrong_envelope(position, value):
    case = _VECTORS[1]
    reply = bytearray.fromhex(case["reply"])
    assert reply[position] != value
    reply[position] = value
    with pytest.raises(V2TalkError):
        parse_v2_udp_binding_reply(bytes(reply), route_id=case["route"])


def test_binding_reply_refuses_wrong_route_trailing_bytes_or_zero_port():
    case = _VECTORS[1]
    wire = bytes.fromhex(case["reply"])
    with pytest.raises(V2TalkError, match="Unmatched"):
        parse_v2_udp_binding_reply(wire, route_id=case["route"] + 1)
    for bad in (wire + b"\x00", wire[:-1], wire[:30] + b"\x21\x12" + wire[32:]):
        with pytest.raises(V2TalkError):
            parse_v2_udp_binding_reply(bad, route_id=case["route"])


def _final_start(sequence, session, stamp):
    body = (
        b"\x08\x00" + _proto_blob(2, session) + b"\x20\x01"
        + _proto_blob(5, _AUDIO) + bytes((0x30, stamp, 0x38, 1))
    )
    return _frame(0, sequence, 0x1F5, body)


def _peer_reply(command, sequence, session, stamp):
    return _frame(
        0, sequence, command, b"\x08\x00" + _proto_blob(2, session) + bytes((0x20, stamp, 0x28, 1))
    )


def _receive_from(sock, wire):
    data, address = sock.recvfrom(4097)
    assert data == wire
    assert address[0] == _HOST


def _udp_exchange(pairs, signal, server):
    # The only sockets involved were bound explicitly to loopback. The
    # native vector contains a documentation IP, not a socket destination.
    case = _VECTORS[1]
    server.sendall(bytes.fromhex(case["wire"]))
    pending = _parse_provisional(_tcp_receive(signal), case)
    assert pending.udp.advertised_address != _HOST
    probe = build_v2_udp_binding_probe(pending.udp)
    for sender, responder in pairs:
        sender.send(probe)
        _receive_from(responder, bytes.fromhex(case["probe"]))

    # The provisional ACK is separate from any result of the UDP probes.
    signal.sendall(build_v2_talk_start_ack(pending.sequence, pending.session_id, delay=0))
    ack = _tcp_receive(server)
    assert ack.selector == V2Control.START_ACK
    assert ack.body == _proto_blob(1, pending.session_id) + b"\x10\x00"
    for sender, responder in pairs:
        responder.sendto(bytes.fromhex(case["reply"]), sender.getsockname())
        mapping = parse_v2_udp_binding_reply(sender.recv(4097), route_id=pending.udp.route_id)
        assert mapping == V2UdpMapping(IPv4Address(case["mapped_addr"]), case["mapped_port"])
    return pending


def _keepalive_and_close(signal, server, session):
    signal.sendall(build_v2_talk_keepalive(10, session, b"", request_stamp=13))
    assert _tcp_receive(server).selector == V2Control.KEEPALIVE
    server.sendall(_peer_reply(V2Control.KEEPALIVE_REPLY, 10, session, 13))
    assert parse_v2_talk_reply(
        _tcp_receive(signal), expected_command=V2Control.KEEPALIVE_REPLY,
        expected_sequence=10, expected_session_id=session,
    ).status == 0
    signal.sendall(build_v2_talk_stop(11, session, b"", reason=0, request_stamp=15))
    stop = _tcp_receive(server)
    assert (stop.selector, stop.sequence) == (V2Control.STOP, 11)
    server.sendall(_peer_reply(V2Control.STOP_REPLY, 11, session, 15))
    received = parse_v2_talk_reply(
        _tcp_receive(signal), expected_command=V2Control.STOP_REPLY,
        expected_sequence=11, expected_session_id=session,
    )
    assert received.status == 0
    assert received.request_stamp == 15
    signal.shutdown(socket.SHUT_WR)
    assert read_v2_talk_frame(server.recv) is None
    server.shutdown(socket.SHUT_WR)
    assert read_v2_talk_frame(signal.recv) is None


@pytest.mark.parametrize("udp_selected", [False, True], ids=["tcp-audio", "udp-audio"])
def test_loopback_v2_start_audio_both_ways_keepalive_and_acknowledged_stop(udp_selected):
    """Real local sockets, synthetic relay, no live camera or credentials."""

    udp_socket = partial(socket.socket, socket.AF_INET, socket.SOCK_DGRAM)
    with (
        socket.socket() as listener,
        udp_socket() as client,
        udp_socket() as relay,
        udp_socket() as rtcp_client,
        udp_socket() as rtcp_relay,
    ):
        for sock in (listener, client, relay, rtcp_client, rtcp_relay):
            sock.bind((_HOST, 0))
            sock.settimeout(_TIMEOUT)
        listener.listen(1)
        client.connect(relay.getsockname())
        rtcp_client.connect(rtcp_relay.getsockname())
        with socket.create_connection(listener.getsockname(), timeout=_TIMEOUT) as signal:
            accepted, _ = listener.accept()
            with accepted as server:
                server.settimeout(_TIMEOUT)
                case = _VECTORS[1]
                start_seq, stamp = case["sequence"], case["stamp"]
                session = case["session"].encode()
                signal.sendall(build_v2_talk_start(
                    start_seq, b"tts://synthetic.invalid/talk", _AUDIO, request_stamp=stamp
                ))
                request = _tcp_receive(server)
                assert (request.selector, request.sequence) == (V2Control.START, start_seq)
                pending = (
                    _udp_exchange(((client, relay), (rtcp_client, rtcp_relay)), signal, server)
                    if udp_selected else None
                )
                response = _final_start(start_seq, session, stamp)
                for chunk in (response[:3], response[3:8], response[8:]):
                    server.sendall(chunk)
                start = parse_v2_talk_reply(
                    _tcp_receive(signal), expected_command=V2Control.START_REPLY,
                    expected_sequence=start_seq,
                    expected_session_id=pending.session_id if pending is not None else None,
                )
                assert start.status == 0
                assert start.session_id == session
                assert start.request_stamp == stamp
                offer = parse_v2_audio_offer(start.media_info)
                assert offer.payload == 97
                signal.sendall(build_v2_talk_start_ack(start_seq, start.session_id, delay=1))
                assert _tcp_receive(server).body == _proto_blob(1, session) + b"\x10\x01"

                uplink, downlink = b"synthetic uplink", b"synthetic downlink"
                if pending is not None:
                    up = V2UdpAudio(offer.payload, 42, 80, 1, uplink)
                    wire = up.encode(route_id=pending.udp.route_id)
                    client.send(wire)
                    routed, sender = relay.recvfrom(4097)
                    assert V2UdpAudio.decode(
                        routed, route_id=pending.udp.route_id, payload_type=offer.payload
                    ).payload == uplink
                    relay.sendto(
                        V2UdpAudio(offer.payload, 6, 88, 2, downlink).encode(route_id=pending.udp.route_id),
                        sender,
                    )
                    assert V2UdpAudio.decode(
                        client.recv(4097), route_id=pending.udp.route_id, payload_type=offer.payload
                    ).payload == downlink
                else:
                    signal.sendall(V2TcpAudio(42, offer.payload, uplink).encode())
                    assert _tcp_receive(server).body == uplink
                    server.sendall(_frame(2, 6, offer.payload, downlink))
                    assert V2TcpAudio.from_frame(
                        _tcp_receive(signal), expected_selector=offer.payload
                    ).payload == downlink

                _keepalive_and_close(signal, server, start.session_id)

    assert all(sock.fileno() == -1 for sock in (signal, server, client, relay, rtcp_client, rtcp_relay))
