"""No hardware: actual loopback TCP, synthetic native envelopes and mocked HTTPS."""

from __future__ import annotations

# ruff: noqa: PLR2004, SLF001 -- protocol constants and fault injection
import base64
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, asdict
from io import BytesIO
import json
from pathlib import Path
import re
import socket
from struct import pack, unpack
from threading import Event, Thread
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest
import requests

from pyezvizapi import EzvizClient, HcNetSdkLanEndpoint, HcNetSdkPurePythonClient
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming import talk
from pyezvizapi.streaming.cloud import _tts_legacy_io
from pyezvizapi.streaming.cloud._tts_codec import TtsAudioCode
from pyezvizapi.streaming.cloud._tts_legacy_io import LegacyTtsIO
from pyezvizapi.streaming.cloud._tts_media import TtsMediaAssembler
from pyezvizapi.streaming.cloud._tts_protection import (
    TtsLegacyProtection,
    _decode_data,
    _decode_request,
    _encode_data,
    _encode_request,
)
from pyezvizapi.streaming.cloud._tts_session import TtsSessionCancelled
from pyezvizapi.streaming.local.ecdh import parse_ezviz_local_sdk_ecdh_handshake_packet

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")
COMMAND = ec.derive_private_key(11, ec.SECP256R1())
DEVICE = ec.derive_private_key(19, ec.SECP256R1())
DEVICE_KEY = bytes(range(32, 64))
TOKEN = "SYNTHETIC-TALK-TOKEN"
SERIAL = "CAMERA-A"


def _pub(key):
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _inventory():
    return {
        "meta": {"code": 200},
        "deviceInfos": [{"deviceSerial": SERIAL, "supportExt": {"964": "0"}}],
        "resourceInfos": [{"deviceSerial": SERIAL, "localIndex": 1, "resourceId": "resource-a"}],
        "TTS": {SERIAL: {"domain": "relay.ezvizlife.com", "port": 9000}},
        "VTM": {
            "resource-a": {
                "publicKey": {
                    "version": 1,
                    "key": base64.b64encode(_pub(COMMAND)).decode(),
                }
            }
        },
    }


@pytest.fixture
def account(monkeypatch):
    client = EzvizClient(
        token={
            "api_url": "apiieu.ezvizlife.com",
            "session_id": "SYNTHETIC-ACCOUNT-TOKEN",
            "rf_session_id": "SYNTHETIC-REFRESH",
            "username": "SYNTHETIC-USER",
        }
    )
    state = {"calls": [], "payload": _inventory(), "during_token": None, "token_status": 200}

    def send(http, request, **kwargs):
        state["calls"].append((request, kwargs))
        assert kwargs["verify"] is True and not http.trust_env
        response = requests.Response()
        response.status_code = 200
        response.url = request.url
        response.request = request
        if request.method == "POST":
            assert request.url == "https://apiieu.ezvizlife.com/api/user/token/get"
            assert request.body == "count=1"
            if state["during_token"]:
                state["during_token"]()
            response.status_code = state["token_status"]
            payload = {"resultCode": "0", "tokenArray": [TOKEN]}
        else:
            assert SERIAL in request.url
            payload = state["payload"]
        response._content = json.dumps(payload).encode()
        monkeypatch.setattr(response, "_content_consumed", True)
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    monkeypatch.setattr(client, "login", Mock(side_effect=AssertionError("No auto login")))
    yield client, state
    client._session.close()


def _read(connection, size):
    out = bytearray()
    while len(out) < size:
        piece = connection.recv(size - len(out))
        if not piece:
            raise EOFError
        out.extend(piece)
    return bytes(out)


def _record(connection):
    header = _read(connection, 16)
    kind, selector, status, size = unpack("!IIII", header)
    assert size < 65536
    return kind, selector, status, _read(connection, size)


def _frame(kind, selector, status, body):
    return pack("!IIII", kind, selector, status, len(body)) + body


@contextmanager
def peer(monkeypatch, *, behavior="normal", codec=1, inbound=b"R" * 160, start_header=None):  # noqa: PLR0915 - finite synthetic protocol peer
    """Independent wire reader/writer; distinct directional audio, real crypto."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(2)
    address = listener.getsockname()
    state: dict[str, Any] = {
        "errors": [],
        "audio": [],
        "commands": [],
        "start": None,
        "dialed": [],
        "finished": Event(),
        "accepted": Event(),
        "send_times": [],
        "stop_times": [],
        "no_plain_token": False,
    }

    def dial(host, port, deadline):
        assert (host, port) == ("relay.ezvizlife.com", 9000)
        assert deadline > time.monotonic()
        state["dialed"].append((host, port))
        return socket.create_connection(address, timeout=2)

    monkeypatch.setattr(talk, "_connect_relay", dial)

    def serve():  # noqa: PLR0912, PLR0915 - explicit synthetic failure branches
        try:
            with listener.accept()[0] as connection:
                connection.settimeout(2)
                kind, selector, status, body = _record(connection)
                assert (kind, selector, status) == (5, 4, 0)
                state["no_plain_token"] = TOKEN.encode() not in body
                request = parse_ezviz_local_sdk_ecdh_handshake_packet(body)
                assert request is not None
                client_key = request.peer_public_key_der
                command_key, plain = _decode_request(COMMAND, client_key, 1, body)
                state["start"] = json.loads(plain)
                assert TOKEN in state["start"]["url"]
                assert "&talktype=1&devecdh=1&tls=0" in state["start"]["url"]
                embedded = _encode_request(
                    DEVICE,
                    client_key,
                    9,
                    command_key if behavior == "same_key" else DEVICE_KEY,
                    b"",
                )
                metadata = b"audio_code_value=" + str(codec).encode() + b";ecdh="
                metadata += base64.b64encode(embedded) + b";"
                if behavior in {"native_metadata", "native_without_device_key"}:
                    metadata = b"restult: ok;audio_code_type: AAC;audio_code_value=7;"
                    if behavior == "native_metadata":
                        metadata += b"ecdh=" + base64.b64encode(embedded)
                start = _frame(6, 1, 0, _encode_data(command_key, 1, metadata))
                if behavior == "plain_start":
                    start = _frame(2, 1, 0, b"audio_code_value=1;")
                if behavior == "wrong_status":
                    start = _frame(6, 1, 6, b"redirect")
                if start_header is not None:
                    connection.sendall(pack("!IIII", *start_header))
                    return
                if behavior == "partial_start_header":
                    connection.sendall(start[:8])
                    return
                # Exercise arbitrary fragmentation at the native envelope boundary.
                for offset in range(0, len(start), 7):
                    connection.sendall(start[offset : offset + 7])
                state["accepted"].set()
                if behavior == "plain_audio":
                    connection.sendall(_frame(3, 0x4100, 0, b"X" * 160))
                elif behavior == "oversize":
                    connection.sendall(pack("!IIII", 7, 0x4100, 0, 9999999))
                elif behavior == "truncated":
                    connection.sendall(_frame(7, 0x4100, 0, b"X" * 50)[:20])
                    return
                elif behavior in {"notification", "stop_reply", "wrong_control_key"}:
                    key = DEVICE_KEY if behavior == "wrong_control_key" else command_key
                    kind = 8 if behavior == "notification" else 6
                    connection.sendall(_frame(kind, 2, 9, _encode_data(key, 2, b"opaque-end")))
                elif behavior not in {"silent", "native_metadata", "native_without_device_key"}:
                    audio = _frame(
                        7,
                        0x4100,
                        9 if behavior == "audio_status" else 0,
                        _encode_data(DEVICE_KEY, 2, inbound),
                    )
                    connection.sendall(audio)
                    if behavior == "replay":
                        connection.sendall(audio)
                media_sequence, command_sequence = 1, 1
                while True:
                    try:
                        kind, selector, status, body = _record(connection)
                    except EOFError:
                        break
                    assert status == 0
                    if (kind, selector) == (7, 0x4100):
                        media_sequence, plain = _decode_data(DEVICE_KEY, media_sequence, body)
                        state["audio"].append(plain)
                        state["send_times"].append(time.monotonic())
                    else:
                        assert (kind, selector) == (5, 2)
                        command_sequence, plain = _decode_data(command_key, command_sequence, body)
                        state["commands"].append(plain)
                        state["stop_times"].append(time.monotonic())
                        assert plain.decode() + "&devecdh=1&tls=0" == state["start"]["url"]
        except (EOFError, BrokenPipeError, ConnectionResetError):
            # Failure-path clients may close before the synthetic peer finishes.
            pass
        except Exception as exc:
            state["errors"].append(exc)
        finally:
            state["finished"].set()

    worker = Thread(target=serve)
    worker.start()
    try:
        yield state
    finally:
        # Let accept consume an already queued connection before closing the
        # listener. Early token failures can close the client before this worker
        # is scheduled; closing here first races accept with EBADF.
        worker.join(3)
        listener.close()
        assert not worker.is_alive(), "Loopback peer leaked"
        assert not state["errors"]


def _prepare(client, **changes):
    return talk.open_talk(
        client,
        route="relay",
        serial=SERIAL,
        allow_legacy_relay=True,
        **changes,
    )


def test_opt_in_and_p2p_fail_before_network(account, monkeypatch):
    client, state = account
    dial = Mock(side_effect=AssertionError("Must not dial"))
    monkeypatch.setattr(talk, "_connect_relay", dial)
    with pytest.raises(ValueError, match="allow_legacy"):
        talk.open_talk(client, route="relay", serial=SERIAL)
    invalid_consents: tuple[Any, ...] = (1, "yes", False, None)
    for consent in invalid_consents:
        with pytest.raises(ValueError, match="allow_legacy"):
            talk.open_talk(client, route="relay", serial=SERIAL, allow_legacy_relay=consent)
    with pytest.raises(talk.TalkRouteIncompleteError, match="vendor-issued"):
        talk.open_talk(object(), route="p2p-dtls")  # type: ignore[arg-type]  # No client inspection.
    assert not state["calls"] and not dial.called


@pytest.mark.parametrize("operation", ["send", "receive"])
def test_audio_before_entry_finalizes_without_allowing_reentry(account, monkeypatch, operation):
    client, http = account
    session = _prepare(client)
    fetch = Mock(side_effect=AssertionError("Finalized session must not fetch metadata"))
    dial = Mock(side_effect=AssertionError("Finalized session must not dial"))
    monkeypatch.setattr(session._source, "fetch", fetch)
    monkeypatch.setattr(talk, "_connect_relay", dial)
    with pytest.raises(PyEzvizError, match="No active relay Talk session"):
        if operation == "send":
            session.send_audio(b"A" * 160)
        else:
            session.receive_audio()
    outcome = session.close_outcome
    assert outcome is not None and outcome.finalized and outcome.local_closed
    assert outcome.primary_failure == "failed"
    assert not outcome.start_response_accepted and not outcome.stop_attempted
    for _ in range(2):
        with pytest.raises(PyEzvizError, match="Create a new relay Talk session"):
            session.__enter__()
    closed_outcome = session.close()
    assert closed_outcome is outcome
    assert session._io is session._engine is session._receipt is None
    assert not session._owner.locked()
    fetch.assert_not_called()
    dial.assert_not_called()
    assert not http["calls"]


def test_status_and_local_dispatch(monkeypatch):
    client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint(serial=SERIAL, host="127.0.0.1"), "test")
    prepared = object()
    factory = Mock(return_value=prepared)
    monkeypatch.setattr(client, "open_talk", factory)
    assert talk.open_talk(client, route="local-direct", channel=2) is prepared
    factory.assert_called_once_with(voice_channel=2, timeout=5.0, duration_seconds=60.0)
    assert talk.talk_route_status("local-direct").protection == "trusted_lan_unencrypted_audio"
    assert (
        talk.talk_route_status("local-direct").hardware_qualification
        == "h9c_profile_cv310_send_receive_checked"
    )
    assert talk.talk_route_status("relay").hardware_qualification == "bc1c_aac_send_receive_checked"
    assert talk.talk_route_status("p2p-dtls").implementation == "incomplete"
    with pytest.raises(ValueError):
        talk.open_talk(client, route="auto")  # type: ignore[arg-type]  # Invalid route test.
    with pytest.raises(ValueError):
        talk.open_talk(client, route="local-direct", serial=SERIAL)


def test_native_metadata_control_only_start_and_stop(account, monkeypatch):
    client, http = account
    http["payload"]["resourceInfos"].append(
        {
            "deviceSerial": SERIAL,
            "resourceId": "device-row",
            "resourceType": 0,
            "localIndex": "0",
        }
    )
    session = _prepare(client)
    with peer(monkeypatch, behavior="native_metadata") as server:
        with session:
            assert session.audio_format is not None
            assert session.audio_format.codec == "aac"
        outcome = session.close_outcome
        assert outcome is not None
        assert outcome.start_response_accepted and outcome.stop_write_completed
        assert outcome.local_closed
        wait_completed = server["finished"].wait(1)
        assert wait_completed
    assert len(server["commands"]) == 1
    assert not server["audio"]


def test_native_reply_without_device_negotiation_never_falls_back(account, monkeypatch):
    client, _ = account
    session = _prepare(client)
    with peer(monkeypatch, behavior="native_without_device_key") as server:
        with pytest.raises(PyEzvizError, match="omitted device media negotiation") as caught:
            session.__enter__()
        assert "clear-media fallback is disabled" in str(caught.value)
        assert TOKEN not in str(caught.value) and SERIAL not in str(caught.value)
        assert caught.value.__suppress_context__ and caught.value.__cause__ is None
        outcome = session.close_outcome
        assert outcome is not None and outcome.local_closed
        assert not outcome.start_response_accepted
        assert not outcome.stop_attempted
        wait_completed = server["finished"].wait(1)
        assert wait_completed
    assert not server["audio"] and not server["commands"]


def test_shared_pacing_wait_rechecks_early_wakeup(account, monkeypatch):
    client, http = account
    session = _prepare(client)
    now = [100.0]
    waits = []
    session._next_send = 100.064
    clock = SimpleNamespace(monotonic=lambda: now[0])
    monkeypatch.setattr(talk, "time", clock)
    monkeypatch.setattr(_tts_legacy_io, "time", clock)

    def wait(delay):
        waits.append(delay)
        now[0] += delay / 2 if len(waits) == 1 else delay

    monkeypatch.setattr(session._cancelled, "wait", wait)
    session._wait_for_unit_end(101.0)
    assert waits == pytest.approx([0.064, 0.032])
    assert now[0] == pytest.approx(session._next_send)
    assert not http["calls"]


@pytest.mark.parametrize("cancel", [False, True])
def test_shared_pacing_wait_honors_deadline_and_cancellation(account, monkeypatch, cancel):
    client, http = account
    session = _prepare(client)
    now = [100.0]
    waits = []
    session._next_send = 100.064
    clock = SimpleNamespace(monotonic=lambda: now[0])
    monkeypatch.setattr(talk, "time", clock)
    monkeypatch.setattr(_tts_legacy_io, "time", clock)

    def wait(delay):
        waits.append(delay)
        if cancel:
            session.cancel()
        else:
            now[0] += delay

    monkeypatch.setattr(session._cancelled, "wait", wait)
    with pytest.raises(TtsSessionCancelled if cancel else TimeoutError):
        session._wait_for_unit_end(100.02)
    assert waits == pytest.approx([0.02])
    assert not http["calls"]


@pytest.mark.parametrize("codec", [1, 2])
def test_end_to_end_real_tcp_two_contexts_pacing_and_cleanup(account, monkeypatch, codec):
    client, http = account
    session = _prepare(client)
    assert not http["calls"] and session.audio_format is None
    with peer(monkeypatch, codec=codec) as server:
        with session:
            assert session.audio_format is not None
            assert session.audio_format.codec in {"pcm_mulaw", "pcm_alaw"}
            received_audio = session.receive_audio()
            assert received_audio == b"R" * 160
            session.send_audio(b"A" * 160)
            session.send_audio(b"B" * 160)
        finished = server["finished"].wait(2)
        assert finished
    assert server["audio"] == [b"A" * 160, b"B" * 160]
    assert len(server["commands"]) == 1 and server["no_plain_token"]
    assert server["send_times"][1] - server["send_times"][0] >= 0.015
    outcome = session.close_outcome
    assert outcome.finalized and outcome.local_closed
    assert outcome.start_response_accepted and outcome.stop_write_completed
    assert outcome.terminal_record is None  # Never claim STOP ACK.
    closed_outcome = session.close()
    assert closed_outcome is outcome
    assert len(http["calls"]) == 2
    with pytest.raises(PyEzvizError):
        session.__enter__()


@pytest.mark.parametrize("behavior", ["plain_start", "same_key", "wrong_status"])
def test_start_failure_no_audio_or_fallback(account, monkeypatch, behavior):
    client, _ = account
    session = _prepare(client)
    with (
        peer(monkeypatch, behavior=behavior) as server,
        pytest.raises(PyEzvizError, match="startup failed"),
    ):
        session.__enter__()
    assert not server["audio"] and not server["commands"]
    assert len(server["dialed"]) == 1
    assert session.close_outcome.local_closed


@pytest.mark.parametrize(
    "header",
    [
        (6, 1, 6, 8),
        (6, 1, 7, 0),
        (8, 3, 17, 8),
        (2, 1, 0, 8),
        (6, 2, 0, 8),
        (6, 1, 0, 0),
        (6, 1, 0, 0xFFFFFFFF),
        (0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 8),
    ],
)
def test_start_header_survives_refusal_without_body_read_or_retry(account, monkeypatch, header):
    client, http = account
    session = _prepare(client)
    assert session.start_response_header is None
    with peer(monkeypatch, start_header=header) as server:
        with pytest.raises(PyEzvizError, match="startup failed") as caught:
            session.__enter__()
        observed = session.start_response_header
        assert observed is not None
        assert tuple(asdict(observed).values()) == header
        assert f"kind={header[0]}, selector={header[1]}, status={header[2]}" in str(caught.value)
        assert f"body_length={header[3]}" in str(caught.value)
        assert "no fallback attempted" in str(caught.value)
        assert TOKEN not in str(caught.value) and SERIAL not in str(caught.value)
        assert caught.value.__suppress_context__ and caught.value.__cause__ is None
        with pytest.raises(FrozenInstanceError):
            observed.status = 0
        outcome = session.close()
        assert outcome.local_closed and not outcome.start_response_accepted
        assert not outcome.stop_attempted
        assert session.start_response_header is observed
        assert session._io is None and session._engine is None and session._receipt is None
        wait_completed = server["finished"].wait(1)
        assert wait_completed
    assert len(server["dialed"]) == 1 and len(http["calls"]) == 2
    assert not server["audio"] and not server["commands"]


def test_partial_start_header_does_not_invent_status(account, monkeypatch):
    client, _ = account
    session = _prepare(client)
    with peer(monkeypatch, behavior="partial_start_header") as server:
        with pytest.raises(PyEzvizError) as caught:
            session.__enter__()
        assert str(caught.value) == "Legacy relay Talk startup failed; no fallback attempted"
        assert session.start_response_header is None
        assert session.close_outcome.local_closed
    assert not server["audio"]


def test_success_header_not_replaced_by_media_or_failure(account, monkeypatch):
    client, _ = account
    session = _prepare(client)
    with peer(monkeypatch, behavior="replay"), session:
        observed = session.start_response_header
        assert observed is not None
        assert (observed.kind, observed.selector, observed.status) == (6, 1, 0)
        assert observed.body_length > 0
        received_audio = session.receive_audio()
        assert received_audio == b"R" * 160
        with pytest.raises(PyEzvizError):
            session.receive_audio()
        assert session.start_response_header is observed
    assert session.start_response_header is observed
    assert session.close_outcome.local_closed


@pytest.mark.parametrize("behavior", ["plain_audio", "oversize", "truncated", "replay"])
def test_invalid_media_closes_without_delivery_or_retry(account, monkeypatch, behavior):
    client, _ = account
    session = _prepare(client)
    with peer(monkeypatch, behavior=behavior) as server, session:
        if behavior == "replay":
            received_audio = session.receive_audio()
            assert received_audio == b"R" * 160
        with pytest.raises(PyEzvizError):
            session.receive_audio()
    assert not server["audio"]
    assert session.close_outcome.local_closed


def test_unbound_device_key_is_not_a_pin_or_identity_claim(account, monkeypatch):
    client, _ = account
    with peer(monkeypatch), _prepare(client) as session:
        # DEVICE != COMMAND; peer-provided key accepted only on legacy path.
        assert session.route.protection == "legacy_weak_integrity_unbound_device_key"
        received_audio = session.receive_audio()
        assert received_audio == b"R" * 160


def test_invalid_outbound_unit_never_sent(account, monkeypatch):
    client, _ = account
    with peer(monkeypatch) as server, _prepare(client) as session, pytest.raises(PyEzvizError):
        session.send_audio(b"truncated")
    assert not server["audio"] and session.close_outcome.local_closed


def test_unknown_codec_releases_accepted_start(account, monkeypatch):
    client, _ = account
    with peer(monkeypatch, codec=999) as server:
        session = _prepare(client)
        with pytest.raises(PyEzvizError, match="startup failed"):
            session.__enter__()
    assert not server["audio"]
    assert session.close_outcome.start_response_accepted
    assert session.close_outcome.stop_write_completed


def test_cancel_blocked_receive_has_no_leaked_owner(account, monkeypatch):
    client, _ = account
    errors = []
    with peer(monkeypatch, behavior="silent") as server:
        session = _prepare(client)
        session.__enter__()
        ready = Event()

        def receive():
            ready.set()
            try:
                session.receive_audio()
            except Exception as exc:
                errors.append(exc)

        worker = Thread(target=receive)
        worker.start()
        wait_completed = ready.wait(1) and server["accepted"].wait(1)
        assert wait_completed
        session.cancel()
        worker.join(2)
        assert not worker.is_alive()
        session.close()
    assert len(errors) == 1 and isinstance(errors[0], TtsSessionCancelled)
    assert session.close_outcome.local_closed


def test_receive_timeout_is_terminal(account, monkeypatch):
    client, _ = account
    with (
        peer(monkeypatch, behavior="silent"),
        _prepare(client) as session,
        pytest.raises(TimeoutError),
    ):
        session.receive_audio(timeout=0.05)
    assert session.close_outcome.local_closed


def test_changed_account_between_metadata_and_token_refused(account, monkeypatch):
    client, state = account
    state["during_token"] = lambda: client._token.update(session_id="DIFFERENT")
    # Use a socketpair without a protocol peer: no START may be sent.
    accepted = []
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()

    def dial(*args):
        sock = socket.create_connection(listener.getsockname())
        accepted.append(listener.accept()[0])
        return sock

    monkeypatch.setattr(talk, "_connect_relay", dial)
    session = _prepare(client)
    try:
        with pytest.raises(PyEzvizError):
            session.__enter__()
        accepted[0].settimeout(1)
        assert accepted[0].recv(1) == b""
    finally:
        for conn in accepted:
            conn.close()
        listener.close()
    assert session.close_outcome.local_closed


def test_cancel_before_start_has_no_http_or_dial(account, monkeypatch):
    client, state = account
    monkeypatch.setattr(talk, "_connect_relay", Mock(side_effect=AssertionError))
    session = _prepare(client)
    session.cancel()
    with pytest.raises(PyEzvizError):
        session.__enter__()
    assert not state["calls"] and session.close_outcome.local_closed


@pytest.mark.parametrize(
    "changes",
    [
        {"channel": 0},
        {"channel": True},
        {"timeout": 0},
        {"timeout": float("inf")},
        {"duration_seconds": 61},
        {"duration_seconds": True},
    ],
)
def test_invalid_options_before_io(account, changes):
    client, state = account
    with pytest.raises(ValueError):
        _prepare(client, **changes)
    assert not state["calls"]


def test_close_before_enter_is_permanent_and_has_no_io(account):
    client, state = account
    session = _prepare(client)
    outcome = session.close()
    assert outcome.local_closed and not state["calls"]
    with pytest.raises(PyEzvizError):
        session.__enter__()


@pytest.mark.parametrize("codec", [19, 20, 21])
def test_opus_receive_is_opaque_and_send_is_explicitly_unavailable(account, monkeypatch, codec):
    client, _ = account
    with (
        peer(monkeypatch, codec=codec, inbound=b"opaque-opus") as server,
        _prepare(client) as session,
    ):
        received_audio = session.receive_audio()
        assert received_audio == b"opaque-opus"
        with pytest.raises(PyEzvizError, match="packet-duration"):
            session.send_audio(b"not-verified-opus")
    assert not server["audio"]
    assert session.close_outcome.primary_failure == "failed"


def test_real_aac_preservation_and_final_unit_wait(account, monkeypatch):
    av = pytest.importorskip("av")
    encoded = BytesIO()
    with av.open(encoded, "w", format="adts") as output:
        stream = output.add_stream("aac", rate=16000)
        stream.layout, stream.bit_rate = "mono", 32000
        for value in (0.125, -0.25, 0.375):
            frame = av.AudioFrame(format="fltp", layout="mono", samples=1024)
            frame.sample_rate = 16000
            frame.planes[0].update(pack("<1024f", *([value] * 1024)))
            for packet in stream.encode(frame):
                output.mux(packet)
        for packet in stream.encode(None):
            output.mux(packet)
    assembler = TtsMediaAssembler(TtsAudioCode(7, "audio_code_value"))
    units = assembler.feed(encoded.getvalue())
    assembler.finish()
    assert len(units) >= 3 and len({u.payload for u in units}) > 1
    client, _ = account
    with (
        peer(monkeypatch, codec=7, inbound=units[-1].payload) as server,
        _prepare(client) as session,
    ):
        received_audio = session.receive_audio()
        assert received_audio == units[-1].payload
        for unit in units:
            session.send_audio(unit.payload)
        sent = time.monotonic()
    # Actual loopback records preserve encoder-produced units. Local wait only,
    # not a claim of a peer's playback or a network-delivery timing guarantee.
    assert time.monotonic() - sent >= 0.060
    assert server["audio"] == [u.payload for u in units]
    assert len(server["commands"]) == 1
    decoder = av.CodecContext.create("aac", "r")
    decoded = [f for data in server["audio"] for f in decoder.decode(av.Packet(data))]
    decoded.extend(decoder.decode(None))
    assert len(decoded) == len(units)
    assert all(f.samples == 1024 and f.sample_rate == 16000 for f in decoded)


@pytest.mark.parametrize("behavior", ["notification", "stop_reply"])
def test_nonempty_legacy_terminal_control_is_not_ack(account, monkeypatch, behavior):
    client, _ = account
    with peer(monkeypatch, behavior=behavior) as server, _prepare(client) as session:
        received_audio = session.receive_audio()
        assert received_audio is None
    outcome = session.close_outcome
    assert outcome.local_closed and not outcome.stop_attempted
    assert outcome.terminal_record.mode == "legacy_compatibility"
    assert outcome.terminal_record.status == 9
    assert not server["commands"]


@pytest.mark.parametrize("behavior", ["wrong_control_key", "audio_status"])
def test_wrong_context_and_status_refuse_media(account, monkeypatch, behavior):
    client, _ = account
    with (
        peer(monkeypatch, behavior=behavior),
        _prepare(client) as session,
        pytest.raises(PyEzvizError),
    ):
        session.receive_audio()
    assert session.close_outcome.local_closed
    assert session.close_outcome.primary_failure == "failed"


def test_expired_duration_closes_before_audio(account, monkeypatch):
    client, _ = account
    with peer(monkeypatch) as server, _prepare(client) as session:
        session._deadline = time.monotonic() - 1
        with pytest.raises(TimeoutError):
            session.send_audio(b"A" * 160)
    assert not server["audio"]
    assert session.close_outcome.primary_failure == "timeout"


def test_account_changed_after_start_refuses_audio(account, monkeypatch):
    client, _ = account
    with peer(monkeypatch) as server, _prepare(client) as session:
        client._token.update(session_id="CHANGED")
        with pytest.raises(PyEzvizError):
            session.send_audio(b"A" * 160)
    assert not server["audio"] and session.close_outcome.local_closed
    assert session.close_outcome.primary_failure == "failed"


@pytest.mark.parametrize("missing", ["ordinary_port", "key"])
def test_missing_metadata_never_dials_or_gets_stream_token(account, monkeypatch, missing):
    client, state = account
    if missing == "ordinary_port":
        state["payload"]["TTS"][SERIAL].pop("port")
    else:
        state["payload"]["VTM"].clear()
    dial = Mock(side_effect=AssertionError("Must not dial"))
    monkeypatch.setattr(talk, "_connect_relay", dial)
    session = _prepare(client)
    with pytest.raises(PyEzvizError):
        session.__enter__()
    assert not dial.called
    assert all(request.method != "POST" for request, _ in state["calls"])
    assert session.close_outcome.local_closed


def test_record_budget_counts_start_envelope(account, monkeypatch):
    client, _ = account
    monkeypatch.setattr(talk, "_MAX_RECORDS", 1)
    with peer(monkeypatch), _prepare(client) as session, pytest.raises(PyEzvizError):
        session.receive_audio()
    assert session.close_outcome.local_closed


def test_wire_budget_rejects_start_before_body(account, monkeypatch):
    client, _ = account
    monkeypatch.setattr(talk, "_MAX_WIRE_BYTES", 16)
    with peer(monkeypatch) as server, pytest.raises(PyEzvizError):
        _prepare(client).__enter__()
    assert not server["audio"] and not server["commands"]


def test_close_cancels_other_owner_then_collects_outcome(account, monkeypatch):
    client, _ = account
    errors = []
    with peer(monkeypatch, behavior="silent"):
        session = _prepare(client)
        session.__enter__()
        # Rendezvous inside actual transport read, not merely before calling it.
        entered = Event()
        original = session._io._read_exact

        def receive_exact(*args):
            entered.set()
            return original(*args)

        monkeypatch.setattr(session._io, "_read_exact", receive_exact)

        def receive():
            try:
                session.receive_audio()
            except Exception as exc:
                errors.append(exc)

        worker = Thread(target=receive)
        worker.start()
        wait_completed = entered.wait(1)
        assert wait_completed
        with pytest.raises(PyEzvizError, match="owner is busy"):
            session.send_audio(b"A" * 160)
        outcome = session.close()
        worker.join(2)
        assert not worker.is_alive()
    assert outcome.finalized and outcome.local_closed
    assert len(errors) == 1 and isinstance(errors[0], TtsSessionCancelled)
    assert outcome.primary_failure == "cancelled"


def test_stream_token_failure_has_no_start_or_sensitive_error(account, monkeypatch):
    client, state = account
    state["token_status"] = 401
    with peer(monkeypatch) as server, pytest.raises(PyEzvizError) as caught:
        _prepare(client).__enter__()
    assert server["start"] is None and not server["audio"]
    assert TOKEN not in str(caught.value) and "SYNTHETIC-ACCOUNT" not in str(caught.value)
    assert caught.value.__suppress_context__ and caught.value.__cause__ is None


@pytest.mark.parametrize("failure_type", [KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("explicit_close", [False, True])
def test_interrupted_final_pacing_closes_and_preserves_failure(
    account, monkeypatch, failure_type, explicit_close
):
    client, _ = account
    session = _prepare(client)
    failure = failure_type("synthetic caller interruption")
    with peer(monkeypatch, behavior="silent") as server:
        try:
            with pytest.raises(failure_type) as caught, session:
                session.send_audio(b"A" * 160)
                tcp = session._io._tcp
                protection = session._io._protection
                session._next_send = time.monotonic() + 1
                monkeypatch.setattr(session._cancelled, "wait", Mock(side_effect=failure))
                if explicit_close:
                    session.close()
            assert caught.value is failure
            outcome = session.close_outcome
            assert outcome is not None and outcome.finalized and outcome.local_closed
            assert outcome.primary_failure == "failed" and outcome.stop_write_completed
            assert session._io is session._engine is session._receipt is None
            assert tcp.fileno() == -1 and protection._private_key is None
            closed_outcome = session.close()
            assert closed_outcome is outcome
            finished = server["finished"].wait(1)
            assert finished
        finally:
            # A failing regression must not leak its synthetic peer/socket.
            session._next_send = 0
            session.cancel()
            session.close()
    assert server["audio"] == [b"A" * 160] and len(server["commands"]) == 1


def test_account_changed_during_send_pacing_refused(account, monkeypatch):
    client, _ = account
    with peer(monkeypatch) as server, _prepare(client) as session:
        session.send_audio(b"A" * 160)
        original = session._cancelled.wait

        def change_account(timeout):
            client._token.update(session_id="CHANGED-DURING-PACING")
            return original(timeout)

        monkeypatch.setattr(session._cancelled, "wait", change_account)
        # Pin a future pacing boundary so this never depends on host scheduling.
        session._next_send = time.monotonic() + 0.02
        with pytest.raises(PyEzvizError):
            session.send_audio(b"B" * 160)
    assert server["audio"] == [b"A" * 160]
    assert session.close_outcome.primary_failure == "failed"


def test_legacy_io_partial_write_closes_without_clear_retry():
    tcp = Mock(spec=socket.socket)
    tcp.send.side_effect = [5, OSError("synthetic partial write")]
    protection = TtsLegacyProtection(
        ec.derive_private_key(23, ec.SECP256R1()),
        _pub(COMMAND),
        None,
        1,
        1,
        allow_unbound_device_key=True,
    )
    io = LegacyTtsIO(tcp, protection, max_records=10, max_wire_bytes=10000)
    with pytest.raises(OSError):
        io.sendall(_frame(1, 4, 0, b"synthetic-start"), time.monotonic() + 1, Event())
    assert tcp.send.call_count == 2
    first_wire = tcp.send.call_args_list[0].args[0]
    assert unpack("!IIII", first_wire[:16])[:3] == (5, 4, 0)
    assert tcp.send.call_args_list[1].args[0] == first_wire[5:]
    tcp.close.assert_called_once()
    assert not protection.media_active and protection._private_key is None
    with pytest.raises(PyEzvizError):
        io.sendall(_frame(1, 4, 0, b"retry"), time.monotonic() + 1, Event())
    assert tcp.send.call_count == 2


def test_legacy_io_constructor_and_sticky_close_failure():
    tcp = Mock(spec=socket.socket)
    protection = TtsLegacyProtection(
        ec.derive_private_key(23, ec.SECP256R1()),
        _pub(COMMAND),
        None,
        1,
        1,
        allow_unbound_device_key=True,
    )
    tcp.setblocking.side_effect = OSError("setup failure")
    with pytest.raises(OSError):
        LegacyTtsIO(tcp, protection, max_records=10, max_wire_bytes=10000)
    tcp.close.assert_called_once()
    assert protection._private_key is None
    tcp = Mock(spec=socket.socket)
    io = LegacyTtsIO(tcp, protection, max_records=10, max_wire_bytes=10000)
    tcp.close.side_effect = OSError("close failure")
    with pytest.raises(OSError):
        io.close(time.monotonic())
    with pytest.raises(PyEzvizError, match="unconfirmed"):
        io.close(time.monotonic())
    tcp.close.assert_called_once()


@pytest.mark.parametrize("codec", ["pcm_mulaw", "pcm_alaw", "aac"])
def test_documented_clip_function_with_real_sdk_and_mocked_http(account, monkeypatch, codec):
    content = (Path(__file__).resolve().parents[2] / "docs" / "talk-routes.md").read_text()
    snippets = re.findall(r"```python\n(.*?)\n```", content, re.S)
    snippets = [snippet for snippet in snippets if "def send_legacy_g711_clip(" in snippet]
    assert len(snippets) == 1
    namespace: dict[str, Any] = {}
    exec(compile(snippets[0], "docs/talk-routes.md", "exec"), namespace)
    frames = [b"A" * 160, b"B" * 160]
    fn = namespace["send_legacy_g711_clip"]
    client, _ = account
    with peer(monkeypatch, codec={"pcm_mulaw": 1, "pcm_alaw": 2, "aac": 7}[codec]) as server:
        if codec == "aac":
            with pytest.raises(PyEzvizError, match="does not match"):
                fn(client, SERIAL, frames, codec="pcm_mulaw")
        else:
            outcome = fn(client, SERIAL, frames, codec=codec)
            assert outcome.finalized and outcome.local_closed and outcome.stop_write_completed
    assert server["audio"] == ([] if codec == "aac" else frames)
    assert len(server["commands"]) == 1
