"""Offline Channel-99 recovery through the real worker and signed LBS frames."""

# ruff: noqa: SLF001

from collections.abc import Callable, Iterator
import hashlib
import json
from threading import Event
from typing import Any
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from pyezvizapi.client import EzvizClient
from pyezvizapi.cloud.endpoints import API_ENDPOINT_REFRESH_SESSION_ID, API_ENDPOINT_SERVER_INFO
from pyezvizapi.constants import FEATURE_CODE
from pyezvizapi.exceptions import EzvizPushFatalError, EzvizTokenPersistenceError
from pyezvizapi.push.longlink import codec
from pyezvizapi.push.longlink.session import Channel99Session
from tests.cloud.test_refresh_handoff import DESTINATION, SOURCE, handoff
from tests.push.test_channel99_client import response, token
from tests.push.test_longlink_auth import DEVICE, SESSION, Peer

REGISTER = "/v3/push/token"
MARKER = '[{"channel":99}]'
ORIGINAL = "synthetic-session"
ROTATED = "rotated-session"
ROTATION = {
    "meta": {"code": 200},
    "sessionInfo": {"sessionId": ROTATED, "refreshSessionId": "rotated-refresh"},
}
LbsRefusal = tuple[int, int]
HttpReply = Callable[[requests.PreparedRequest], requests.Response]


class PeerSocket:
    """Socket fake driving LbsConnection; successful exchanges use the negotiated token."""

    def __init__(
        self, peer: Peer, *, reject: LbsRefusal | None, on_reject: Callable[[], None]
    ) -> None:
        self.peer = peer
        self.reject = reject
        self.on_reject = on_reject
        self.pending = bytearray()
        self.closed = False

    def settimeout(self, _timeout):
        pass

    def shutdown(self, _mode):
        pass

    def close(self):
        self.closed = True

    def recv(self, size):
        data = bytes(self.pending[:size])
        del self.pending[:size]
        return data

    def sendall(self, frame):
        command = frame[0] >> 4
        if self.reject and command == self.reject[0]:
            self.peer.commands.append(command)
            version = 3 if command == 1 else 1
            reply = {1: 2, 3: 5, 4: 6, 7: 8}[command]
            payload = bytes([1, version, 0, self.reject[1]])
            self.on_reject()
        else:
            reply, payload = self.peer.exchange(frame)
        self.pending.extend(codec.header(reply, len(payload)) + payload)


class Replay:
    """Keep all network and persistence on test doubles."""

    def __init__(self, monkeypatch, saved, *, persist=None):
        self.saved = saved
        self.serial = f"MOBILE:ys7:{saved['user_id']}:{FEATURE_CODE}".encode()
        self.snapshots: list[dict[str, Any]] = []
        self.endpoints: list[tuple[str, int]] = []
        self.sockets: list[PeerSocket] = []
        self.peers: Iterator[tuple[str, LbsRefusal | None, Callable[[], None]]] = iter(())
        self.http_responses: Iterator[HttpReply] = iter(())
        self.http: list[requests.PreparedRequest] = []
        self.broker = Mock()
        self.owner = EzvizClient(token=saved, on_token_updated=persist or self.snapshots.append)
        self.push = self.owner.get_mqtt_client()
        monkeypatch.setattr("socket.create_connection", self.connect_socket)
        monkeypatch.setattr(Channel99Session, "_run_mqtt", self.broker)
        monkeypatch.setattr("pyezvizapi.push.mqtt.PushWorker.start", lambda _: None)
        monkeypatch.setattr(requests.Session, "send", self.send_http)
        self.push.connect()
        worker = self.push._push_worker
        assert worker is not None
        self.worker = worker
        monkeypatch.setattr(self.worker._stopped, "wait", lambda _: True)

    def prepare(self) -> None:
        session = self.worker.factory()
        assert isinstance(session, Channel99Session)
        assert session.prepare is not None
        session.prepare()

    def send_http(self, request, **opts):
        assert opts["allow_redirects"] is False
        self.http.append(request)
        return next(self.http_responses)(request)

    def connect_socket(self, address, **_kwargs):
        assert all(sock.closed for sock in self.sockets)
        self.endpoints.append(address)
        session_id, reject, on_reject = next(self.peers)
        assert self.owner.export_token()["session_id"] == session_id
        sock = PeerSocket(
            Peer(serial=self.serial, session_token=session_id), reject=reject, on_reject=on_reject
        )
        self.sockets.append(sock)
        return sock

    def script_http(self, *entries: tuple[str, str, dict[str, Any]]):
        def reply(host: str, path: str, body: dict[str, Any]) -> HttpReply:
            def send(request: requests.PreparedRequest) -> requests.Response:
                url = urlsplit(request.url or "")
                assert (url.hostname, url.path) == (host, path)
                return response(body)

            return send

        self.http_responses = iter(reply(*entry) for entry in entries)

    def script_lbs(
        self,
        *entries: tuple[str, LbsRefusal | None],
        on_reject: Callable[[], None] = lambda: None,
    ) -> None:
        self.peers = iter((session, failure, on_reject) for session, failure in entries)

    def commands(self):
        return [sock.peer.commands for sock in self.sockets]


def existing_state(saved, command=1):
    state = {"device_id": DEVICE.hex()}
    if command == 7:
        state.update(
            master_key=SESSION.hex(), session_hash=hashlib.sha256(ORIGINAL.encode()).hexdigest()
        )
    saved["push_state"] = state


@pytest.mark.parametrize("status", [1, 5])
@pytest.mark.parametrize("command", [1, 3, 7], ids=["auth-ii", "auth-iv-existing", "refresh-ii"])
def test_worker_recovers_explicit_session_rejection_without_allocating_device(
    monkeypatch, command, status
):
    saved = token()
    existing_state(saved, command)
    replay = Replay(monkeypatch, saved)
    replay.script_lbs((ORIGINAL, (command, status)), (ROTATED, None))

    def refresh(request):
        assert [urlsplit(r.url).path for r in replay.http] == [
            REGISTER,
            API_ENDPOINT_REFRESH_SESSION_ID,
        ]
        assert replay.sockets[0].closed
        assert request.headers["sessionId"] == ORIGINAL
        assert parse_qs(request.body)["refreshSessionId"] == ["synthetic-refresh"]
        assert replay.snapshots[-1]["push_register_json"] == MARKER
        return response(ROTATION)

    replay.http_responses = iter([lambda _: response({"meta": {"code": 200}}), refresh])
    replay.worker._run()
    replay.push.raise_if_failed()
    assert len(replay.http) == 2
    assert replay.commands() == [[1, 3] if command == 3 else [command], [1, 3, 10]]
    replay.broker.assert_called_once()
    assert replay.broker.call_args.args[0].device_id == DEVICE
    assert all(snap["push_state"]["device_id"] == DEVICE.hex() for snap in replay.snapshots)
    assert replay.snapshots[-2]["session_id"] == ROTATED  # saved before negotiating keys
    assert (
        replay.snapshots[-1]["push_state"]["session_hash"]
        == hashlib.sha256(ROTATED.encode()).hexdigest()
    )
    assert replay.owner._session.headers["sessionId"] == ROTATED


def test_rejection_before_creation_allows_one_allocation_after_refresh(monkeypatch):
    replay = Replay(monkeypatch, {**token(), "push_register_json": MARKER})
    replay.script_http((SOURCE, API_ENDPOINT_REFRESH_SESSION_ID, ROTATION))
    replay.script_lbs((ORIGINAL, (1, 5)), (ROTATED, None))
    replay.worker._run()
    replay.push.raise_if_failed()
    assert replay.commands() == [[1], [1, 4, 10]]
    assert [snap.get("push_state", {}).get("phase") for snap in replay.snapshots] == [
        None,
        "creation_pending",
        "authenticated",
    ]


@pytest.mark.parametrize("command,status", [(1, 6), (4, 1), (4, 5), (7, 6)])
def test_non_session_rejections_or_ambiguous_creation_remain_fatal(monkeypatch, command, status):
    saved = {**token(), "push_register_json": MARKER}
    if command == 7:
        existing_state(saved, command)
    replay = Replay(monkeypatch, saved)
    replay.script_lbs((ORIGINAL, (command, status)))
    replay.worker._run()
    with pytest.raises(EzvizPushFatalError, match=f"status {status}"):
        replay.push.raise_if_failed()
    assert len(replay.sockets) == 1 and not replay.http
    if command == 4:
        assert replay.snapshots[-1]["push_state"]["phase"] == "creation_pending"
        assert replay.commands() == [[1, 4]]
        replay.script_lbs((ORIGINAL, None))
        with pytest.raises(EzvizPushFatalError, match="no device identity"):
            replay.worker.factory().run(Event())
        assert len(replay.sockets) == 2
        assert replay.commands()[1] == []  # pending state never sends another AUTH-III


def test_repeated_rejection_after_recovery_stops_worker(monkeypatch):
    saved = {**token(), "push_register_json": MARKER}
    existing_state(saved)
    replay = Replay(monkeypatch, saved)
    replay.script_http((SOURCE, API_ENDPOINT_REFRESH_SESSION_ID, ROTATION))
    replay.script_lbs((ORIGINAL, (1, 1)), (ROTATED, (1, 5)))
    replay.worker._run()
    with pytest.raises(EzvizPushFatalError, match="status 5"):
        replay.push.raise_if_failed()
    assert replay.commands() == [[1], [1]]
    assert len(replay.http) == 1
    replay.broker.assert_not_called()


@pytest.mark.parametrize("status", [1, 5])
def test_registration_and_lbs_share_one_refresh_attempt(monkeypatch, status):
    saved = token()
    existing_state(saved)
    replay = Replay(monkeypatch, saved)
    replay.script_http(
        (SOURCE, REGISTER, {"meta": {"code": 401}}),
        (SOURCE, API_ENDPOINT_REFRESH_SESSION_ID, ROTATION),
    )
    replay.script_lbs((ROTATED, (1, status)))
    replay.worker._run()
    with pytest.raises(EzvizPushFatalError, match="rejected after refresh"):
        replay.push.raise_if_failed()
    assert replay.commands() == [[1]]
    assert len(replay.http) == 2
    assert replay.snapshots[-1]["push_register_json"] == MARKER
    replay.broker.assert_not_called()


@pytest.mark.parametrize("stop", [False, True], ids=["account-changed", "cancelled"])
def test_stale_identity_or_stop_blocks_recovery(monkeypatch, stop):
    saved = {**token(), "push_register_json": MARKER}
    existing_state(saved)
    replay = Replay(monkeypatch, saved)

    def supersede():
        if stop:
            replay.worker._stopped.set()
        else:
            saved["user_id"] = "other-account"

    replay.script_lbs((ORIGINAL, (1, 5)), on_reject=supersede)
    replay.worker._run()
    replay.push.raise_if_failed()
    assert len(replay.sockets) == 1 and not replay.http
    replay.broker.assert_not_called()


def test_worker_reuses_polling_rotation_instead_of_refreshing_again(monkeypatch):
    saved = {**token(), "push_register_json": MARKER}
    existing_state(saved)
    replay = Replay(monkeypatch, saved)
    replay.script_http((SOURCE, API_ENDPOINT_REFRESH_SESSION_ID, ROTATION))

    def rotate_polling() -> None:
        replay.owner.login()

    replay.script_lbs((ORIGINAL, (1, 1)), (ROTATED, None), on_reject=rotate_polling)
    replay.worker._run()
    replay.push.raise_if_failed()
    assert replay.commands() == [[1], [1, 3, 10]]
    replay.broker.assert_called_once()
    assert len(replay.http) == 1
    assert replay.snapshots[-2]["session_id"] == ROTATED


@pytest.mark.parametrize("failure", ["missing-refresh", "refused-refresh", "storage"])
def test_failed_recovery_never_opens_second_socket(monkeypatch, failure):
    saved = {**token(), "push_register_json": MARKER}
    existing_state(saved)
    persist = None
    if failure == "missing-refresh":
        saved.pop("rf_session_id")
    elif failure == "storage":
        persist = Mock(side_effect=OSError("offline store"))
    replay = Replay(monkeypatch, saved, persist=persist)
    refresh_payload = {"meta": {"code": 401}} if failure == "refused-refresh" else ROTATION
    replay.script_http((SOURCE, API_ENDPOINT_REFRESH_SESSION_ID, refresh_payload))
    replay.script_lbs((ORIGINAL, (1, 5)))
    replay.worker._run()
    with pytest.raises(EzvizTokenPersistenceError if persist else EzvizPushFatalError):
        replay.push.raise_if_failed()
    assert replay.commands() == [[1]]
    assert len(replay.http) == (0 if failure == "missing-refresh" else 1)
    if persist is not None:
        assert persist.call_args.args[0]["session_id"] == ROTATED


@pytest.mark.parametrize("reject_registration", [False, True])
def test_worker_uses_new_lbs_endpoint_after_region_handoff(monkeypatch, reject_registration):
    saved = token()
    existing_state(saved)
    replay = Replay(monkeypatch, saved)
    replay.script_http(
        (SOURCE, REGISTER, {"meta": {"code": 401 if reject_registration else 200}}),
        (SOURCE, API_ENDPOINT_REFRESH_SESSION_ID, handoff()),
        (DESTINATION, API_ENDPOINT_REFRESH_SESSION_ID, ROTATION),
        (
            DESTINATION,
            API_ENDPOINT_SERVER_INFO,
            {
                "meta": {"code": 200},
                "systemConfigInfo": {"pushDasDomain": "target-lbs.invalid", "pushDasPort": 8866},
            },
        ),
    )
    peers: list[tuple[str, LbsRefusal | None]] = [(ROTATED, None)]
    if not reject_registration:
        peers.insert(0, (ORIGINAL, (1, 1)))
    replay.script_lbs(*peers)
    replay.worker._run()
    replay.push.raise_if_failed()
    replay.broker.assert_called_once()
    assert replay.endpoints == ([] if reject_registration else [("example.invalid", 8777)]) + [
        ("target-lbs.invalid", 8866)
    ]
    assert len(replay.http) == 4
    assert replay.snapshots[-3]["api_url"] == DESTINATION
    assert "service_urls" not in replay.snapshots[-3]
    assert replay.commands()[-1] == [1, 3, 10]


def test_failed_post_handoff_discovery_retries_without_using_old_lbs_or_rotating_again(monkeypatch):
    saved = {**token(), "push_register_json": MARKER}
    existing_state(saved)
    replay = Replay(monkeypatch, saved)

    def offline(_request):
        assert replay.snapshots[-1]["api_url"] == DESTINATION
        assert "service_urls" not in replay.snapshots[-1]
        raise requests.ConnectionError("synthetic outage")

    replay.http_responses = iter(
        [
            lambda _: response(handoff()),
            lambda _: response(ROTATION),
            offline,
            lambda _: response(
                {"meta": {"code": 200}, "systemConfigInfo": {"pushDasDomain": "target-lbs.invalid"}}
            ),
        ]
    )
    replay.script_lbs((ORIGINAL, (1, 5)), (ROTATED, None))
    monkeypatch.setattr(replay.worker._stopped, "wait", Mock(side_effect=[False, True]))
    replay.worker._run()
    replay.push.raise_if_failed()
    assert replay.endpoints == [("example.invalid", 8777), ("target-lbs.invalid", 8666)]
    assert [urlsplit(r.url).hostname for r in replay.http] == [
        SOURCE,
        DESTINATION,
        DESTINATION,
        DESTINATION,
    ]
    assert [r.method for r in replay.http] == ["PUT", "PUT", "GET", "GET"]
    assert replay.commands() == [[1], [1, 3, 10]]
    replay.broker.assert_called_once()


@pytest.mark.parametrize("restore_from_disk", [False, True], ids=["reconnect", "restore"])
def test_connect_uses_committed_handoff_credentials_after_discovery_failed(
    monkeypatch, restore_from_disk
):
    saved = {**token(), "push_register_json": MARKER}
    existing_state(saved)
    replay = Replay(monkeypatch, saved)
    replay.http_responses = iter(
        [
            lambda _: response(handoff()),
            lambda _: response(ROTATION),
            Mock(side_effect=requests.ConnectionError("synthetic discovery outage")),
        ]
    )
    replay.script_lbs((ORIGINAL, (1, 5)))
    replay.worker._run()
    replay.push.raise_if_failed()
    snapshot = replay.snapshots[-1]
    assert snapshot["api_url"] == DESTINATION
    assert snapshot["session_id"] == ROTATED
    assert "service_urls" not in snapshot
    assert replay.endpoints == [("example.invalid", 8777)]
    replay.push.stop()
    if restore_from_disk:
        resumed = Replay(monkeypatch, json.loads(json.dumps(snapshot)))
    else:
        resumed = replay
        monkeypatch.setattr(
            "pyezvizapi.push.mqtt.PushWorker.start", lambda worker: worker._stopped.clear()
        )
        resumed.push.connect()

    http_before, endpoints_before = len(resumed.http), len(resumed.endpoints)
    resumed.script_http(
        (
            DESTINATION,
            API_ENDPOINT_SERVER_INFO,
            {"meta": {"code": 200}, "systemConfigInfo": {"pushDasDomain": "target-lbs.invalid"}},
        )
    )
    resumed.script_lbs((ROTATED, None))
    resumed.worker._run()
    resumed.push.raise_if_failed()
    assert [request.method for request in resumed.http[http_before:]] == ["GET"]
    assert resumed.http[-1].headers["sessionId"] == ROTATED
    assert resumed.endpoints[endpoints_before:] == [("target-lbs.invalid", 8666)]
    assert resumed.snapshots[-2]["service_urls"]["pushDasDomain"] == "target-lbs.invalid"
    resumed.broker.assert_called_once()
    assert resumed.broker.call_args.args[0].device_id == DEVICE


@pytest.mark.parametrize("previous_marker", [None, '[{"channel":1}]'])
def test_updates_registration_once_across_reconnect_and_token_restore(monkeypatch, previous_marker):
    saved = token()
    if previous_marker is not None:
        saved["push_register_json"] = previous_marker
    replay = Replay(monkeypatch, saved)
    replay.script_http((SOURCE, REGISTER, {"meta": {"code": 200}}))
    replay.prepare()
    replay.prepare()
    persisted = json.loads(json.dumps(replay.snapshots[-1]))
    restored = Replay(monkeypatch, persisted)
    restored.prepare()
    assert len(replay.http) == 1 and not restored.http
    assert len(replay.snapshots) == 1 and not restored.snapshots
    assert saved["push_register_json"] == MARKER == persisted["push_register_json"]
