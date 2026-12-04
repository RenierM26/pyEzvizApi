"""Offline HTTP acquisition tests with synthetic credentials and EC public keys."""

from __future__ import annotations

import base64
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
import json
from threading import Event
import traceback
from typing import NotRequired, TypedDict
from unittest.mock import Mock

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest
import requests

from pyezvizapi.client import EzvizClient
from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud import _tts_metadata as metadata
from pyezvizapi.streaming.cloud._tts_provisioning import require_same_tts_key_binding

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")
# Private token mutations below simulate concurrent/session lifecycle changes.
# ruff: noqa: SLF001


def _key(scalar: int = 1) -> str:
    der = (
        ec.derive_private_key(scalar, ec.SECP256R1())
        .public_key()
        .public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return base64.b64encode(der).decode()


def _inventory() -> dict:
    return {
        "meta": {"code": 200},
        "deviceInfos": [{"deviceSerial": "CAMERA-A", "supportExt": {"964": "3"}}],
        "resourceInfos": [
            {"deviceSerial": "CAMERA-A", "localIndex": 1, "resourceId": "resource-a"},
            {"deviceSerial": "CAMERA-A", "localIndex": "2", "resourceId": "resource-a2"},
        ],
        "TTS": {
            "CAMERA-A": {
                "domain": "relay.ezvizlife.com",
                "port": 9000,
                "tlsPort": 9443,
                "publicKey": {"version": 9, "key": _key(9)},
            }
        },
        "VTM": {
            "resource-a": {"publicKey": {"version": 1, "key": _key()}},
            "resource-a2": {"publicKey": {"version": 2, "key": _key(2)}},
        },
    }


class _HttpState(TypedDict):
    payload: dict[str, object]
    status: int
    now: int
    calls: list[tuple[requests.Session, requests.PreparedRequest, dict[str, object]]]
    responses: list[requests.Response]
    error: BaseException | None
    during: Callable[[], None] | None
    history: list[requests.Response]
    body: NotRequired[bytes]


@pytest.fixture
def harness(monkeypatch):
    """Patch the requests wire boundary, not the metadata fetch implementation."""
    client = EzvizClient(
        token={
            "api_url": "apiieu.ezvizlife.com",
            "session_id": "SYNTHETIC-SESSION-SECRET",
            "rf_session_id": "SYNTHETIC-REFRESH-SECRET",
            "username": "SYNTHETIC-ACCOUNT",
        }
    )
    monkeypatch.setattr(client, "login", Mock(side_effect=AssertionError("Must not log in")))
    state: _HttpState = {
        "payload": _inventory(),
        "status": 200,
        "now": 1000,
        "calls": [],
        "responses": [],
        "error": None,
        "during": None,
        "history": [],
    }

    def send(session, request, **kwargs):
        state["calls"].append((session, request, kwargs))
        if state["during"]:
            state["during"]()
        if state["error"]:
            raise state["error"]
        response = requests.Response()
        response.status_code = state["status"]
        response._content = (
            state["body"] if "body" in state else json.dumps(state["payload"]).encode()
        )
        # Requests exposes this runtime attribute, but its stubs omit it.
        monkeypatch.setattr(response, "_content_consumed", True)
        response.url = request.url
        response.request = request
        response.history = state["history"]
        monkeypatch.setattr(response, "close", Mock(wraps=response.close))
        state["responses"].append(response)
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    monkeypatch.setattr(metadata, "_now_ms", lambda: state["now"])
    yield client, metadata.TtsMetadataSource(client), state
    client._session.close()


def _fetch(source, **changes):
    args = {"serial": "CAMERA-A", "channel": 1, "max_age_ms": 1000}
    args.update(changes)
    return source.fetch(**args)


def test_actual_https_request_owns_trust_and_exact_selection(harness, monkeypatch):
    client, source, state = harness
    # Shared client transport and process environment must not weaken this path.
    client._session.verify = False
    client._session.trust_env = True
    client._session.proxies = {"https": "http://insecure.invalid"}
    client._session.headers["unrelated-secret"] = "not-for-this-request"
    monkeypatch.setenv("HTTPS_PROXY", "http://environment.invalid")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/not/a/trust/root")
    snapshot = _fetch(source)
    source.require_current(snapshot)
    assert snapshot.public_key_der == base64.b64decode(_key())
    assert snapshot.version == 1
    assert snapshot.channel == 1
    assert snapshot.resource_id == "resource-a"
    assert snapshot.received_at_ms == 1000
    assert snapshot.valid_until_ms == 2000
    assert len(state["calls"]) == 1
    session, request, kwargs = state["calls"][0]
    assert session is not client._session
    assert session.trust_env is False
    assert request.method == "GET"
    assert request.url == (
        "https://apiieu.ezvizlife.com/v3/userdevices/v1/resources/CAMERA-A?filter=TTS%2CVTM"
    )
    assert request.headers["sessionId"] == "SYNTHETIC-SESSION-SECRET"
    assert "unrelated-secret" not in request.headers
    assert kwargs["verify"] is True
    assert kwargs["allow_redirects"] is False
    assert kwargs["stream"] is True
    assert kwargs["proxies"] == {}
    assert 0 < kwargs["timeout"].total <= metadata._HTTP_TIMEOUT
    assert state["responses"][0].close.called
    client.login.assert_not_called()


@pytest.mark.parametrize("index", [0, "0"])
@pytest.mark.parametrize("resource_type", [0, "0"])
def test_device_level_resource_does_not_hide_selected_video_channel(harness, index, resource_type):
    """A scoped Husky inventory includes a device row alongside video channel 1."""
    _, source, state = harness
    state["payload"]["resourceInfos"].append(
        {
            "deviceSerial": "CAMERA-A",
            "localIndex": index,
            "resourceType": resource_type,
            "resourceId": "device-a",
        }
    )
    snapshot = _fetch(source)
    assert snapshot.resource_id == "resource-a"
    assert snapshot.channel == 1
    assert snapshot.public_key_der == base64.b64decode(_key())
    assert len(state["calls"]) == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"resourceType": 50},
        {"resourceType": "50"},
        {"resourceType": None},
        {"resourceType": False},
        {"resourceType": 0.0},
        {"resourceType": "00"},
        {"localIndex": "00"},
        {"localIndex": False},
        {"localIndex": 0.0},
        {"localIndex": "-1"},
        {"deviceSerial": "OTHER"},
        {"resourceId": "resource-a"},
        {"resourceId": " device-a"},
    ],
)
def test_device_level_resource_exception_preserves_identity_and_shape_checks(harness, changes):
    _, source, state = harness
    state["payload"]["resourceInfos"].append(
        {
            "deviceSerial": "CAMERA-A",
            "localIndex": "0",
            "resourceType": 0,
            "resourceId": "device-a",
            **changes,
        }
    )
    with pytest.raises(PyEzvizError):
        _fetch(source)


def test_device_level_resource_is_not_a_fallback_key_or_channel(harness):
    _, source, state = harness
    device = {
        "deviceSerial": "CAMERA-A",
        "localIndex": "0",
        "resourceType": 0,
        "resourceId": "device-a",
    }
    state["payload"]["resourceInfos"].append(device)
    state["payload"]["VTM"]["device-a"] = {"publicKey": {"version": 9, "key": _key(9)}}
    assert _fetch(source).public_key_der == base64.b64decode(_key())
    with pytest.raises(PyEzvizError):
        _fetch(source, channel=0)
    del state["payload"]["VTM"]["resource-a"]
    with pytest.raises(PyEzvizError):
        _fetch(source)


def test_duplicate_device_level_resources_remain_ambiguous(harness):
    _, source, state = harness
    state["payload"]["resourceInfos"].extend(
        {
            "deviceSerial": "CAMERA-A",
            "localIndex": "0",
            "resourceType": 0,
            "resourceId": resource_id,
        }
        for resource_id in ("device-a", "device-a-again")
    )
    with pytest.raises(PyEzvizError):
        _fetch(source)


def test_exact_channel_not_tts_or_neighbor_key(harness):
    _, source, _ = harness
    snapshot = _fetch(source, channel=2)
    assert snapshot.resource_id == "resource-a2"
    assert snapshot.public_key_der == base64.b64decode(_key(2))


@pytest.mark.parametrize("status", [301, 302, 307, 308, 401, 403, 404, 429, 500])
def test_non_200_no_redirect_login_or_fallback(harness, status):
    client, source, state = harness
    state["status"] = status
    with pytest.raises(PyEzvizError):
        _fetch(source)
    assert len(state["calls"]) == 1
    assert state["responses"][0].close.called
    client.login.assert_not_called()


@pytest.mark.parametrize("body", [b"not json SECRET", b"[]", b"null", b'{"meta":{"code":401}}'])
def test_bad_envelope_and_json_fail_closed(harness, body):
    _, source, state = harness
    state["body"] = body
    with pytest.raises(PyEzvizError):
        _fetch(source)


def test_redirect_history_refused(harness):
    _, source, state = harness
    state["history"] = [requests.Response()]
    with pytest.raises(PyEzvizError):
        _fetch(source)


def test_oversize_response_closed_and_rejected(harness):
    _, source, state = harness
    state["body"] = b" " * (metadata._BODY_LIMIT + 1)
    with pytest.raises(PyEzvizError):
        _fetch(source)
    assert state["responses"][0].close.called


@pytest.mark.parametrize(
    "field,value",
    [
        ("api_url", "relay.ezvizlife.com"),
        ("api_url", "apiieu.ezvizlife.com.attacker.invalid"),
        ("api_url", "apiieu.ezvizlife.com:443"),
        ("api_url", "https://apiieu.ezvizlife.com"),
        ("api_url", "user@apiieu.ezvizlife.com"),
        ("session_id", None),
        ("session_id", ""),
        ("session_id", "bad\r\nheader"),
    ],
)
def test_invalid_destination_or_session_never_sends(harness, field, value):
    client, source, state = harness
    client._token[field] = value
    with pytest.raises(PyEzvizError):
        _fetch(source)
    assert state["calls"] == []


@pytest.mark.parametrize(
    "changes",
    [
        {"serial": "../other"},
        {"serial": "A?filter=OTHER"},
        {"serial": ""},
        {"serial": "A/B"},
        {"channel": 0},
        {"channel": True},
        {"channel": "1"},
        {"max_age_ms": 0},
        {"max_age_ms": True},
        {"max_age_ms": 1.0},
    ],
)
def test_invalid_request_identity_never_sends(harness, changes):
    _, source, state = harness
    with pytest.raises(PyEzvizError):
        _fetch(source, **changes)
    assert state["calls"] == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("session_id", "NEW-SESSION"),
        ("rf_session_id", "NEW-REFRESH"),
        ("username", "NEW-ACCOUNT"),
        ("user_id", "NEW-USER"),
        ("api_url", "apiius.ezvizlife.com"),
        ("push_profile", "changed"),
    ],
)
def test_changed_account_epoch_revokes_then_requires_new_fetch(harness, field, value):
    client, source, state = harness
    selected = _fetch(source)
    client._token[field] = value
    with pytest.raises(PyEzvizError):
        source.require_current(selected)
    state["now"] += 100
    current = _fetch(source)
    source.require_current(current)
    assert selected.account_epoch != current.account_epoch
    with pytest.raises(PyEzvizError):
        require_same_tts_key_binding(selected, current, now_ms=state["now"])


def test_changed_epoch_during_fetch_never_issues_receipt(harness):
    client, source, state = harness
    state["during"] = lambda: client._token.update(session_id="CHANGED-IN-FLIGHT")
    with pytest.raises(PyEzvizError):
        _fetch(source)
    assert source._receipt is None


@pytest.mark.parametrize("now", [999, 2000, 2001])
def test_expired_or_future_receipt_revoked(harness, now):
    _, source, state = harness
    selected = _fetch(source)
    state["now"] = now
    with pytest.raises(PyEzvizError):
        source.require_current(selected)
    state["now"] = 1500
    with pytest.raises(PyEzvizError):
        source.require_current(selected)


def test_slow_acquisition_consumes_freshness(harness):
    _, source, state = harness
    state["during"] = lambda: state.update(now=2000)
    with pytest.raises(PyEzvizError):
        _fetch(source)
    assert source._receipt is None


def test_same_key_refresh_never_extends_old_receipt(harness):
    _, source, state = harness
    selected = _fetch(source)
    state["now"] = 1500
    current = _fetch(source)
    assert selected.account_epoch == current.account_epoch
    source.require_current(current)
    with pytest.raises(PyEzvizError):
        source.require_current(selected)
    state["now"] = 2000
    with pytest.raises(PyEzvizError):
        require_same_tts_key_binding(selected, current, now_ms=state["now"])


def test_reconstructed_receipt_or_other_issuer_is_not_authenticated(harness):
    client, source, _ = harness
    selected = _fetch(source)
    with pytest.raises(PyEzvizError):
        source.require_current(replace(selected))
    other = metadata.TtsMetadataSource(client)
    with pytest.raises(PyEzvizError):
        other.require_current(selected)


@pytest.mark.parametrize(
    "failure",
    [
        requests.exceptions.SSLError("SYNTHETIC-SESSION-SECRET"),
        requests.exceptions.ConnectionError("SYNTHETIC-SESSION-SECRET"),
        requests.exceptions.Timeout("SYNTHETIC-SESSION-SECRET"),
        TimeoutError("SYNTHETIC-SESSION-SECRET"),
    ],
)
def test_failed_fetch_revokes_and_traceback_suppresses_secret(harness, failure):
    _, source, state = harness
    selected = _fetch(source)
    state["error"] = failure
    with pytest.raises(PyEzvizError) as error:
        _fetch(source)
    trace = "".join(traceback.format_exception(error.type, error.value, error.tb))
    assert "SYNTHETIC-SESSION-SECRET" not in trace
    assert error.value.__suppress_context__
    with pytest.raises(PyEzvizError):
        source.require_current(selected)


@pytest.mark.parametrize(
    "case",
    [
        "device",
        "resource",
        "duplicate-device",
        "duplicate-channel",
        "aliased-resource",
        "embedded-vtm-device",
        "embedded-vtm-resource",
        "embedded-tts-device",
        "foreign-vtm",
        "foreign-tts",
        "deferred",
        "pagination",
        "missing-key",
        "wrong-key",
        "missing-selected-vtm",
        "missing-tts",
    ],
)
def test_mixed_incomplete_or_ambiguous_metadata_refused(harness, case):  # noqa: PLR0912
    _, source, state = harness
    payload = state["payload"]
    if case == "device":
        payload["deviceInfos"][0]["deviceSerial"] = "OTHER"
    elif case == "resource":
        payload["resourceInfos"][0]["deviceSerial"] = "OTHER"
    elif case == "duplicate-device":
        payload["deviceInfos"].append(deepcopy(payload["deviceInfos"][0]))
    elif case == "duplicate-channel":
        payload["resourceInfos"][1]["localIndex"] = 1
    elif case == "aliased-resource":
        payload["resourceInfos"][1]["resourceId"] = "resource-a"
    elif case == "embedded-vtm-device":
        payload["VTM"]["resource-a"]["deviceSerial"] = "OTHER"
    elif case == "embedded-vtm-resource":
        payload["VTM"]["resource-a"]["resourceId"] = "resource-a2"
    elif case == "embedded-tts-device":
        payload["TTS"]["CAMERA-A"]["deviceSerial"] = "OTHER"
    elif case == "foreign-vtm":
        payload["VTM"]["other-resource"] = payload["VTM"]["resource-a"]
    elif case == "foreign-tts":
        payload["TTS"]["OTHER"] = payload["TTS"]["CAMERA-A"]
    elif case == "deferred":
        payload["meta"]["moreInfo"] = {"VTM": "pending"}
    elif case == "pagination":
        payload["page"] = {"hasNext": True}
    elif case == "missing-key":
        del payload["VTM"]["resource-a"]["publicKey"]
    elif case == "wrong-key":
        payload["VTM"]["resource-a"]["publicKey"]["key"] = "invalid"
    elif case == "missing-selected-vtm":
        del payload["VTM"]["resource-a"]
    elif case == "missing-tts":
        del payload["TTS"]
    with pytest.raises(PyEzvizError):
        _fetch(source)


@pytest.mark.parametrize(
    "field,value",
    [
        ("key", _key(2)),
        ("version", 2),
        ("domain", "other.ezvizlife.com"),
        ("tlsPort", 9444),
    ],
)
def test_fresh_changes_require_new_binding_not_rotation(harness, field, value):
    _, source, state = harness
    selected = _fetch(source)
    if field in ("key", "version"):
        state["payload"]["VTM"]["resource-a"]["publicKey"][field] = value
    else:
        state["payload"]["TTS"]["CAMERA-A"][field] = value
    state["now"] = 1100
    current = _fetch(source)
    with pytest.raises(PyEzvizError):
        require_same_tts_key_binding(selected, current, now_ms=1100)


def test_representations_hide_account_device_key_and_relay(harness):
    _, source, _ = harness
    selected = _fetch(source)
    shown = repr(source) + repr(selected)
    for hidden in (
        "SYNTHETIC-SESSION-SECRET",
        "SYNTHETIC-REFRESH-SECRET",
        "SYNTHETIC-ACCOUNT",
        "CAMERA-A",
        "resource-a",
        "relay.ezvizlife.com",
        selected.account_epoch,
        _key(),
    ):
        assert hidden not in shown


def test_account_lock_is_held_during_http_worker(harness):
    client, source, state = harness
    acquired = []

    def attempt_mutation():
        locked = client._token_lock.acquire(blocking=False)
        acquired.append(locked)
        if locked:
            client._token_lock.release()

    state["during"] = attempt_mutation
    _fetch(source)
    assert acquired == [False]


def test_transport_recreation_revokes_even_with_identical_token(harness):
    client, source, _ = harness
    selected = _fetch(source)
    old_token = client.export_token()
    client.close_session()
    assert client.export_token() == old_token
    with pytest.raises(PyEzvizError):
        source.require_current(selected)
    current = _fetch(source)
    assert current.account_epoch != selected.account_epoch


def test_explicit_invalidation_handles_known_revocation_without_token_change(harness):
    _, source, _ = harness
    selected = _fetch(source)
    source.invalidate()
    with pytest.raises(PyEzvizError):
        source.require_current(selected)
    current = _fetch(source)
    assert current.account_epoch != selected.account_epoch


def test_successful_logout_transport_reset_revokes(harness):
    client, source, _ = harness
    selected = _fetch(source)
    assert client.logout()
    with pytest.raises(PyEzvizError):
        source.require_current(selected)


def test_neighbor_key_not_required_but_resource_identity_must_be_well_formed(harness):
    _, source, state = harness
    del state["payload"]["VTM"]["resource-a2"]
    source.require_current(_fetch(source))
    state["payload"]["resourceInfos"][1]["localIndex"] = "non-camera-channel"
    with pytest.raises(PyEzvizError):
        _fetch(source)


def test_active_profile_and_feature_are_used_and_bound(harness):
    client, source, state = harness
    selected = _fetch(source)
    client._feature_code = "f" * 32
    with pytest.raises(PyEzvizError):
        source.require_current(selected)
    _fetch(source)
    assert state["calls"][-1][1].headers["featureCode"] == "f" * 32
    assert state["calls"][-1][1].headers["eibLine"] == "ezviz"


def test_missing_receipt_is_not_trusted(harness):
    _, source, _ = harness
    with pytest.raises(PyEzvizError):
        source.require_current(None)


def test_expired_local_deadline_revokes_without_http(harness):
    client, source, state = harness
    selected = _fetch(source)
    # Parent scope entry succeeds; an already-expired local bound is
    # rejected before account state acquisition or another HTTP request.
    with (
        metadata.request_deadline(metadata.time.monotonic() + 10),
        pytest.MonkeyPatch.context() as patch,
    ):
        patch.setattr(metadata, "_HTTP_TIMEOUT", -1.0)
        with pytest.raises(PyEzvizError):
            _fetch(source)
    assert len(state["calls"]) == 1
    with pytest.raises(PyEzvizError):
        source.require_current(selected)
    client.login.assert_not_called()


@pytest.mark.parametrize(
    "original,ambiguous",
    [
        ('"deviceSerial": "CAMERA-A"', '"deviceSerial": "OTHER", "deviceSerial": "CAMERA-A"'),
        ('"code": 200', '"code": 401, "code": 200'),
        ('"TTS": {', '"TTS": {}, "TTS": {'),
        ('"version": 1', '"version": 255, "version": 1'),
        ('"version": 1', '"version": 1, "version": 1'),
        ('"code": 200', '"co\\u0064e": 401, "code": 200'),
        ('"localIndex": 1', '"localIndex": 2, "localIndex": 1'),
    ],
)
def test_duplicate_json_members_at_all_depths_revoke_receipt(harness, original, ambiguous):
    _, source, state = harness
    selected = _fetch(source)
    body = json.dumps(state["payload"])
    assert original in body
    state["body"] = body.replace(original, ambiguous, 1).encode()
    # Demonstrate that the ambiguous wire document would pass last-wins parsing.
    assert json.loads(state["body"]) == state["payload"]
    with pytest.raises(PyEzvizError) as caught:
        _fetch(source)
    assert caught.value.__suppress_context__
    assert state["responses"][-1].close.called
    assert source._receipt is None
    with pytest.raises(PyEzvizError):
        source.require_current(selected)


def test_invalidate_survives_exhausted_inherited_deadline(harness):
    _, source, _ = harness
    selected = _fetch(source)
    clock = [0.0]
    with pytest.raises(TimeoutError), metadata.request_deadline(1.0, monotonic=lambda: clock[0]):
        clock[0] = 2.0
        source.invalidate()  # Must revoke now, not raise before clearing trust.
        assert source._receipt is None
    with pytest.raises(PyEzvizError):
        source.require_current(selected)
    current = _fetch(source)
    assert current.account_epoch != selected.account_epoch
    source.require_current(current)


def test_invalidate_does_not_acquire_failing_account_lock(harness, monkeypatch):
    client, source, _ = harness
    selected = _fetch(source)
    failed_lock = Mock()
    failed_lock.acquire.side_effect = TimeoutError("SYNTHETIC-LOCK-SECRET")
    with monkeypatch.context() as patch:
        patch.setattr(client, "_token_lock", failed_lock)
        source.invalidate()
    failed_lock.acquire.assert_not_called()
    assert source._receipt is None
    with pytest.raises(PyEzvizError):
        source.require_current(selected)


@pytest.mark.parametrize("stage", ["http", "selection"])
def test_invalidate_while_fetch_holds_account_lock_cannot_republish(harness, monkeypatch, stage):
    _, source, state = harness
    selected = _fetch(source)
    paused, resume = Event(), Event()

    def block():
        paused.set()
        assert resume.wait(5), "Test acquisition was not released"

    if stage == "http":
        state["during"] = block
    else:
        select = metadata.select_tts_key_snapshot

        def blocked_selection(*args, **kwargs):
            receipt = select(*args, **kwargs)
            block()
            return receipt

        monkeypatch.setattr(metadata, "select_tts_key_snapshot", blocked_selection)
    with ThreadPoolExecutor(max_workers=2) as workers:
        acquisition = workers.submit(_fetch, source)
        try:
            assert paused.wait(5)
            # invalidate must not wait for the account lock held by acquisition.
            workers.submit(source.invalidate).result(timeout=1)
            assert source._receipt is None
        finally:
            resume.set()
        with pytest.raises(PyEzvizError):
            acquisition.result(timeout=5)
    assert source._receipt is None
    with pytest.raises(PyEzvizError):
        source.require_current(selected)
    state["during"] = None
    current = _fetch(source)
    assert current.account_epoch != selected.account_epoch
    source.require_current(current)


@pytest.mark.parametrize("oid_offset", [12, 22], ids=["algorithm", "curve"])
def test_unsupported_der_oid_is_normalized_and_revokes(harness, oid_offset):
    _, source, state = harness
    selected = _fetch(source)
    der = bytearray(base64.b64decode(_key()))
    # Preserve valid DER/size while replacing the final arc of the algorithm
    # (id-ecPublicKey) or curve (prime256v1) OID with an unsupported value.
    der[oid_offset] = 127
    with pytest.raises(UnsupportedAlgorithm):
        serialization.load_der_public_key(bytes(der))
    encoded = base64.b64encode(der).decode()
    state["payload"]["VTM"]["resource-a"]["publicKey"]["key"] = encoded
    with pytest.raises(PyEzvizError) as caught:
        _fetch(source)
    assert caught.value.__suppress_context__
    rendered = "".join(traceback.format_exception(caught.type, caught.value, caught.tb))
    assert encoded not in rendered
    assert "UnsupportedAlgorithm" not in rendered
    assert source._receipt is None
    assert state["responses"][-1].close.called
    with pytest.raises(PyEzvizError):
        source.require_current(selected)


def test_invalidate_prevents_queued_fetch_from_restoring_trust(harness, monkeypatch):
    client, source, state = harness
    selected = _fetch(source)
    waiting = Event()
    lock_context = metadata.request_budget_lock

    @contextmanager
    def observed_lock(lock):
        waiting.set()
        with lock_context(lock):
            yield

    monkeypatch.setattr(metadata, "request_budget_lock", observed_lock)
    with ThreadPoolExecutor(max_workers=1) as workers:
        with client._token_lock:
            acquisition = workers.submit(_fetch, source)
            assert waiting.wait(5)
            source.invalidate()
        with pytest.raises(PyEzvizError):
            acquisition.result(timeout=5)
    assert len(state["calls"]) == 1  # Queued fetch failed before another HTTP call.
    assert source._receipt is None
    with pytest.raises(PyEzvizError):
        source.require_current(selected)


@pytest.mark.parametrize("operation", ["fetch", "require_current"])
def test_delayed_old_operation_failure_cannot_revoke_new_generation(
    harness, monkeypatch, operation
):
    _, source, _ = harness
    selected = _fetch(source)
    paused, resume = Event(), Event()
    first = True
    lock_context = metadata.request_budget_lock

    @contextmanager
    def delayed_exit(lock):
        nonlocal first
        delay = first
        first = False
        with lock_context(lock):
            yield
        if delay:
            paused.set()
            assert resume.wait(5)
            raise TimeoutError("SYNTHETIC-OLD-FAILURE")

    monkeypatch.setattr(metadata, "request_budget_lock", delayed_exit)
    with ThreadPoolExecutor(max_workers=1) as workers:
        older = (
            workers.submit(_fetch, source)
            if operation == "fetch"
            else workers.submit(source.require_current, selected)
        )
        try:
            assert paused.wait(5)
            source.invalidate()
            current = _fetch(source)
        finally:
            resume.set()
        with pytest.raises(PyEzvizError):
            older.result(timeout=5)
    source.require_current(current)



def test_brand_carried_to_isolated_inventory_request(harness):
    client, _, state = harness
    branded = EzvizClient(token={**client.export_token(), "brand": "beansview"})
    try:
        _fetch(metadata.TtsMetadataSource(branded))
        request = state["calls"][-1][1]
        assert request.headers["appId"] == "NB"
        assert request.headers["customno"] == "nb"
    finally:
        branded.close_session()
