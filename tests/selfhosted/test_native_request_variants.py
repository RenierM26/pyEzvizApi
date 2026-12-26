"""Invented requests for the observed zero-valued native-query extension."""

from __future__ import annotations

import asyncio
import hashlib
import json

import pytest

from pyezvizapi.selfhosted import _native_upload as native

from ._ecdh_peer import DEVICE_ID
from ._native_peer import BOUNDARY, BUCKET, NOW, form, grant, metadata, new_window, report, request

EXTENSION = {"requestMode": 0, "feature": 0}


@pytest.mark.parametrize("device_id", [False, True], ids=["serial", "renewed-id"])
def test_zero_extension_keeps_bounded_grants_and_exact_receipts(tmp_path, device_id):
    async def run():
        window = new_window(tmp_path)
        fields: dict[str, int | str] = {**EXTENSION, "storageMode": 1, "sliceNum": 10}
        if device_id:
            fields["devId"] = DEVICE_ID.decode()
        reply = grant(window, **fields)
        assert len(reply["uploadVideoUrlInfos"]) == native.GRANT_SLOTS == 7
        assert reply["headerUrlInfo"]["index"] == native.HEADER
        assert len(window.slots) == native.GRANT_SLOTS + 1
        assert reply == grant(window, **fields)
        with pytest.raises(native.Refuse, match="sequence"):
            grant(
                window,
                storageMode=1,
                sliceNum=10,
                **({"devId": DEVICE_ID.decode()} if device_id else {}),
            )
        for i in range(2):
            slot = window.slots[BUCKET + i]
            meta = metadata(window, BUCKET + i, storagemode=1)
            await window.ingest(form(slot.ticket, meta), BOUNDARY)
            if device_id:
                with pytest.raises(native.Refuse, match="report mismatch"):
                    window.confirm(i + 2, report(meta, requestMode=0))
            window.confirm(
                i + 2, report(meta, devid=fields.get("devId", window.serial), requestMode=0)
            )
        out = await window.close(retain=True)
        assert out and (out / "manifest.json").is_file()

    asyncio.run(run())


@pytest.mark.parametrize("field", ["requestMode", "feature"])
@pytest.mark.parametrize("value", [True, False, -1, 1, 2, "0", 0.0, None, [], {}, 2**60])
def test_extension_accepts_only_exact_zero_integers(tmp_path, field, value):
    async def run():
        window = new_window(tmp_path)
        with pytest.raises(native.Refuse):
            grant(window, **{**EXTENSION, field: value})
        assert not window.slots and not window.sequences and window.profile is None
        await window.close()
        assert not list(tmp_path.iterdir())

    asyncio.run(run())


@pytest.mark.parametrize("field", sorted(native.REQUEST | set(EXTENSION)))
def test_extended_shape_requires_every_field(tmp_path, field):
    async def run():
        window = new_window(tmp_path)
        data = request(**EXTENSION)
        del data[field]
        with pytest.raises(native.Refuse):
            window.request(1, data)
        assert not window.slots and not window.sequences
        await window.close()
        assert not list(tmp_path.iterdir())

    asyncio.run(run())


@pytest.mark.parametrize("extra", [{"unknown": 0}, {"Feature": 0}, {"request_mode": 0}])
def test_extension_does_not_admit_other_fields(tmp_path, extra):
    async def run():
        window = new_window(tmp_path)
        with pytest.raises(native.Refuse):
            grant(window, **EXTENSION, **extra)
        assert not window.slots and not window.sequences
        await window.close()
        assert not list(tmp_path.iterdir())

    asyncio.run(run())


def test_extended_fingerprint_includes_extension_and_retired_requests_stay_refused(tmp_path):
    async def run():
        data = request(**EXTENSION)
        fingerprint = hashlib.sha256(native.encode(sorted(data.items())).encode()).digest()
        window = new_window(tmp_path, recent=(fingerprint,))
        with pytest.raises(native.RepeatedGrant, match="retired"):
            window.request(1, data)
        assert not window.slots and not window.sequences
        await window.close()

    asyncio.run(run())


def test_zero_extension_keeps_grant_limit(tmp_path):
    async def run():
        window = new_window(tmp_path)
        for sequence in range(1, 5):
            grant(window, sequence, **EXTENSION)
        with pytest.raises(native.Refuse, match="limit"):
            grant(window, 5, **EXTENSION)
        assert len(window.sequences) == 4 and len(window.slots) == 8
        await window.close()

    asyncio.run(run())


@pytest.mark.parametrize("case", ["expired", "closed"])
def test_zero_extension_cannot_reopen_a_closed_or_expired_window(tmp_path, case):
    async def run():
        tick = [0]
        window = new_window(tmp_path, clock=lambda: tick[0])
        if case == "closed":
            await window.close()
        else:
            tick[0] = native.TTL
        with pytest.raises(native.Refuse, match="expired"):
            grant(window, **EXTENSION)
        await window.close()
        assert not list(tmp_path.iterdir())

    asyncio.run(run())


@pytest.mark.parametrize("field", ["requestMode", "feature"])
def test_duplicate_extension_keys_are_ambiguous(field):
    body = json.dumps(request(**EXTENSION))[:-1] + f', "{field}": 0}}'
    with pytest.raises(native.Refuse):
        native.load(body.encode())


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("channel", True),
        ("channel", 2),
        ("returnMode", 0),
        ("version", 2),
        ("storageMode", -1),
        ("storageMode", 5),
        ("sliceLength", 10),
        ("sliceNum", 0),
        ("sliceNum", 11),
        ("requestTime", NOW - 90001),
        ("tzoffset", 1),
        ("devId", "unknown"),
        ("checksum", ""),
    ],
)
def test_zero_extension_keeps_the_existing_request_rules(tmp_path, key, value):
    async def run():
        window = new_window(tmp_path)
        with pytest.raises(native.Refuse):
            grant(window, **EXTENSION, **{key: value})
        assert not window.slots and not window.sequences
        await window.close()
        assert not list(tmp_path.iterdir())

    asyncio.run(run())
