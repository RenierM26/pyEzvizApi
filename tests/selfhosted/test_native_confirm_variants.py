"""Exact native confirmation profiles with invented callback records."""

from __future__ import annotations

import asyncio

import pytest

from pyezvizapi.selfhosted import _native_upload as native

from ._native_peer import BOUNDARY, BUCKET, form, grant, metadata, new_window, report

EXTENSION = {"requestMode": 0, "feature": 0}


@pytest.mark.parametrize("labels", [False, True])
def test_extended_confirmation_is_bound_to_the_extended_request(tmp_path, labels):
    async def run():
        window = new_window(tmp_path)
        grant(window, **EXTENSION, storageMode=1, sliceNum=10)
        for i in range(2):
            slot = window.slots[BUCKET + i]
            meta = metadata(window, BUCKET + i, storagemode=1)
            await window.ingest(form(slot.ticket, meta), BOUNDARY)
            for bad in (report(meta), report(meta, requestMode=1), report(meta, requestMode=True)):
                with pytest.raises(native.Refuse):
                    window.confirm(i + 2, bad)
                assert not slot.matched
            extra = {"seclabels": ""} if labels else {}
            window.confirm(i + 2, report(meta, requestMode=0, **extra))
            with pytest.raises(native.Refuse):
                window.confirm(i + 20, report(meta, requestMode=0, **extra))
        out = await window.close(retain=True)
        assert out and (out / "manifest.json").is_file()

    asyncio.run(run())


@pytest.mark.parametrize("extended", [False, True])
@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("requestMode", False),
        ("requestMode", -1),
        ("requestMode", 1),
        ("requestMode", "0"),
        ("requestMode", 0.0),
        ("requestMode", None),
        ("feature", 0),
        ("unknown", 0),
        ("devid", "foreign"),
        ("channel", 2),
        ("cloudtype", 1),
        ("extjson", "{} "),
        ("checksum", "changed"),
        ("filesize", 1),
        ("crypt", True),
        ("seclabels", {}),
    ],
)
def test_report_extensions_never_bypass_exact_receipt_rules(tmp_path, extended, key, value):
    async def run():
        window = new_window(tmp_path)
        grant(window, **(EXTENSION if extended else {}))
        slot = window.slots[BUCKET]
        meta = metadata(window, BUCKET)
        await window.ingest(form(slot.ticket, meta), BOUNDARY)
        fields = {"requestMode": 0} if extended else {}
        with pytest.raises(native.Refuse):
            window.confirm(2, report(meta, **{**fields, key: value}))
        assert not slot.matched
        await window.close()
        assert not list(tmp_path.iterdir())

    asyncio.run(run())


def test_legacy_grant_does_not_accept_an_extended_receipt(tmp_path):
    async def run():
        window = new_window(tmp_path)
        grant(window)
        meta = metadata(window, BUCKET)
        await window.ingest(form(window.slots[BUCKET].ticket, meta), BOUNDARY)
        with pytest.raises(native.Refuse):
            window.confirm(2, report(meta, requestMode=0))
        assert not window.slots[BUCKET].matched
        window.confirm(2, report(meta))
        await window.close()

    asyncio.run(run())


@pytest.mark.parametrize("extended", [False, True])
def test_request_profile_cannot_change_mid_window(tmp_path, extended):
    async def run():
        window = new_window(tmp_path)
        grant(window, **(EXTENSION if extended else {}))
        slots = dict(window.slots)
        sequences = dict(window.sequences)
        with pytest.raises(native.Refuse, match="profile"):
            grant(window, 2, **({} if extended else EXTENSION))
        assert window.slots == slots and window.sequences == sequences
        await window.close()

    asyncio.run(run())
