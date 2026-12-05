"""Offline wire checks for the LAN microphone noise filter."""

import pytest

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.local.hcnetsdk.api import HcNetSdkLanEndpoint, HcNetSdkPurePythonClient
from pyezvizapi.streaming.local.hcnetsdk.protocol_types.framing import (
    HcNetSdkCommandPortControlTemplate,
)


def audio_config(flag):
    # Input type, volume, switch, and all five reserved bytes.
    return bytes([1, 73, flag, 10, 20, 30, 40, 50])


@pytest.fixture
def setup_client(monkeypatch):
    def setup(*responses):
        client = HcNetSdkPurePythonClient(HcNetSdkLanEndpoint("TEST", "192.0.2.1"), "password")
        reads = list(responses)
        writes: list[HcNetSdkCommandPortControlTemplate] = []

        def read(request):
            assert (request.command, request.channel, request.structure) == (
                3201,
                1,
                "NET_DVR_AUDIO_INPUT_PARAM",
            )
            return reads.pop(0)

        monkeypatch.setattr(client, "dvr_config", read)
        monkeypatch.setattr(client, "execute_template", writes.append)
        return client, reads, writes

    return setup


@pytest.mark.parametrize("enabled", [False, True])
def test_noise_filter_reads_binary_value(setup_client, enabled):
    client, reads, writes = setup_client(audio_config(enabled))
    assert client.audio_input_noise_filter() is enabled
    assert not reads and not writes


@pytest.mark.parametrize("payload", [audio_config(255), bytes(7), bytes(9)])
def test_noise_filter_reject_unknown_state_or_layout(setup_client, payload):
    client, reads, writes = setup_client(payload)
    with pytest.raises(PyEzvizError, match=r"Unrecognized|layout"):
        client.audio_input_noise_filter()
    assert not reads and not writes
