"""Explicit ordinary Talk codec metadata; not a negotiated audio configuration.

The app's ordinary TTS enum is distinct from the QoS/BAV and V2 enums.
This offline helper neither enables media nor changes the control-only probe.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Final, Literal

from pyezvizapi.exceptions import PyEzvizError
from pyezvizapi.streaming.cloud._tts import TtsStartReply

_MAX_METADATA_BYTES = 64 * 1024
_MAX_CODE = (1 << 31) - 1
_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.ASCII)
_NUMBER = re.compile(r"(?:0|[1-9][0-9]{0,9})", re.ASCII)
_VALUE_KEY: Final = "audio_code_value"
_TYPE_KEY: Final = "audio_code_type"

# Only unambiguous, exact names exercised in both native parsers. Suffix
# variants shadowed by earlier substring matches (AAC_32, G729_A, etc.)
# are deliberately absent. These are enum labels, not encoder parameters.
_TEXT_CODES = {
    "G722": 0,
    "G711_MU": 1,
    "G711_A": 2,
    "G723": 3,
    "MP1L2": 4,
    "MP2L2": 5,
    "G726": 6,
    "AAC": 7,
    "G729": 10,
    "ADPCM": 11,
    "AMR_NB": 12,
    "RAW_DATA8": 13,
    "RAW_UDATA16": 14,
    "OPUS_8": 19,
    "OPUS_16": 20,
    "OPUS_48": 21,
    "PCM": 24,
    "MP3": 25,
    "AC3": 26,
    "RAW": 99,
}


@dataclass(frozen=True, slots=True)
class TtsAudioCode:
    """An explicit native enum value, not a sample rate or supported codec.

    Unknown nonnegative numeric values remain opaque. No code here grants
    codec support, authentication, media protection, or permission to send.
    """

    value: int
    source: Literal["audio_code_value", "audio_code_type"]


def _metadata(body: bytes) -> dict[str, str]:
    if (
        not isinstance(body, bytes)
        or not 1 <= len(body) <= _MAX_METADATA_BYTES
        or not body.endswith(b";")
        or any(byte < 0x20 or byte > 0x7E for byte in body)
    ):
        raise PyEzvizError("Invalid ordinary Talk codec metadata")
    fields: dict[str, str] = {}
    for item in body.decode("ascii")[:-1].split(";"):
        key, separator, value = item.partition("=")
        if not separator or not _KEY.fullmatch(key) or key in fields:
            raise PyEzvizError("Malformed or duplicate ordinary Talk metadata field")
        fields[key] = value
    # The native implementation searches the entire string for these keys.
    # Reject lookalikes in another key/value rather than disagreeing with it.
    for key in (_VALUE_KEY, _TYPE_KEY):
        if body.count(key.encode("ascii")) != int(key in fields):
            raise PyEzvizError("Ambiguous ordinary Talk codec metadata")
    return fields


def parse_tts_audio_code(reply: TtsStartReply) -> TtsAudioCode:
    """Inspect an accepted plain start reply using a strict metadata subset.

    Require terminated ASCII key=value fields and unique keys. An explicit
    numeric field takes precedence, as in the app, but partial numbers,
    negative values and implicit defaults are refused. Text names must be
    exact and must agree with the app's whole-body search precedence.

    A kind-6 wrapped reply needs authenticated unwrapping first; this helper
    does not unwrap it. TLS authentication remains the caller's obligation.
    Do not put this parser before stop in a control-only exchange: missing
    metadata must not prevent cleanup of an already accepted start.
    """

    if (reply.kind, reply.selector, reply.status) != (2, 1, 0):
        raise PyEzvizError("Codec metadata requires an accepted plain Talk start reply")
    fields = _metadata(reply.body)
    if _VALUE_KEY in fields:
        number = fields[_VALUE_KEY]
        if not _NUMBER.fullmatch(number) or int(number) > _MAX_CODE:
            raise PyEzvizError("Invalid explicit ordinary Talk audio code")
        return TtsAudioCode(int(number), _VALUE_KEY)

    name = fields.get(_TYPE_KEY, "")
    code = _TEXT_CODES.get(name)
    if code is None:
        raise PyEzvizError("Missing or unsupported explicit ordinary Talk codec name")
    # Earlier native substring matches must not come from unrelated metadata.
    text = reply.body.decode("ascii")
    native_code = next(value for label, value in _TEXT_CODES.items() if label in text)
    if native_code != code:
        raise PyEzvizError("Ambiguous ordinary Talk codec name")
    return TtsAudioCode(code, _TYPE_KEY)
