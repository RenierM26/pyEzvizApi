"""One-shot HikSDK JPEG framing, independent of preview and optional image codecs."""

from pyezvizapi.exceptions import PyEzvizError

CAPTURE_JPEG_COMMAND = 0x30009
MAX_JPEG_BYTES = 2 * 1024 * 1024


def jpeg_request(channel: int) -> bytes:
    """NET_DVR_CaptureJPEGPicture_NEW: one-based channel, auto size, quality 1."""
    if type(channel) is not int or not 1 <= channel <= 255:
        raise PyEzvizError("JPEG capture requires a camera channel from 1 to 255")
    return channel.to_bytes(4, "big") + b"\x00\xff\x00\x01"


def _scan_start(data: bytes) -> int:
    """Skip length-delimited metadata (which may contain a thumbnail) and tables."""
    pos = 2
    frame = False
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        if data[pos + 1] == 0xFF:  # Marker fill.
            pos += 1
            continue
        marker = data[pos + 1]
        length = int.from_bytes(data[pos + 2 : pos + 4], "big")
        end = pos + 2 + length
        if length < 2 or end > len(data) or marker < 0xC0 or 0xD0 <= marker <= 0xD9:
            break
        if marker == 0xC0:  # SOF0, as observed on the Husky.
            if frame or length < 11 or length != 8 + 3 * data[pos + 9]:
                break
            frame = True
        if marker == 0xDA:  # SOS
            if not frame or length < 8 or length != 6 + 2 * data[pos + 4]:
                break
            return end
        pos = end
    raise PyEzvizError("Invalid or unsupported JPEG frame header")


def jpeg_payload(data: bytes) -> bytes:
    """Return one baseline JPEG, not a transport suffix or a second image.

    Validate framing, not pixels. No text decoding, transcoding or metadata stripping.
    """
    if not data.startswith(b"\xff\xd8") or len(data) > MAX_JPEG_BYTES:
        raise PyEzvizError("Missing or oversized JPEG capture")
    start = _scan_start(data)
    pos = start
    while (offset := data.find(b"\xff", pos)) != -1:
        pos = offset + 1
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos == len(data):
            break
        marker = data[pos]
        pos += 1
        if marker == 0 or 0xD0 <= marker <= 0xD7:  # Stuffed FF or restart.
            continue
        # The Husky rounds the response up to a four-byte boundary.
        if marker == 0xD9 and offset > start and len(data) in (pos, pos + (-pos % 4)):
            return data[:pos]
        break
    raise PyEzvizError("Truncated JPEG or unexpected trailing data")
