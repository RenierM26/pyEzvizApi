"""One-shot HikSDK JPEG framing, independent of preview and optional image codecs."""

from pyezvizapi.exceptions import PyEzvizError

CAPTURE_JPEG_COMMAND = 0x30009
MAX_JPEG_BYTES = 2 * 1024 * 1024
_SEQUENTIAL_SCAN = b"\x00\x3f\x00"  # Ss=0, Se=63, Ah=Al=0


def jpeg_request(channel: int) -> bytes:
    """NET_DVR_CaptureJPEGPicture_NEW: one-based channel, auto size, quality 1."""
    if type(channel) is not int or not 1 <= channel <= 255:
        raise PyEzvizError("JPEG capture requires a camera channel from 1 to 255")
    return channel.to_bytes(4, "big") + b"\x00\xff\x00\x01"


def _frame_components(frame: bytes) -> frozenset[int]:
    """Read the component IDs from an 8-bit frame with explicit dimensions."""
    if (
        len(frame) < 9
        or frame[0] != 8
        or not any(frame[1:3])
        or not any(frame[3:5])
        or not 1 <= frame[5] <= 4
        or len(frame) != 6 + 3 * frame[5]
        or len(ids := frozenset(frame[6::3])) != frame[5]
    ):
        raise PyEzvizError("Invalid baseline JPEG frame")
    return ids


def _scan_start(data: bytes) -> int:
    """Skip length-delimited metadata (which may contain a thumbnail) and tables."""
    pos = 2
    components: frozenset[int] = frozenset()
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        marker = data[pos + 1]
        if marker == 0xFF:  # Marker fill.
            pos += 1
            continue
        length = int.from_bytes(data[pos + 2 : pos + 4], "big")
        end = pos + 2 + length
        if length < 2 or end > len(data):
            break
        if marker == 0xC0 and not components:  # SOF0
            components = _frame_components(data[pos + 4 : end])
        elif marker == 0xDA and components:  # One sequential scan covering the frame.
            scan = data[pos + 4 : end]
            if (
                len(scan) != 4 + 2 * len(components)
                or scan[0] != len(components)
                or frozenset(scan[1:-3:2]) != components
                or scan[-3:] != _SEQUENTIAL_SCAN
            ):
                break
            return end
        elif marker not in (0xC4, 0xDB, 0xDD, 0xFE) and not 0xE0 <= marker <= 0xEF:
            # Only Huffman/quantization tables, restart intervals, comments and APPn.
            break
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
