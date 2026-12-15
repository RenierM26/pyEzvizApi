"""One-shot HikSDK JPEG framing, independent of preview and optional image codecs."""

from dataclasses import dataclass, field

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


@dataclass(slots=True)
class _Tables:
    """Standalone photos cannot depend on tables from an earlier frame."""

    quant: set[int] = field(default_factory=set)
    huffman: set[int] = field(default_factory=set)
    interval: int = 0

    def read(self, marker: int, data: bytes) -> None:
        if marker == 0xDD:  # DRI
            if len(data) != 2:
                raise PyEzvizError("Invalid JPEG restart interval")
            self.interval = int.from_bytes(data, "big")
            return
        if not data:
            raise PyEzvizError("Empty JPEG table")
        pos = 0
        while pos < len(data):
            spec = data[pos]
            pos += 1
            if marker == 0xDB:  # Baseline DQT: 64 nonzero 8-bit entries.
                if spec > 3 or pos + 64 > len(data) or 0 in data[pos : pos + 64]:
                    raise PyEzvizError("Invalid JPEG quantization table")
                self.quant.add(spec)
                pos += 64
            else:  # DHT: 16 code lengths, followed by exactly that many symbols.
                counts = data[pos : pos + 16]
                total = sum(counts)
                pos += 16 + total
                if spec not in (0, 1, 16, 17) or not 1 <= total <= 256 or pos > len(data):
                    raise PyEzvizError("Invalid baseline JPEG Huffman table")
                free = 1
                for count in counts:
                    free = 2 * free - count
                    if free <= 0:  # No oversubscription or all-ones code.
                        raise PyEzvizError("Invalid JPEG Huffman code lengths")
                self.huffman.add(spec)

    def check(self, frame: bytes, scan: bytes) -> None:
        for sampling in frame[7::3]:
            if not (1 <= sampling >> 4 <= 4 and 1 <= sampling & 15 <= 4):
                raise PyEzvizError("Invalid JPEG sampling factors")
        if not self.quant.issuperset(frame[8::3]):
            raise PyEzvizError("Missing JPEG quantization table")
        for spec in scan[2:-3:2]:
            if spec >> 4 not in self.huffman or 16 + (spec & 15) not in self.huffman:
                raise PyEzvizError("Missing JPEG Huffman table")


def _scan_start(data: bytes, tables: _Tables | None) -> tuple[int, bytes]:
    """Skip length-delimited metadata (which may contain a thumbnail) and tables."""
    pos = 2
    frame = b""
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
            frame = data[pos + 4 : end]
            components = _frame_components(frame)
        elif marker == 0xDA and components:  # One sequential scan covering the frame.
            scan = data[pos + 4 : end]
            if (
                len(scan) != 4 + 2 * len(components)
                or scan[0] != len(components)
                or frozenset(scan[1:-3:2]) != components
                or scan[-3:] != _SEQUENTIAL_SCAN
            ):
                break
            if tables is not None:
                tables.check(frame, scan)
            return end, frame
        elif marker in (0xC4, 0xDB, 0xDD):
            if tables is not None:
                tables.read(marker, data[pos + 4 : end])
        elif marker != 0xFE and not 0xE0 <= marker <= 0xEF:
            # Only Huffman/quantization tables, restart intervals, comments and APPn.
            break
        pos = end
    raise PyEzvizError("Invalid or unsupported JPEG frame header")


def _minimum_scan_bytes(frame: bytes, width: int, height: int) -> int:
    """Every sequential 8x8 block needs at least one DC and one AC bit."""
    sampling = frame[7::3] if frame[5] > 1 else b"\x11"
    w = 8 * max(v >> 4 for v in sampling)
    h = 8 * max(v & 15 for v in sampling)
    blocks = sum((v >> 4) * (v & 15) for v in sampling)
    count = ((width + w - 1) // w) * ((height + h - 1) // h) * blocks
    return (count + 3) // 4


def _scan_end(data: bytes, start: int, tables: _Tables | None) -> tuple[int, int]:
    pos = start
    restart = 0
    while (offset := data.find(b"\xff", pos)) != -1:
        pos = offset + 1
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos == len(data):
            break
        marker = data[pos]
        pos += 1
        if marker == 0 and (tables is None or pos == offset + 2):  # Stuffed FF.
            continue
        if 0xD0 <= marker <= 0xD7:
            if tables is not None and (not tables.interval or marker != 0xD0 + restart):
                break
            restart = (restart + 1) % 8
            continue
        # The Husky rounds the response up to a four-byte boundary.
        if marker == 0xD9 and offset > start and len(data) in (pos, pos + (-pos % 4)):
            return offset, pos
        break
    raise PyEzvizError("Truncated JPEG or unexpected trailing data")


def baseline_jpeg(data: bytes, *, max_bytes: int, standalone: bool) -> tuple[bytes, int, int]:
    """Return one sequential JPEG and its width and height. No pixel decoding."""
    if not data.startswith(b"\xff\xd8") or len(data) > max_bytes:
        raise PyEzvizError("Missing or oversized JPEG capture")
    tables = _Tables() if standalone else None
    start, frame = _scan_start(data, tables)
    scan_end, end = _scan_end(data, start, tables)
    height = int.from_bytes(frame[1:3], "big")
    width = int.from_bytes(frame[3:5], "big")
    if standalone and scan_end - start < _minimum_scan_bytes(frame, width, height):
        raise PyEzvizError("JPEG scan too short for frame dimensions")
    return data[:end], width, height


def jpeg_payload(data: bytes) -> bytes:
    """Read a bounded LAN frame, which need not carry standalone decoding tables."""
    return baseline_jpeg(data, max_bytes=MAX_JPEG_BYTES, standalone=False)[0]
