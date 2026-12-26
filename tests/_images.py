"""Small offline image fixtures using FFmpeg independently of the SDK codec."""

from fractions import Fraction

import av
import numpy as np


def _encode(frame, name):
    codec = av.CodecContext.create(name, "w")
    # Avoid FFmpeg slice restart markers on sub-MCU-width JPEG fixtures.
    codec.thread_count = 1
    codec.width, codec.height = frame.width, frame.height
    codec.pix_fmt = frame.format.name
    codec.time_base = Fraction(1, 1)
    (packet,) = codec.encode(frame)
    return bytes(packet)


def jpeg(size=(12, 8), color=(20, 80, 100)):
    width, height = size
    pixels = np.full((height, width, 3), color, dtype=np.uint8)
    frame = av.VideoFrame.from_ndarray(pixels, format="rgb24")
    return _encode(frame.reformat(format="yuvj420p"), "mjpeg")


def png(size, pixel_format, pixels=None):
    width, height = size
    frame = av.VideoFrame(width, height, pixel_format)
    for plane in frame.planes:
        plane.update(bytes(plane.buffer_size))
    if pixels is not None:
        frame.planes[0].update(pixels)
    return _encode(frame, "png")


def decoded_size(data, name="mjpeg"):
    (frame,) = av.CodecContext.create(name, "r").decode(av.Packet(data))
    return frame.width, frame.height
