"""The IRIX kernel dump RLE stream, judged by SGI's own compressor.

``_compress`` follows ``compress_block()`` of IRIX 6.5 ``os/vmdump.c`` branch by
branch.  The point that matters: a single zero byte is written as ``00 00``, two
bytes, with no value byte after them.
"""
import random

import pytest

from pyirix.core.dump import rle_decode


def _compress(data):
    out = bytearray()

    def put(count, value):
        if count > 1 or (count == 1 and value == 0):
            out.extend((0, count, value))
        elif count == 1:
            out.extend((value, value))
        elif value == 0:
            out.extend((0, 0))
        else:
            out.append(value)

    value, count = data[0], 0
    for cur in data[1:]:
        if count == 255 or cur != value:
            put(count, value)
            value, count = cur, 0
        else:
            count += 1
    put(count, value)
    return bytes(out)


@pytest.mark.parametrize("stream, plain", [
    (b"A\x00\x00BC", b"A\x00BC"),                 # one zero: no value byte
    (b"\x00\x00", b"\x00"),                       # ... also as the last thing
    (b"\x00\x01\x00B", b"\x00\x00B"),
    (b"\x00\x02AB", b"AAAB"),
    (b"\x00\xff\x00\x00\x00", b"\x00" * 257),
])
def test_known_streams(stream, plain):
    assert _compress(plain) == stream
    assert rle_decode(stream) == plain


def test_random_pages_come_back():
    r = random.Random(1)
    for _ in range(300):
        page = b"".join(
            bytes([r.choice([0, 0, 1, 65, 255])])
            * r.choice([1, 1, 1, 2, 3, 255, 256, 257, 600]) for _ in range(12))
        assert rle_decode(_compress(page)) == page
