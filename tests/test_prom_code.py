"""load_prom_code returns the code as it is in the image, for every format."""
import struct

import pytest

from pyirix.prom.io4 import IO4_SEGINFO_END, halfword_sum
from pyirix.prom.prom_compress import LZW_MAGIC, DecompressError, lzw_decompress
from pyirix.prom.prom_loader import (detect_endianness, extract_prom_code,
                                      get_prom_metadata, load_prom_code)
from pyirix.prom.vaform import decode_addr_chain

CODE = bytes.fromhex('3c0881b0350803d00100000800000000') * 1024


def vector(entry):
    """A PROM whose first word jumps to *entry*, as the classic ones do"""
    return struct.pack('>II', 0x08000000 | (entry & 0x0fffffff) >> 2, 0) * 64 + CODE


def jfk4():
    header = struct.pack('>6I', 0x4A464B34, halfword_sum(CODE), 0x81800000,
                         len(CODE), 0x81800000, 1)
    return header + CODE


def jksw(first=IO4_SEGINFO_END, table_offset=0x1000):
    """One master segment at file offset *first*; the table says *table_offset*"""
    cksum, address = halfword_sum(CODE), 0xa800000001b00000
    header = struct.pack('>6I', 0x4A4B5357, cksum, 0x81b00000, len(CODE), 0x81b00000, 1)
    segment = struct.pack('>IIQQII', 0xff00, table_offset, address, address,
                          len(CODE), cksum)
    image = header + struct.pack('>II', 0x53454732, 1) + segment
    return image.ljust(first, b'\0') + CODE


@pytest.mark.parametrize('image, start, size', [
    (vector(0xbfc00040), 0, None),      # IP21
    (vector(0xbfc00440), 0, None),      # IP25
    (vector(0xbfc003c0), 0, None),      # most others
    (jfk4(), 0x18, len(CODE)),
    (jksw(), IO4_SEGINFO_END, len(CODE)),               # as promcvt writes it
    (jksw(first=0x1000), 0x1000, len(CODE))],           # as it is in the flash
    ids=['ip21', 'ip25', 'classic', 'jfk4', 'jksw file', 'jksw flash'])
def test_the_code_is_not_changed(tmp_path, image, start, size):
    path = tmp_path / 'prom.bin'
    path.write_bytes(image)
    code = load_prom_code(str(path), use_cache=False)
    assert code.file_offset == start
    assert code.data == image[start:][:size]


def test_a_truncated_jksw_image_is_refused(tmp_path):
    path = tmp_path / 'prom.bin'
    path.write_bytes(jksw()[:-4])
    with pytest.raises(ValueError, match='past EOF'):
        load_prom_code(str(path), use_cache=False)


def test_a_swapped_dump_is_still_recognised():
    image = vector(0xbfc003c0)
    swapped = struct.pack('<%dI' % (len(image) // 4),
                          *struct.unpack('>%dI' % (len(image) // 4), image))
    assert detect_endianness(swapped) == 'little'


@pytest.mark.parametrize('words, value', [
    ([0x3c081fc0, 0x25080010], 0x1fc00010),             # lui, addiu
    ([0x3c081fc0, 0x91080010], None),                   # lui, lbu
    ([0x3c089000, 0x0008403c], 0x9000000000000000),     # lui, dsll32 by 0
    ([0x3c081fc0, 0x3c099000], 0x1fc00000)])            # a second lui
def test_address_chains(words, value):
    assert decode_addr_chain(words) == value


def test_an_empty_lzw_stream_is_refused():
    with pytest.raises(DecompressError):
        lzw_decompress(struct.pack('>IIII', LZW_MAGIC, 5000, 77, 0) + b'\x1f\x9d\x90')


@pytest.mark.parametrize('image, entry', [
    (jfk4(), 0x81800000), (jksw(), 0xa1b00000), (jksw(first=0x1000), 0xa1b00000)],
    ids=['jfk4', 'jksw file', 'jksw flash'])
def test_the_metadata_say_where_the_code_of_an_io4_prom_is(tmp_path, image, entry):
    path = tmp_path / 'prom.bin'
    path.write_bytes(image)
    code = load_prom_code(str(path), use_cache=False)
    meta = get_prom_metadata(str(path), use_cache=False)
    assert (meta.code_offset, meta.code_size) == (code.file_offset, len(CODE))
    assert meta.load_address == meta.code_base == code.load_address
    assert meta.entry_point == entry
    assert meta.mapping_note == code.mapping_note != ''


def test_the_metadata_of_a_damaged_io4_prom_have_no_mapping(tmp_path):
    path = tmp_path / 'prom.bin'
    path.write_bytes(jfk4()[:-4])
    meta = get_prom_metadata(str(path), use_cache=False)
    assert (meta.code_offset, meta.code_size, meta.load_address) == (0, 0, 0)


@pytest.mark.parametrize('position', [7, -1], ids=['header checksum', 'code'])
@pytest.mark.parametrize('image', [jfk4(), jksw()], ids=['jfk4', 'jksw'])
def test_an_io4_prom_with_a_wrong_checksum_is_refused(image, position):
    extract_prom_code(image)
    damaged = bytearray(image)
    damaged[position] ^= 0xff
    with pytest.raises(ValueError):
        extract_prom_code(bytes(damaged))
