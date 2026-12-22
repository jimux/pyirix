"""Everest IO4 board PROM: the platform rule and the decoded segment map.

The six library images under ``PROM_library/bins/io/io4/`` are one board's
firmware for the Everest family (IP19 / IP21 / IP25 — Onyx, POWER Onyx,
POWER Challenge/Challenge XL; IP23 in the 1.0 loader's table).  One flash image
carries the *segment loader* plus the IO4 PROM monitor built for each CPU board,
and the loader picks the segment by PRID at boot:

  * ``stand/arcs/IO4prom/segldr/segment.c`` — ``p2s[]``:
    {0x400, EVTYPE_IP19, STYPE_R4000, "R4400 IP19"},
    {0x1000, EVTYPE_IP21, STYPE_TFP, "R8000 IP21"},
    {0x900, EVTYPE_IP25, STYPE_R10000, "R10000 IP25"};
  * ``stand/arcs/IO4prom/segldr/Makefile`` — the image is assembled by
    ``promcvt -M segldr -R EVEREST32prom -T BB_EVERESTprom -A T5_EVERESTprom``;
  * ``stand/arcs/IO4prom/Makefile`` — ``EVEREST32``/``BB_EVEREST``/``T5_EVEREST``
    are the IO4 monitor built for the IP19 / IP21 / IP25 product;
  * ``sys/EVEREST/promhdr.h`` — the types (``STYPE_*``), the ``promseg_t``
    table and the ``evpromhdr_t`` header.

Because a single image names SEVERAL boards ("R4400 IP19", "R8000 IP21",
"R10000 IP25"), platform for an IO4 image is the FAMILY, ``everest``, and never
a single board name: the image is not one board's PROM.  The rule is keyed on
the image's bytes, not its filename (the library names carry only ``io4prom``
or the IP19 CPU-PROM string):

  * ``JKSW`` (``PROM_NEWMAGIC``) with a ``seginfo_t`` table (magic ``SEG2``)
    whose first segment agrees with the ``evpromhdr_t`` (checksum, length,
    start address, entry), or
  * ``JFK4`` (``PROM_MAGIC``) whose declared code size is ``len - 0x18``, whose
    entry is inside that code and whose ``prom_cksum`` is the halfword sum of
    the code bytes (``promcvt.c``'s ``checksum_data``).

Two layouts of a ``JKSW`` image exist and are MEASURED, not assumed: a flash
image (``PROMDATA_OFFSET`` 0x1000, the ``seg_offset`` values in the table are
real) or a ``promcvt write_bin`` image (header 0x18 + the full 16-slot
``seginfo_t`` ending at 0x320, then the segment bytes packed back to EOF — all
three library images are this form, so their declared ``seg_offset`` values do
not point at the data).  :func:`io4_segments` locates the bytes by whichever
layout validates against every segment's own checksum, and refuses a table that
validates under neither.

The segment checksum is the sum of BIG-ENDIAN halfwords
(``stand/arcs/tools/promcvt/promcvt.c`` ``checksum_data``; the loader's own
``segldr/slasm.s`` ``load_lwin_half_store_mult`` does ``lhu; addu``), not a
byte sum.  :func:`halfword_sum` is that algorithm.
"""

import struct
from dataclasses import dataclass
from typing import List, Optional

from .prom_format import (
    FORMAT_IO4_JFK4, FORMAT_IO4_JKSW, JFK4_CODE_OFFSET, JFK4_LOAD_ADDR,
    JKSW_MAXSEGS, JKSW_SEG_SIZE, JKSW_SEGINFO_OFFSET, JKSW_SI_MAGIC,
    JKSW_STYPE_MASTER, JKSWSegment, detect_prom_format, parse_jksw,
)
from .prom_compress import DecompressError, lzw_decompress, rle_decompress

# sys/EVEREST/promhdr.h PROM_MAGIC / PROM_NEWMAGIC.
IO4_PROM_MAGIC = 0x4A464B34          # 'JFK4' (old-style, evpromhdr_t only)
IO4_PROM_NEWMAGIC = 0x4A4B5357       # 'JKSW' (evpromhdr_t + seginfo_t)
IO4_PROM_SIZE = 0x18                 # sizeof(evpromhdr_t): six u32

#: The ``seginfo_t`` is fixed at NUMSEGS=16 slots of promseg_t (0x30 each):
#: 0x18 (evpromhdr) + 8 (magic, numsegs) + 16*0x30 = 0x320.  A ``promcvt
#: write_bin`` file packs the segment bytes from right there.
IO4_SEGINFO_END = JKSW_SEGINFO_OFFSET + 8 + JKSW_MAXSEGS * JKSW_SEG_SIZE

#: The platform id for the Everest IO4 family (see PLATFORMS in config.py).
IO4_PLATFORM = "everest"

# sys/EVEREST/promhdr.h STYPE_* (type information is bits 8-31).
IO4_STYPE_MASTER = JKSW_STYPE_MASTER
IO4_STYPE_R4000 = 0x1 << 8
IO4_STYPE_TFP = 0x2 << 8
IO4_STYPE_GFX = 0x3 << 8
IO4_STYPE_R10000 = 0x4 << 8

#: Segment type -> (name, what the segment IS, CPU/board it runs on or None).
#: Those are the facts of sys/EVEREST/promhdr.h and the IO4prom sources above;
#: nothing here is a filename or a string search in the image.
IO4_SEGTYPES = {
    IO4_STYPE_MASTER: (
        "segment-loader",
        "Everest IO4 PROM segment loader (segldr: stand/arcs/IO4prom/segldr/main.c); "
        "uncompressed, runs at 0xa800000001b00000",
        None),
    IO4_STYPE_R4000: (
        "ip19-monitor",
        "IO4 PROM monitor built for the R4400 CPU board (IP19; IP23 in the 1.0 "
        "loader; product EVEREST32), loaded by segldr on prid 0x400",
        "r4000"),
    IO4_STYPE_TFP: (
        "ip21-monitor",
        "IO4 PROM monitor built for the R8000/TFP CPU board (IP21; product "
        "BB_EVEREST), loaded by segldr on prid 0x1000",
        "r8000"),
    IO4_STYPE_GFX: (
        "graphics-prom",
        "graphics board PROM segment built with promcvt -G (STYPE_GFX); the "
        "decoded payload is a RealityEngine 0x000011ee graphics PROM image",
        None),
    IO4_STYPE_R10000: (
        "ip25-monitor",
        "IO4 PROM monitor built for the R10000 CPU board (IP25; product "
        "T5_EVEREST), loaded by segldr on prid 0x900",
        "r10000"),
    # A flat 'JFK4' monitor has no seginfo_t: its single segment is the whole
    # board monitor (stype 0, the flat image's only segment).
    0: (
        "io4-monitor",
        "IO4 PROM monitor (flat 'JFK4' image built by stand/arcs/IO4prom/main.c; "
        "load 0x81800000, code at 0x18)",
        None),
}

#: SFLAG_COMPMASK values (sys/EVEREST/promhdr.h).
IO4_COMPRESSION = {0x0: "none", 0x2: "rle", 0x4: "lzw"}

ELF_MAGIC = b"\x7fELF"
GFX_PROM_11EE_MAGIC = 0x000011EE


def _u32(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 4], "big")


def to32addr(address: int) -> int:
    """``promcvt.c`` ``to32addr()``: the 32-bit form of a segment address.

    A 64-bit segment address is mapped to its usable ``0x8xxxxxxx``/``0xa0xxxxxx``
    form (``to32addr`` in stand/arcs/tools/promcvt/promcvt.c); the ``evpromhdr_t``
    stores ``prom_startaddr``/``prom_entry`` in that form, so comparing the
    two needs the same conversion.
    """
    if address >= 0x100000000:
        top = address & 0xFF00000000000000
        if top == 0xA800000000000000:
            base = 0x80000000
        elif top == 0x9000000000000000:
            base = 0xA0000000
        else:
            base = 0x80000000
        return base | (address & 0x1FFFFFFF)
    return address & 0xFFFFFFFF


def _u64(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 8], "big")


def halfword_sum(data: bytes) -> int:
    """The IO4/PROM checksum: sum of big-endian 16-bit halfwords, mod 2**32.

    ``promcvt.c`` ``checksum_data()``: ``num_shorts = length / 2``, ``cksum +=
    *curr_short`` (the loader does the same with ``lhu``/``addu``).  An odd
    trailing byte is dropped, exactly as the C does.
    """
    n = len(data) & ~1
    if not n:
        return 0
    return sum(struct.unpack_from(">%dH" % (n // 2), data)) & 0xFFFFFFFF


def _jksw_evpromhdr(data: bytes) -> Optional[dict]:
    """Validate the ``evpromhdr_t`` + ``seginfo_t`` pair of a ``JKSW`` image.

    Returns None unless the magic, the segment-table magic and the table's own
    first ``promseg_t`` all agree with the header (the same agreement
    ``promcvt`` guarantees and ``test_jksw_segment_table_matches_evpromhdr``
    pins): a file that merely begins ``JKSW`` is not an IO4 image.
    """
    if data[0:4] != b"JKSW" or len(data) < IO4_SEGINFO_END:
        return None
    magic = _u32(data, 0x00)
    if magic != IO4_PROM_NEWMAGIC:
        return None
    prom_cksum = _u32(data, 0x04)
    prom_startaddr = _u32(data, 0x08)
    prom_length = _u32(data, 0x0C)
    prom_entry = _u32(data, 0x10)
    prom_version = _u32(data, 0x14)
    if _u32(data, JKSW_SEGINFO_OFFSET) != JKSW_SI_MAGIC:
        return None
    numsegs = _u32(data, JKSW_SEGINFO_OFFSET + 4)
    if not 1 <= numsegs <= JKSW_MAXSEGS:
        return None
    segs = parse_jksw(data)
    if not segs:
        return None
    seg0 = segs[0]
    if (seg0.type & 0xFF00) != JKSW_STYPE_MASTER:
        return None
    if (seg0.checksum != prom_cksum or seg0.length != prom_length
            or to32addr(seg0.start_address) != prom_startaddr
            or to32addr(seg0.entry) != prom_entry):
        return None
    return {"magic": magic, "cksum": prom_cksum, "startaddr": prom_startaddr,
            "length": prom_length, "entry": prom_entry, "version": prom_version,
            "numsegs": numsegs, "segments": segs}


def _jfk4_evpromhdr(data: bytes) -> Optional[dict]:
    """Validate a flat ``JFK4`` IO4 monitor image's header, or return None.

    ``JFK4`` is an ``evpromhdr_t`` followed by the flat monitor: the measured
    invariant over all three library images is ``size == len(data) - 0x18``,
    the entry inside the code, the load address ``0x81800000`` (``RPROMADDRS``
    in stand/arcs/IO4prom/Makefile) and ``prom_cksum`` equal to the halfword
    sum of the code at 0x18.
    """
    if data[0:4] != b"JFK4" or len(data) < IO4_PROM_SIZE:
        return None
    magic = _u32(data, 0x00)
    if magic != IO4_PROM_MAGIC:
        return None
    cksum = _u32(data, 0x04)
    load = _u32(data, 0x08)
    size = _u32(data, 0x0C)
    entry = _u32(data, 0x10)
    version = _u32(data, 0x14)
    if load != JFK4_LOAD_ADDR or size == 0 or JFK4_CODE_OFFSET + size != len(data):
        return None
    if not (load <= entry < load + size):
        return None
    if halfword_sum(data[JFK4_CODE_OFFSET:]) != cksum:
        return None
    return {"magic": magic, "cksum": cksum, "startaddr": load, "length": size,
            "entry": entry, "version": version}


def is_io4_image(data: bytes) -> bool:
    """True if *data* is an Everest IO4 board PROM (``JKSW`` or ``JFK4``).

    The platform rule's evidence: the container's own header/table agreement,
    never the filename and never a string in the image.
    """
    fmt = detect_prom_format(data)
    if fmt == FORMAT_IO4_JKSW:
        return _jksw_evpromhdr(data) is not None
    if fmt == FORMAT_IO4_JFK4:
        return _jfk4_evpromhdr(data) is not None
    return False


def io4_platform(data: bytes) -> Optional[str]:
    """``"everest"`` if *data* is an Everest IO4 image, else None."""
    return IO4_PLATFORM if is_io4_image(data) else None


def classify_payload(data: bytes) -> str:
    """What a decoded IO4 segment IS, from its first bytes.

    ``elf`` — an embedded MIPS ELF executable (``promcvt`` slices the ELF's
    first PT_LOAD at build time, so the monitor arrives as a relinked ELF);
    ``prom-11ee-table`` — the graphics PROM family named in ``prom_format``
    (``0x000011ee`` header); otherwise ``mips-code`` — flat MIPS code (the
    segment loader and the 1.0 R4000 monitor are not ELF).
    """
    if data[:4] == ELF_MAGIC:
        return "elf"
    if len(data) >= 4 and _u32(data, 0) == GFX_PROM_11EE_MAGIC:
        return "prom-11ee-table"
    return "mips-code"


def elf_class(data: bytes) -> Optional[int]:
    """32 or 64 for an ELF image, else None (from e_ident[EI_CLASS])."""
    if data[:4] != ELF_MAGIC:
        return None
    return {1: 32, 2: 64}.get(data[4])


@dataclass(frozen=True)
class IO4Segment:
    """One named, addressable section of an Everest IO4 PROM.

    The shape ``parse_jksw`` already has (type, start_address, entry, length,
    checksum) plus what the segment IS (``name``, ``compression``, ``payload``)
    and its decoded bytes.  ``offset``/``stored_length`` describe the bytes as
    they sit in the file (compressed for the LZW segments); ``length``/``data``
    are the decoded segment, what the loader puts at ``start_address``.
    """
    index: int
    type: int                 # promseg_t.seg_type (0 for the flat JFK4 monitor)
    stype: int                # type & 0xff00
    name: str                 # segment-loader / ip19-monitor / ... / io4-monitor
    description: str
    compression: str          # none / rle / lzw
    start_address: int        # seg_startaddr: where the loader places it
    entry: int                # seg_entry: where it starts executing
    length: int               # decoded length in bytes
    stored_length: int        # bytes occupied in the file
    offset: int               # file offset of those bytes
    checksum: int             # stored checksum (promseg_t.seg_cksum / prom_cksum)
    checksum_ok: bool         # halfword_sum of the STORED bytes equals it
    payload: str              # elf / prom-11ee-table / mips-code
    elf_class: Optional[int]  # 32 / 64 / None
    data: bytes


def _decode_segment(comp: int, stored: bytes) -> bytes:
    if comp == 0x0:
        return stored
    if comp == 0x2:
        return rle_decompress(stored)
    if comp == 0x4:
        return lzw_decompress(stored)
    raise DecompressError("unknown compression bits 0x{:x}".format(comp))


def locate_jksw_segments(data: bytes, segs: List[JKSWSegment]) -> tuple:
    """Find where each segment's stored bytes are; return (layout, offsets).

    Two layouts exist: ``packed`` (``promcvt write_bin``: bytes packed from
    0x320 to EOF) and ``seg_offset`` (a flash image laid out at
    PROMDATA_OFFSET 0x1000).  A layout is accepted only when every segment is
    in bounds AND its own stored checksum matches its declared ``seg_cksum``;
    when neither validates the image is refused rather than misparsed.
    """
    def _valid(offsets):
        for seg, off in zip(segs, offsets):
            if off < 0 or off + seg.length > len(data):
                return False
            if halfword_sum(data[off:off + seg.length]) != seg.checksum:
                return False
        return True

    packed, pos = [], IO4_SEGINFO_END
    for seg in segs:
        packed.append(pos)
        pos += seg.length
    if _valid(packed):
        return "packed", packed
    table = [seg.offset for seg in segs]
    if _valid(table):
        return "seg_offset", table
    raise ValueError(
        "IO4 'JKSW' image: the segment table validates under neither the "
        "packed (0x{:x}) nor the seg_offset layout "
        "(damaged, or a segment runs past EOF)".format(IO4_SEGINFO_END))


def _jksw_segments(data: bytes) -> List[IO4Segment]:
    hdr = _jksw_evpromhdr(data)
    if hdr is None:
        raise ValueError("IO4 'JKSW' image: header/segment table invalid")
    segs = hdr["segments"]
    layout, offsets = locate_jksw_segments(data, segs)
    if layout == "packed":
        end = offsets[-1] + segs[-1].length
        if end != len(data):
            raise ValueError(
                "IO4 'JKSW' image: packed segments end at 0x{:x}, file is "
                "0x{:x} bytes".format(end, len(data)))
    out: List[IO4Segment] = []
    for i, (seg, off) in enumerate(zip(segs, offsets)):
        stype = seg.type & 0xFF00
        comp = seg.type & 0x6
        stored = data[off:off + seg.length]
        cksum_ok = halfword_sum(stored) == seg.checksum
        decoded = _decode_segment(comp, stored)
        name, desc, _cpu = IO4_SEGTYPES.get(
            stype, ("unknown-type-0x%04x" % stype, "unrecognised STYPE", None))
        payload = classify_payload(decoded)
        out.append(IO4Segment(
            index=i, type=seg.type, stype=stype, name=name, description=desc,
            compression=IO4_COMPRESSION.get(comp, "unknown-0x%x" % comp),
            start_address=seg.start_address, entry=seg.entry,
            length=len(decoded), stored_length=seg.length, offset=off,
            checksum=seg.checksum, checksum_ok=cksum_ok,
            payload=payload,
            elf_class=elf_class(decoded) if payload == "elf" else None,
            data=decoded))
    return out


def _jfk4_segments(data: bytes) -> List[IO4Segment]:
    hdr = _jfk4_evpromhdr(data)
    if hdr is None:
        raise ValueError("IO4 'JFK4' image: header invalid")
    code = data[JFK4_CODE_OFFSET:]
    payload = classify_payload(code)
    return [IO4Segment(
        index=0, type=0, stype=0, name="io4-monitor",
        description="IO4 PROM monitor (flat 'JFK4' image built by stand/arcs/"
                    "IO4prom/main.c; load 0x81800000, code at 0x18)",
        compression="none", start_address=hdr["startaddr"], entry=hdr["entry"],
        length=len(code), stored_length=len(code), offset=JFK4_CODE_OFFSET,
        checksum=hdr["cksum"],
        checksum_ok=halfword_sum(code) == hdr["cksum"], payload=payload,
        elf_class=elf_class(code) if payload == "elf" else None, data=code)]


def io4_segments(data: bytes) -> List[IO4Segment]:
    """Return the named, addressable segment list of an Everest IO4 PROM.

    One call for the consumer (the IP25 machine work): each entry carries
    ``name``, ``start_address``, ``entry``, ``length``, ``checksum_ok``,
    ``payload`` and the decoded ``data`` to place at ``start_address``.  For a
    ``JKSW`` image those are the 4 table segments (uncompressed MASTER/loader
    plus the per-CPU monitors and the graphics segment, LZW-decoded); for a
    ``JFK4`` image the single flat IO4 monitor.  Raises ``ValueError`` when the
    image is neither or fails its own checksum/structure.
    """
    fmt = detect_prom_format(data)
    if fmt == FORMAT_IO4_JKSW:
        return _jksw_segments(data)
    if fmt == FORMAT_IO4_JFK4:
        return _jfk4_segments(data)
    raise ValueError("not an Everest IO4 PROM (format {!r})".format(fmt))


def payload_violations(segments: List[IO4Segment]) -> List[tuple]:
    """``[(index, name, reason)]`` where a segment's payload label is untrue.

    A segment labelled ``elf`` must start with ``7f454c46`` (and be a
    big-endian MIPS ELF); one whose bytes DO start with it must be labelled
    ``elf``.  Kept separate from :func:`classify_payload` so the label is a
    recorded field that a test (and a corrupted image) can contradict.
    """
    out = []
    for s in segments:
        starts_elf = s.data[:4] == ELF_MAGIC
        if s.payload == "elf":
            if not starts_elf:
                out.append((s.index, s.name,
                            "labelled 'elf' but data does not start 7f454c46"))
                continue
            data_class = s.data[5] if len(s.data) > 5 else 0
            machine = int.from_bytes(s.data[18:20], "big") if len(s.data) >= 20 else 0
            if data_class != 2 or machine != 8:
                out.append((s.index, s.name,
                            "ELF not big-endian MIPS (EI_DATA={}, e_machine={})"
                            .format(data_class, machine)))
        elif starts_elf:
            out.append((s.index, s.name,
                        "data starts 7f454c46 but payload is {!r}".format(s.payload)))
    return out
