"""Inode allocation via inobt B+tree.

Each AG has one inobt (XFS_IBT_MAGIC) that tracks 64-inode chunks.
Each record: ir_startino(4) + ir_freecount(4) + ir_free(8) = 16 bytes.
ir_free is a 64-bit bitmask: bit N set = inode (ir_startino + N) is free.
"""

import struct

from pyirix.xfs.constants import (
    XFS_AGI_MAGIC, XFS_IBT_MAGIC,
    XFS_INODES_PER_CHUNK, XFS_INOBT_REC_SIZE, XFS_INOBT_KEY_SIZE,
    XFS_INOBT_ALL_FREE, XFS_SB_VERSION_ALIGNBIT,
    XFS_AGI_DADDR, SECTOR_SIZE, NULLAGBLOCK,
    XFSCorruptionError, XFSNoSpaceError,
)
from pyirix.xfs.ondisk import (
    parse_agi, pack_agi,
    parse_inobt_rec, pack_inobt_rec_full,
    agino_to_ino,
)
from pyirix.xfs.btree import BTreeCursor
from pyirix.xfs.agtree import read_tree, write_tree, blocks_needed
from pyirix.xfs.alloc import FreeSpace, alloc_block, alloc_block_at, free_block


def read_agi(f, part_offset, sb, agno):
    """Read the AGI header for an allocation group.

    Returns AGI dict or None.
    """
    agblocks = sb['sb_agblocks']
    blocksize = sb['sb_blocksize']
    ag_offset = part_offset + agno * agblocks * blocksize

    f.seek(ag_offset + XFS_AGI_DADDR * SECTOR_SIZE)
    data = f.read(SECTOR_SIZE)
    if len(data) < 296:
        return None

    agi = parse_agi(data)
    if agi is None or agi['agi_magicnum'] != XFS_AGI_MAGIC:
        return None

    return agi


def write_agi(f, part_offset, sb, agno, agi):
    """Write the AGI header back to disk."""
    agblocks = sb['sb_agblocks']
    blocksize = sb['sb_blocksize']
    ag_offset = part_offset + agno * agblocks * blocksize

    data = pack_agi(agi)
    f.seek(ag_offset + XFS_AGI_DADDR * SECTOR_SIZE)
    f.write(data)
    f.flush()


def _inobt_cursor(f, part_offset, sb, agno, agi):
    """Create a BTreeCursor for the inobt."""
    return BTreeCursor(
        f, part_offset, sb,
        root_block=agi['agi_root'],
        agno=agno,
        magic=XFS_IBT_MAGIC,
        key_size=XFS_INOBT_KEY_SIZE,  # ir_startino only
        rec_size=XFS_INOBT_REC_SIZE,
        long_form=False,
    )


def _load_inobt(f, part_offset, sb, agno):
    """Return (agi, records, tree blocks) of one AG, or None without an AGI."""
    agi = read_agi(f, part_offset, sb, agno)
    if agi is None:
        return None
    raw, blocks = read_tree(f, part_offset, sb, agno, agi['agi_root'],
                            XFS_IBT_MAGIC, XFS_INOBT_REC_SIZE, XFS_INOBT_KEY_SIZE)
    recs = [parse_inobt_rec(r) for r in raw]
    if any(a['ir_startino'] + XFS_INODES_PER_CHUNK > b['ir_startino']
           for a, b in zip(recs, recs[1:])):
        raise XFSCorruptionError(f"AG{agno}: inobt out of order")
    return agi, recs, blocks


def _store_inobt(f, part_offset, sb, agno, agi, recs, blocks):
    """Write the inobt and the AGI, with counters taken from the records."""
    need = blocks_needed(sb, len(recs), XFS_INOBT_REC_SIZE, XFS_INOBT_KEY_SIZE)
    while len(blocks) < need:
        blocks.append(alloc_block(f, part_offset, sb, 1, agno=agno)[1])
    root, levels = write_tree(
        f, part_offset, sb, agno, blocks[:need],
        [pack_inobt_rec_full(r) for r in recs], XFS_IBT_MAGIC,
        XFS_INOBT_REC_SIZE, XFS_INOBT_KEY_SIZE)
    for block in blocks[need:]:
        free_block(f, part_offset, sb, agno, block, 1)
    count = len(recs) * XFS_INODES_PER_CHUNK
    free = sum(r['ir_freecount'] for r in recs)
    sb['sb_icount'] += count - agi['agi_count']
    sb['sb_ifree'] += free - agi['agi_freecount']
    agi.update(agi_root=root, agi_level=levels, agi_count=count,
               agi_freecount=free)
    write_agi(f, part_offset, sb, agno, agi)


def alloc_inode(f, part_offset, sb):
    """Allocate a free inode, making a new chunk when there is none.

    Returns the full inode number, or raises XFSNoSpaceError.
    """
    for make_chunk in (False, True):
        for agno in range(sb['sb_agcount']):
            agi = read_agi(f, part_offset, sb, agno)
            if agi is None or (not make_chunk and agi['agi_freecount'] == 0):
                continue
            if make_chunk and not _alloc_new_chunk(f, part_offset, sb, agno):
                continue
            agi, recs, blocks = _load_inobt(f, part_offset, sb, agno)
            rec = next((r for r in recs if r['ir_freecount'] > 0), None)
            if rec is None:
                raise XFSCorruptionError(
                    f"AG{agno}: agi_freecount {agi['agi_freecount']}, but no "
                    f"chunk has a free inode")
            low = rec['ir_free'] & -rec['ir_free']
            if low == 0:
                raise XFSCorruptionError(f"AG{agno}: bad inobt record")
            rec['ir_free'] ^= low
            rec['ir_freecount'] -= 1
            agino = rec['ir_startino'] + low.bit_length() - 1
            agi['agi_newino'] = rec['ir_startino']
            _store_inobt(f, part_offset, sb, agno, agi, recs, blocks)
            _zero_inode(f, part_offset, sb, agno, agino)
            return agino_to_ino(sb, agno, agino)
    raise XFSNoSpaceError("No space for new inode chunk in any AG")


def free_inode(f, part_offset, sb, ino):
    """Free an inode back to its AG and give it the on-disk form of a free one."""
    from pyirix.xfs.ondisk import ino_to_agno, ino_to_agino

    agno, agino = ino_to_agno(sb, ino), ino_to_agino(sb, ino)
    loaded = _load_inobt(f, part_offset, sb, agno)
    if loaded is None:
        raise XFSCorruptionError(f"Cannot read AGI for AG {agno}")
    agi, recs, blocks = loaded
    # A chunk may start on any block, not only at a multiple of 64 inodes.
    rec = next((r for r in recs if
                0 <= agino - r['ir_startino'] < XFS_INODES_PER_CHUNK), None)
    if rec is None:
        raise XFSCorruptionError(f"Inode {ino} is in no chunk")
    bit = 1 << (agino - rec['ir_startino'])
    if rec['ir_free'] & bit:
        raise XFSCorruptionError(f"Inode {ino} is already free")
    rec['ir_free'] |= bit
    rec['ir_freecount'] += 1
    _store_inobt(f, part_offset, sb, agno, agi, recs, blocks)
    _zero_inode(f, part_offset, sb, agno, agino)


def free_inode_bytes(sb):
    """The on-disk form of a FREE inode.

    Real IRIX/XFS does NOT leave a free inode as zeros: it carries the ``IN``
    magic with mode 0, version 1, format EXTENTS, and ``di_next_unlinked =
    NULLAGINO``.  Verified against the golden image, whose 207 free slots all
    carry exactly ``494e 0000 01 02 ... ffffffff``.

    Writing zeros instead leaves free slots whose magic is 0, which shows up as
    ``scan_inode_magic(...)['bad_free']``.  This is a FIDELITY fix: it removes
    that deviation, but it was measured NOT to be the cause of the root-mount
    panic that `_alloc_new_chunk` was suspected of (an image with the corrected
    free-inode form still failed to mount).  Do not treat `bad_free` as a
    corruption signal -- `bad_alloc` is the field that means "an ALLOCATED
    inode is uninitialised".
    """
    inodesize = sb['sb_inodesize']
    buf = bytearray(inodesize)
    buf[0:2] = b'IN'          # di_magic
    buf[2:4] = (0).to_bytes(2, 'big')          # di_mode = 0
    buf[4] = 1                                 # di_version
    buf[5] = 2                                 # di_format = EXTENTS
    buf[96:100] = (0xFFFFFFFF).to_bytes(4, 'big')   # di_next_unlinked = NULLAGINO
    return bytes(buf)


def _zero_inode(f, part_offset, sb, agno, agino):
    """Return an on-disk inode to the FREE form (not all-zeros)."""
    from pyirix.xfs.ondisk import ino_to_offset, agino_to_ino

    full_ino = agino_to_ino(sb, agno, agino)
    offset = ino_to_offset(sb, full_ino, part_offset)

    f.seek(offset)
    f.write(free_inode_bytes(sb))
    f.flush()


def _alloc_new_chunk(f, part_offset, sb, agno):
    """Make 64 more free inodes in one AG.  False when it has no room.

    The chunk starts on the boundary the superblock asks for; without one, on
    an even block if possible (IRIX 6.5 disks have only those when the
    alignment bit is set), else on any.
    """
    inodesize, blocksize = sb['sb_inodesize'], sb['sb_blocksize']
    per_block = blocksize // inodesize
    nblocks = max(1, XFS_INODES_PER_CHUNK // per_block)

    space = FreeSpace(f, part_offset, sb, agno)
    want = sb['sb_inoalignmt'] if sb['sb_versionnum'] & XFS_SB_VERSION_ALIGNBIT \
        else 0
    for align in (want,) if want > 1 else (2, 1):
        fits = [(have, start + -start % align) for start, have in space.extents
                if have >= nblocks + -start % align]
        if fits:
            break
    else:
        return False
    agbno = min(fits)[1]
    alloc_block_at(f, part_offset, sb, agno, agbno, nblocks)

    # IRIX checks the magic of free inodes too, so do not write zeros.
    f.seek(part_offset + (agno * sb['sb_agblocks'] + agbno) * blocksize)
    f.write(free_inode_bytes(sb) * (nblocks * per_block))

    agi, recs, blocks = _load_inobt(f, part_offset, sb, agno)
    recs += [{'ir_startino': agbno * per_block + i,
              'ir_freecount': XFS_INODES_PER_CHUNK,
              'ir_free': XFS_INOBT_ALL_FREE}
             for i in range(0, nblocks * per_block, XFS_INODES_PER_CHUNK)]
    recs.sort(key=lambda r: r['ir_startino'])
    _store_inobt(f, part_offset, sb, agno, agi, recs, blocks)
    return True
