"""Non-blind disk-integrity audit: compare a candidate image against a golden.

Why this exists (and why ``xfs_scan`` is not enough): a filesystem can lose
metadata *structures* while every header that describes them stays valid. The
AG headers, the superblock, and the geometry all pass — so a structural scan
reports 6 PASS / 0 FAIL — while the inode clusters and free-space B-trees the
headers point at are gone. That is invisible to any check that only reads
headers.

Measured instance (2026-09-11): a QEMU-produced Indy disk had **8 contiguous
512KB blocks (4MB) of AG4 entirely zeroed** where the golden held live inode
clusters (``IN`` magic), inode cores, and free-space B-tree roots
(``ABTB``/``0xfeedbabe``). AG4's own superblock copy was byte-identical to the
golden, so ``xfs_scan`` passed it. Both MAME's IRIX and a stock IRIX kernel
rejected the disk at root mount; the cause was an unclean shutdown that lost
metadata the journal never recorded.

The reliable check is a comparison of every 4 KB block whose *golden* content is
an XFS structure. Zeroed file-data blocks are ordinary guest churn; zeroed
*metadata* blocks are data loss. The headers of an allocation group sit in single
sectors and are compared one by one.

A candidate that ends before the golden's file system does has lost everything
behind its end. Limit: a tree or folder block that the guest gave up later and
that now holds a file's zeros is reported too, so use the golden the candidate
was made from.
"""
import struct

from .image import open_disk_image, find_xfs_partition

#: Byte signatures that identify an XFS metadata structure at the start of a block.
XFS_STRUCTURE_SIGNATURES = (
    (b'XFSB', 'superblock'),
    (b'XAGF', 'AG free-space header'),
    (b'XAGI', 'AG inode header'),
    (b'ABTB', 'free-space B-tree by block'),
    (b'ABTC', 'free-space B-tree by size'),
    (b'IABT', 'inode B-tree'),
    (b'BMAP', 'file extent B-tree'),
    (b'XD2B', 'folder block'),
    (b'XD2D', 'folder data'),
    (b'XD2F', 'folder free index'),
)
_BY_MAGIC = dict(XFS_STRUCTURE_SIGNATURES)

#: The unit in which ``lost_blocks`` and ``max_zero_run`` are counted.
COMPARE_BLOCK = 512 * 1024
_UNIT = 4096
_SECTOR = 512


def _structure_at(block):
    """Return the description of the XFS structure ``block`` begins with, or None."""
    name = _BY_MAGIC.get(bytes(block[:4]))
    if name:
        return name
    # Inode: magic, mode, version 1 or 2, format 0 to 4.
    if block[:2] == b'IN' and block[4] in (1, 2) and block[5] <= 4:
        return 'inodes'
    # Version 1 folder: forw, back, magic, pad, count, then the leaf's
    # namebytes and firstused or the node's level.
    magic, pad, count, _, first = struct.unpack_from('>HHHHH', block, 8)
    if pad == 0 and count:
        if magic == 0xfeeb and count <= first <= 0xffff:
            return 'folder leaf'
        if magic == 0xfebe and struct.unpack_from('>H', block, 14)[0] in range(1, 6):
            return 'folder node'
    return None


def _structures_in(chunk):
    """Yield (offset, length, name) for each structure in ``chunk``."""
    for at in range(0, len(chunk) - _SECTOR + 1, _UNIT):
        name = _structure_at(chunk[at:at + 64])
        if name is None:
            continue
        if name != 'superblock':
            yield at, _UNIT, name
            continue
        for sector in range(at, min(at + _UNIT, len(chunk)), _SECTOR):
            name = _BY_MAGIC.get(chunk[sector:sector + 4])
            if name:
                yield sector, _SECTOR, name


def _xfs_partition(f):
    """(byte offset, byte size) of the XFS in ``f``, also without a volume header."""
    part = find_xfs_partition(f)
    if part is None:
        f.seek(0)
        if f.read(4) == b'XFSB':
            part = (0, None)
    if part is None:
        return None
    f.seek(part[0] + 4)
    blocksize, blocks = struct.unpack('>IQ', f.read(12))
    return part[0], blocksize * blocks


def audit_against_golden(candidate, golden):
    """Compare two images; report XFS structures present in ``golden`` but zeroed
    or cut off in ``candidate``.

    Both may be raw or qcow2 (anything :func:`open_disk_image` accepts). Returns
    a dict::

        {structures_in_golden, structures_lost, lost_blocks, max_zero_run,
         verdict, lost_detail, bytes_missing}

    ``verdict`` is ``'CLEAN'`` when no structure was lost. ``lost_blocks`` are the
    numbers of the 512 KB blocks concerned, ``max_zero_run`` the most such blocks
    in a row that are zero where the golden has data. ``lost_detail`` is a list of
    ``(block_index, byte_offset, structure_name, golden_nonzero_bytes)``, counted
    from the start of the file system. ``bytes_missing`` is how much earlier than
    the golden's file system the candidate ends.

    Raises ValueError when the golden holds no XFS or no structure to compare. A
    candidate whose superblock is gone is compared from the golden's offset: that
    is a loss to report, not a reason to stop.
    """
    structures = longest = run = missing = 0
    detail = []
    with open_disk_image(golden) as g, open_disk_image(candidate) as c:
        part = _xfs_partition(g)
        if part is None:
            raise ValueError(f"no XFS partition in {golden}")
        g_base, size = part
        c_part = _xfs_partition(c)
        c_base = c_part[0] if c_part else g_base
        for start in range(0, size, COMPARE_BLOCK):
            want = min(COMPARE_BLOCK, size - start)
            g.seek(g_base + start)
            gb = g.read(want)
            c.seek(c_base + start)
            cb = c.read(want)
            missing += max(0, len(gb) - len(cb))
            cb = cb.ljust(len(gb), b'\0')
            run = run + 1 if any(gb) and not any(cb) else 0
            longest = max(longest, run)
            for at, length, name in _structures_in(gb):
                structures += 1
                if not any(cb[at:at + length]):
                    was = gb[at:at + length]
                    detail.append((start // COMPARE_BLOCK, start + at, name,
                                   len(was) - was.count(0)))
    if not structures:
        raise ValueError(f"no XFS structure found in {golden}")
    return {
        'structures_in_golden': structures,
        'structures_lost': len(detail),
        'lost_blocks': sorted({d[0] for d in detail}),
        'max_zero_run': longest,
        'verdict': 'STRUCTURES LOST' if detail else 'CLEAN',
        'lost_detail': detail,
        'bytes_missing': missing,
    }
