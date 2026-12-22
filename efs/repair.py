"""pyirix.efs.repair — EFS diagnostics and repair.

  check_efs()             — read-only fsck-style inspection
  verify_checksum()       — recompute the EFS superblock checksum
  recover_superblock()    — rewrite a corrupt primary superblock from the
                            replica (every EFS has a backup SB at fs_size-1)

The primary superblock lives at block 1 of the partition; a replica lives at
block (fs_replsb). The 32-bit checksum (offset 88) is an XOR of the big-endian
16-bit words over bytes 0..87 with a left-rotate after each word (per the IRIX
kernel efs_vfsops.c).
"""

import struct

from pyirix.efs.reader import (
    find_efs_partition, read_superblock, read_inode, read_dir_entries,
    EFS_MAGIC, EFS_MAGIC_NEW, EFS_BLOCK_SIZE, EFS_ROOT_INODE, S_IFMT, S_IFDIR,
)
from pyirix.efs.reader import (
    get_all_extents, EFS_INOPBB, EFS_INODE_SIZE, EFS_MAX_EXTENTS, S_IFREG, S_IFLNK,
)
from pyirix.efs.builder import bit_free, mark_allocated, mark_free
from pyirix.xfs.repair import Finding, CheckReport   # reuse the report types


def compute_checksum(sb_bytes):
    """EFS superblock checksum over bytes 0..87 (XOR of BE 16-bit words,
    rotate-left 1 after each)."""
    checksum = 0
    for i in range(0, 88, 2):
        word = struct.unpack('>H', sb_bytes[i:i + 2])[0]
        checksum ^= word
        sign = 1 if (checksum & 0x80000000) else 0
        checksum = ((checksum << 1) | sign) & 0xFFFFFFFF
    return checksum


def verify_checksum(f, part_offset):
    """Return (ok, stored, computed) for the primary superblock checksum."""
    f.seek(part_offset + EFS_BLOCK_SIZE)
    sb_bytes = f.read(512)
    stored = struct.unpack('>I', sb_bytes[88:92])[0]
    computed = compute_checksum(sb_bytes)
    return (stored == computed, stored, computed)


def iter_used_inodes(f, part_offset, sb):
    """Yield (inode, mode) for every inode in use, reading a table at a time."""
    cgisize = sb['fs_cgisize']
    for cg in range(sb['fs_ncg']):
        f.seek(part_offset + (sb['fs_firstcg'] + cg * sb['fs_cgfsize'])
               * EFS_BLOCK_SIZE)
        table = f.read(cgisize * EFS_BLOCK_SIZE)
        for i in range(len(table) // EFS_INODE_SIZE):
            pos = i * EFS_INODE_SIZE
            mode = (table[pos] << 8) | table[pos + 1]
            if mode:
                yield cg * cgisize * EFS_INOPBB + i, mode


def iter_owned_extents(f, part_offset, sb):
    """Yield (inode, first block, length) for every block a file holds.

    Covers data blocks and the blocks of indirect extent tables, for regular
    files, directories and symlinks; other types keep no blocks.
    """
    for ino, mode in iter_used_inodes(f, part_offset, sb):
        if mode & S_IFMT not in (S_IFREG, S_IFDIR, S_IFLNK):
            continue
        inode = read_inode(f, part_offset, sb, ino)
        extents = list(get_all_extents(f, part_offset, inode))
        if inode['numextents'] > EFS_MAX_EXTENTS and inode['extents']:
            # ex_offset of the first entry: how many of the 12 are in use
            extents += inode['extents'][:inode['extents'][0]['offset']]
        for e in extents:
            yield ino, e['bn'], e['length']


def data_ranges(sb):
    """The (start, end) block ranges that may hold file data, one per CG.

    The bitmap alone does not say this: IRIX leaves inode-table blocks marked
    free (801 of 1069 on a 4.0.5 disk, 210640 on a 5.3 disk), and its
    ``fs_tfree`` does not count them.  Keeping to one range per cylinder group
    also keeps an extent from crossing into the next one.
    """
    replsb = sb['fs_replsb']
    for cg in range(sb['fs_ncg']):
        start = sb['fs_firstcg'] + cg * sb['fs_cgfsize']
        end = min(start + sb['fs_cgfsize'], sb['fs_size'])
        start += sb['fs_cgisize']
        if start < replsb < end:
            yield start, replsb
            start = replsb + 1
        elif start == replsb:
            start += 1
        if start < end:
            yield start, end


def _bitmap_offset(part_offset, sb):
    return part_offset + (sb['fs_bmblock'] or 2) * EFS_BLOCK_SIZE


def compare_bitmap(f, part_offset, sb):
    """Compare the free-space bitmap with the files.

    Returns (used_but_free, lost, bitmap, wanted): two block counts, the bitmap
    on disk and the one the files call for.  Bits of inode tables are copied,
    not judged: IRIX leaves some of them free.
    """
    f.seek(_bitmap_offset(part_offset, sb))
    bitmap = f.read(sb['fs_bmsize'])
    wanted = bytearray(bitmap)
    limit = len(bitmap) * 8
    ranges = [(s, min(e, limit)) for s, e in data_ranges(sb)]
    for start, end in ranges:
        b = start
        while b < end:
            if b & 7 == 0 and b + 8 <= end:
                wanted[b >> 3] = 0xFF
                b += 8
            else:
                mark_free(wanted, b)
                b += 1
    for b in range(min(sb['fs_firstcg'], limit)):     # boot block .. bitmap
        mark_allocated(wanted, b)
    if sb['fs_replsb'] < min(sb['fs_size'], limit):
        mark_allocated(wanted, sb['fs_replsb'])
    for _ino, bn, length in iter_owned_extents(f, part_offset, sb):
        for b in range(bn, min(bn + length, limit)):
            mark_allocated(wanted, b)
    used_but_free = lost = 0
    for i, (have, want) in enumerate(zip(bitmap, wanted)):
        if have != want:
            used_but_free += bin(have & ~want & 0xFF).count('1')
            lost += bin(want & ~have & 0xFF).count('1')
    return used_but_free, lost, bitmap, wanted


def rebuild_bitmap(f, part_offset, dry_run=True):
    """Rewrite the free-space bitmap and free count from the files.

    For images changed by pyirix versions that wrote the bitmap bits in the
    wrong order.  Refuses when two files claim the same block.
    """
    sb = read_superblock(f, part_offset)
    if sb is None:
        return {'changed': False, 'reason': 'no readable superblock'}
    owner = {}
    for ino, bn, length in iter_owned_extents(f, part_offset, sb):
        for b in range(bn, bn + length):
            if owner.setdefault(b, ino) != ino:
                return {'changed': False, 'reason':
                        f'block {b} is claimed by inodes {owner[b]} and {ino}'}
    used_but_free, lost, bitmap, wanted = compare_bitmap(f, part_offset, sb)
    if bytes(wanted) == bitmap:
        return {'changed': False, 'reason': 'bitmap already matches the files'}
    if not dry_run:
        f.seek(_bitmap_offset(part_offset, sb))
        f.write(bytes(wanted))
        tfree = sum(bit_free(wanted, b) for s, e in data_ranges(sb)
                    for b in range(s, min(e, len(wanted) * 8)))
        for block in {1, sb['fs_replsb']} - {0}:
            f.seek(part_offset + block * EFS_BLOCK_SIZE)
            raw = bytearray(f.read(EFS_BLOCK_SIZE))
            if not _looks_like_sb(raw):
                continue
            struct.pack_into('>i', raw, 48, tfree)
            struct.pack_into('>I', raw, 88, compute_checksum(bytes(raw)))
            f.seek(part_offset + block * EFS_BLOCK_SIZE)
            f.write(bytes(raw))
        f.flush()
    return {'changed': not dry_run, 'reason':
            f'{used_but_free} blocks in use were marked free, '
            f'{lost} unused blocks were marked in use'}


def _looks_like_sb(block):
    if len(block) < 32:
        return False
    magic = struct.unpack('>I', block[28:32])[0]
    return magic in (EFS_MAGIC, EFS_MAGIC_NEW)


def find_replica_superblock(f, part_offset):
    """Locate a valid replica superblock. Returns (byte_offset, block_no) or None.

    Uses fs_replsb / fs_size from the primary if it is readable; otherwise scans
    the partition for a block carrying the EFS magic.
    """
    sb = read_superblock(f, part_offset)
    if sb is not None:
        for blk in (sb.get('fs_replsb'), sb.get('fs_size', 0) - 1):
            if blk and blk > 1:
                off = part_offset + blk * EFS_BLOCK_SIZE
                f.seek(off)
                if _looks_like_sb(f.read(512)):
                    return (off, blk)
    # Scan (primary unreadable): superblock copies carry magic at byte 28.
    import os
    size = os.fstat(f.fileno()).st_size
    pos = part_offset + 2 * EFS_BLOCK_SIZE
    while pos + 512 <= size:
        f.seek(pos)
        if _looks_like_sb(f.read(512)):
            return (pos, (pos - part_offset) // EFS_BLOCK_SIZE)
        pos += EFS_BLOCK_SIZE
    return None


def check_efs(f):
    """Read-only structural check of an EFS disc image. Returns a CheckReport."""
    r = CheckReport()
    part = find_efs_partition(f)
    if not part:
        r.add('FAIL', 'partition', "no EFS partition found (volume header / magic scan)")
        return r
    part_offset, part_size = part
    r.add('PASS', 'partition', f"EFS partition at byte {part_offset} ({part_size} bytes)")

    f.seek(part_offset + EFS_BLOCK_SIZE)
    sb_bytes = f.read(512)
    magic = struct.unpack('>I', sb_bytes[28:32])[0]
    if magic not in (EFS_MAGIC, EFS_MAGIC_NEW):
        r.add('FAIL', 'sb_magic', f"primary superblock magic {magic:#08x} invalid")
        if find_replica_superblock(f, part_offset):
            r.add('INFO', 'replica', "a valid replica superblock is available")
        return r
    r.add('PASS', 'sb_magic', "superblock magic OK")

    ok, stored, computed = verify_checksum(f, part_offset)
    if ok:
        r.add('PASS', 'checksum', f"superblock checksum OK ({stored:#010x})")
    else:
        r.add('FAIL', 'checksum',
              f"superblock checksum {stored:#010x} != computed {computed:#010x}")

    sb = read_superblock(f, part_offset)
    fs_size = sb['fs_size']
    if fs_size != sb['fs_firstcg'] + sb['fs_cgfsize'] * sb['fs_ncg']:
        r.add('WARN', 'geometry',
              "fs_size != fs_firstcg + fs_cgfsize*fs_ncg (EFS invariant)")
    else:
        r.add('PASS', 'geometry', "cylinder-group geometry consistent")

    root = read_inode(f, part_offset, sb, EFS_ROOT_INODE)
    if root is None or (root['mode'] & S_IFMT) != S_IFDIR:
        r.add('FAIL', 'root_inode', "root inode missing or not a directory")
    else:
        n = len(read_dir_entries(f, part_offset, sb, root))
        r.add('PASS', 'root_inode', f"root directory readable ({n} entries)")

    used, bad_dirs = 0, []
    for ino, mode in iter_used_inodes(f, part_offset, sb):
        used += 1
        if mode & S_IFMT != S_IFDIR:
            continue
        inode = read_inode(f, part_offset, sb, ino)
        if inode['size'] != EFS_BLOCK_SIZE * sum(
                e['length'] for e in get_all_extents(f, part_offset, inode)):
            bad_dirs.append(ino)
    if bad_dirs:
        r.add('FAIL', 'dir_size', f"{len(bad_dirs)} folders whose size does not "
              f"cover their blocks (first: inode {bad_dirs[0]})")
    else:
        r.add('PASS', 'dir_size', "the size of every folder covers its blocks")
    free = sb['fs_ncg'] * sb['fs_cgisize'] * EFS_INOPBB - used - 2
    if sb['fs_tinode'] != free:
        r.add('WARN', 'free_inodes', f"superblock counts {sb['fs_tinode']} free "
              f"inodes, there are {free}")

    used_but_free, lost, _have, _want = compare_bitmap(f, part_offset, sb)
    if used_but_free:
        r.add('FAIL', 'bitmap', f"{used_but_free} blocks in use are marked free")
    else:
        r.add('PASS', 'bitmap', "no block of a file is marked free")
    if lost:
        r.add('WARN', 'bitmap_lost', f"{lost} unused blocks are marked in use")
    return r


def recover_superblock(f, part_offset, dry_run=True):
    """Rewrite a corrupt primary superblock from the replica."""
    f.seek(part_offset + EFS_BLOCK_SIZE)
    if _looks_like_sb(f.read(512)):
        return {'changed': False, 'reason': 'primary superblock magic is valid'}
    rep = find_replica_superblock(f, part_offset)
    if not rep:
        return {'changed': False, 'reason': 'no replica superblock found'}
    off, blk = rep
    if not dry_run:
        f.seek(off)
        good = f.read(512)
        f.seek(part_offset + EFS_BLOCK_SIZE)
        f.write(good)
        f.flush()
    return {'changed': not dry_run, 'source_block': blk,
            'reason': f'recovered primary superblock from replica at block {blk}'}
