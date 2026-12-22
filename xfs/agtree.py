"""Read and write the short-form B+trees of an allocation group as a whole.

The bnobt, cntbt and inobt of one allocation group are small, 2 blocks of
records per 1000 free extents or 500 inode chunks.  The writers therefore read
all records, change the list and write the complete tree again, as xfs_repair
does.  There is no split, merge or parent-key update to get wrong.
"""

import struct

from pyirix.xfs.constants import XFSCorruptionError

HDR = 16                    # magic, level, numrecs, leftsib, rightsib
NULLBLOCK = 0xFFFFFFFF


def _limits(sb, rec_size, key_size):
    """(records per leaf, children per node)"""
    room = sb['sb_blocksize'] - HDR
    return room // rec_size, room // (key_size + 4)


def _offset(sb, part_offset, agno, agbno):
    return part_offset + (agno * sb['sb_agblocks'] + agbno) * sb['sb_blocksize']


def read_tree(f, part_offset, sb, agno, root, magic, rec_size, key_size):
    """Return (records, blocks): the records in tree order, the tree's blocks."""
    leaf_max, node_max = _limits(sb, rec_size, key_size)
    records, blocks = [], []

    def visit(agbno, want_level):
        if not 0 < agbno < sb['sb_agblocks'] or agbno in seen:
            raise XFSCorruptionError(
                f"AG{agno}: tree {magic:#x} points at block {agbno}")
        seen.add(agbno)
        blocks.append(agbno)
        f.seek(_offset(sb, part_offset, agno, agbno))
        data = f.read(sb['sb_blocksize'])
        if len(data) < sb['sb_blocksize']:
            raise XFSCorruptionError(f"AG{agno}: block {agbno} is past the end")
        got, level, count = struct.unpack_from('>IHH', data)
        if got != magic or (want_level is not None and level != want_level) \
                or level > 8 or count > (node_max if level else leaf_max):
            raise XFSCorruptionError(
                f"AG{agno}: block {agbno} is not a good block of tree {magic:#x}")
        if level == 0:
            records.extend(data[HDR + i * rec_size:HDR + (i + 1) * rec_size]
                           for i in range(count))
            return
        for child in struct.unpack_from(f'>{count}I', data,
                                        HDR + node_max * key_size):
            visit(child, level - 1)

    seen = set()
    visit(root, None)
    return records, blocks


def blocks_needed(sb, nrecs, rec_size, key_size):
    leaf_max, node_max = _limits(sb, rec_size, key_size)
    total = level = max(1, -(-nrecs // leaf_max))
    while level > 1:
        level = -(-level // node_max)
        total += level
    return total


def _share(items, limit):
    """Cut *items* into the fewest runs of at most *limit*, evenly filled."""
    n = max(1, -(-len(items) // limit))
    size, extra = divmod(len(items), n)
    out, at = [], 0
    for i in range(n):
        end = at + size + (i < extra)
        out.append(items[at:end])
        at = end
    return out


def write_tree(f, part_offset, sb, agno, blocks, records, magic, rec_size,
               key_size):
    """Write *records* as a tree into *blocks* (exactly ``blocks_needed``).

    Returns (root block, number of levels).
    """
    leaf_max, node_max = _limits(sb, rec_size, key_size)
    free = iter(blocks)
    level, items = 0, records
    while True:
        runs = _share(items, node_max if level else leaf_max)
        nums = [next(free) for _ in runs]
        above = []
        for i, (num, run) in enumerate(zip(nums, runs)):
            buf = bytearray(sb['sb_blocksize'])
            struct.pack_into('>IHHII', buf, 0, magic, level, len(run),
                             nums[i - 1] if i else NULLBLOCK,
                             nums[i + 1] if i + 1 < len(nums) else NULLBLOCK)
            if level:
                keys = b''.join(k for k, _p in run)
                buf[HDR:HDR + len(keys)] = keys
                struct.pack_into(f'>{len(run)}I', buf, HDR + node_max * key_size,
                                 *(p for _k, p in run))
                key = run[0][0]
            else:
                body = b''.join(run)
                buf[HDR:HDR + len(body)] = body
                key = run[0][:key_size] if run else b''
            f.seek(_offset(sb, part_offset, agno, num))
            f.write(bytes(buf))
            above.append((key, num))
        level += 1
        if len(nums) == 1:
            return nums[0], level
        items = above
