"""Block allocation via AG free space B+trees (bnobt and cntbt).

Each AG has two free space B+trees:
- bnobt (XFS_ABTB_MAGIC): records sorted by block number
- cntbt (XFS_ABTC_MAGIC): records sorted by (count, block number)

Both use short-form B+tree blocks with 8-byte records:
  ar_startblock(4) + ar_blockcount(4)

An edit loads the whole list of free extents of the group, changes it, and
writes both trees and the AGF again (see agtree.py).
"""

import bisect

from pyirix.xfs.constants import (
    XFS_AGF_MAGIC, XFS_ABTB_MAGIC, XFS_ABTC_MAGIC,
    XFS_ALLOC_REC_SIZE,
    XFS_AGF_DADDR, XFS_AGFL_DADDR, XFS_AGFL_SIZE, SECTOR_SIZE,
    XFSCorruptionError, XFSNoSpaceError,
)
from pyirix.xfs.ondisk import (
    parse_agf, pack_agf, parse_alloc_rec, pack_alloc_rec,
    agbno_to_fsblock, fsblock_to_agno, fsblock_to_agbno,
)
from pyirix.xfs.agtree import read_tree, write_tree, blocks_needed

# On disk a key of these two trees is a whole record, 8 bytes.
_KEY_SIZE = XFS_ALLOC_REC_SIZE
MAXEXTLEN = (1 << 21) - 1           # longest extent an inode can describe


def read_agf(f, part_offset, sb, agno):
    """Read the AGF header for an allocation group.

    Returns AGF dict or None.
    """
    agblocks = sb['sb_agblocks']
    blocksize = sb['sb_blocksize']
    ag_offset = part_offset + agno * agblocks * blocksize

    # AGF is at sector 1 of the AG
    f.seek(ag_offset + XFS_AGF_DADDR * SECTOR_SIZE)
    data = f.read(SECTOR_SIZE)
    if len(data) < 60:
        return None

    agf = parse_agf(data)
    if agf is None or agf['agf_magicnum'] != XFS_AGF_MAGIC:
        return None

    return agf


def write_agf(f, part_offset, sb, agno, agf):
    """Write the AGF header back to disk."""
    agblocks = sb['sb_agblocks']
    blocksize = sb['sb_blocksize']
    ag_offset = part_offset + agno * agblocks * blocksize

    data = pack_agf(agf)
    f.seek(ag_offset + XFS_AGF_DADDR * SECTOR_SIZE)
    f.write(data)
    f.flush()


def read_free_list(f, part_offset, sb, agno, agf):
    """The AG free list: (slots, blocks, problem).  *problem* is None if good."""
    f.seek(part_offset + agno * sb['sb_agblocks'] * sb['sb_blocksize']
           + XFS_AGFL_DADDR * SECTOR_SIZE)
    data = f.read(4 * XFS_AGFL_SIZE)
    first, last, count = agf['agf_flfirst'], agf['agf_fllast'], agf['agf_flcount']
    if max(first, last) >= XFS_AGFL_SIZE or count > XFS_AGFL_SIZE:
        return [], [], f"first {first}, last {last}, count {count}"
    slots = [(first + i) % XFS_AGFL_SIZE for i in range(count)]
    blocks = [int.from_bytes(data[4 * s:4 * s + 4], 'big') for s in slots]
    if (first + count - 1) % XFS_AGFL_SIZE != last:
        return slots, blocks, f"{count} blocks counted, slots {first} to {last}"
    if any(not 0 < b < agf['agf_length'] for b in blocks) \
            or len(set(blocks)) != count:
        return slots, blocks, f"bad block numbers {blocks}"
    return slots, blocks, None


class FreeSpace:
    """The free extents of one allocation group: load, take/give, store."""

    def __init__(self, f, part_offset, sb, agno):
        self.f, self.part_offset, self.sb, self.agno = f, part_offset, sb, agno
        self.agf = read_agf(f, part_offset, sb, agno)
        if self.agf is None:
            raise XFSCorruptionError(f"Cannot read AGF for AG {agno}")
        bno, self._bno_blocks = self._read('agf_bno_root', XFS_ABTB_MAGIC)
        cnt, self._cnt_blocks = self._read('agf_cnt_root', XFS_ABTC_MAGIC)
        self.starts = [s for s, _n in bno]
        self.counts = [n for _s, n in bno]
        end = 0
        for start, count in bno:
            if start < end or count == 0:
                raise XFSCorruptionError(f"AG{agno}: bnobt out of order at {start}")
            end = start + count
        if cnt != sorted(bno, key=lambda r: (r[1], r[0])):
            raise XFSCorruptionError(f"AG{agno}: bnobt and cntbt do not agree")
        if end > self.agf['agf_length'] or \
                sum(self.counts) != self.agf['agf_freeblks']:
            raise XFSCorruptionError(
                f"AG{agno}: agf_freeblks {self.agf['agf_freeblks']}, the tree "
                f"has {sum(self.counts)}")

    def _read(self, root, magic):
        recs, blocks = read_tree(self.f, self.part_offset, self.sb, self.agno,
                                 self.agf[root], magic, XFS_ALLOC_REC_SIZE,
                                 _KEY_SIZE)
        return [parse_alloc_rec(r) for r in recs], blocks

    @property
    def extents(self):
        return list(zip(self.starts, self.counts))

    def take(self, start, count):
        """Remove blocks from the free list; they must all be free."""
        i = bisect.bisect_right(self.starts, start) - 1
        if i < 0 or start + count > self.starts[i] + self.counts[i]:
            raise XFSCorruptionError(
                f"AG{self.agno}: blocks {start}+{count} are not all free")
        first, have = self.starts[i], self.counts[i]
        left = [(first, start - first)] if start > first else []
        right = start + count
        if right < first + have:
            left.append((right, first + have - right))
        self.starts[i:i + 1] = [s for s, _n in left]
        self.counts[i:i + 1] = [n for _s, n in left]

    def give(self, start, count):
        """Add blocks to the free list, joining neighbours."""
        i = bisect.bisect_right(self.starts, start)
        if count <= 0 or start <= 0 or start + count > self.agf['agf_length'] \
                or (i and self.starts[i - 1] + self.counts[i - 1] > start) \
                or (i < len(self.starts) and start + count > self.starts[i]):
            raise XFSCorruptionError(
                f"AG{self.agno}: blocks {start}+{count} are free already or "
                f"outside the group")
        lo = hi = i
        if i and self.starts[i - 1] + self.counts[i - 1] == start:
            lo, start, count = i - 1, self.starts[i - 1], count + self.counts[i - 1]
        if i < len(self.starts) and start + count == self.starts[i]:
            hi, count = i + 1, count + self.counts[i]
        self.starts[lo:hi] = [start]
        self.counts[lo:hi] = [count]

    def choose(self, count):
        """(start, length) of the free extent to cut *count* blocks from.

        The smallest one that is longer than *count*; an exact fit only when
        there is no longer one.  None when nothing fits.
        """
        best = exact = None
        for start, have in zip(self.starts, self.counts):
            if have == count:
                exact = exact or (start, have)
            elif have > count and (best is None or have < best[1]):
                best = (start, have)
        return best or exact

    def _put_on_free_list(self, block):
        """Append one block to the AG free list (AGFL, sector 3 of the AG)."""
        agf = self.agf
        if agf['agf_flcount'] >= XFS_AGFL_SIZE:
            raise XFSNoSpaceError(f"AG{self.agno}: free list is full")
        # An empty list starts where the next block goes; see mkfs.py.
        agf['agf_fllast'] = (agf['agf_fllast'] + 1) % XFS_AGFL_SIZE
        if agf['agf_flcount'] == 0:
            agf['agf_flfirst'] = agf['agf_fllast']
        agf['agf_flcount'] += 1
        self.f.seek(self.part_offset + self.agno * self.sb['sb_agblocks']
                    * self.sb['sb_blocksize'] + XFS_AGFL_DADDR * SECTOR_SIZE
                    + 4 * agf['agf_fllast'])
        self.f.write(block.to_bytes(4, 'big'))

    def _take_from_free_list(self):
        """Remove and return the first block of the free list, or None."""
        agf = self.agf
        _slots, blocks, problem = read_free_list(
            self.f, self.part_offset, self.sb, self.agno, agf)
        if problem or not blocks:
            return None
        agf['agf_flfirst'] = (agf['agf_flfirst'] + 1) % XFS_AGFL_SIZE
        agf['agf_flcount'] -= 1
        return blocks[0]

    def store(self):
        """Write both trees and the AGF; adjust ``sb_fdblocks`` in *sb*.

        Freeing a tree block can add a record and so make the trees need more
        blocks again.  Such a block goes to the AG's free list, as in XFS, and
        growing trees take from that list first.  ``sb_fdblocks`` counts the
        free blocks, the free list, and all tree blocks except the two roots.
        """
        spare = self._bno_blocks + self._cnt_blocks
        counted = (self.agf['agf_freeblks'] + self.agf['agf_flcount']
                   + len(spare))
        for _ in range(1000):
            need = blocks_needed(self.sb, len(self.starts), XFS_ALLOC_REC_SIZE,
                                 _KEY_SIZE)
            if len(spare) > 2 * need:
                before = self.starts[:], self.counts[:]
                self.give(spare[-1], 1)
                if len(spare) - 1 < 2 * blocks_needed(
                        self.sb, len(self.starts), XFS_ALLOC_REC_SIZE, _KEY_SIZE):
                    self.starts, self.counts = before
                    self._put_on_free_list(spare[-1])
                spare.pop()
            elif len(spare) < 2 * need:
                block = self._take_from_free_list()
                if block is not None:
                    spare.append(block)
                    continue
                # cut from the longest extent: that adds no record
                if not self.counts:
                    raise XFSNoSpaceError(f"AG{self.agno}: no block for a tree")
                i = self.counts.index(max(self.counts))
                block = self.starts[i]
                self.take(block, 1)
                spare.append(block)
            else:
                break
        else:
            raise XFSNoSpaceError(f"AG{self.agno}: free-space trees do not fit")

        recs = self.extents
        agf, args = self.agf, (XFS_ALLOC_REC_SIZE, _KEY_SIZE)
        for blocks, order, magic, name in (
                (spare[:need], recs, XFS_ABTB_MAGIC, 'bno'),
                (spare[need:], sorted(recs, key=lambda r: (r[1], r[0])),
                 XFS_ABTC_MAGIC, 'cnt')):
            root, levels = write_tree(
                self.f, self.part_offset, self.sb, self.agno, blocks,
                [pack_alloc_rec(s, n) for s, n in order], magic, *args)
            agf[f'agf_{name}_root'], agf[f'agf_{name}_level'] = root, levels
        self._bno_blocks, self._cnt_blocks = spare[:need], spare[need:]
        free = sum(self.counts)
        self.sb['sb_fdblocks'] += (free + agf['agf_flcount'] + len(spare)
                                   - counted)
        agf['agf_freeblks'] = free
        agf['agf_longest'] = max(self.counts, default=0)
        write_agf(self.f, self.part_offset, self.sb, self.agno, agf)


def alloc_block(f, part_offset, sb, count, agno=None):
    """Allocate contiguous blocks from one AG, the first that has them.

    Returns (agno, agbno, count) or raises XFSNoSpaceError.
    """
    for ag in [agno] if agno is not None else range(sb['sb_agcount']):
        agf = read_agf(f, part_offset, sb, ag)
        if agf is None or agf['agf_longest'] < count:
            continue
        space = FreeSpace(f, part_offset, sb, ag)
        chosen = space.choose(count)
        if chosen is None:
            continue
        space.take(chosen[0], count)
        space.store()
        return ag, chosen[0], count
    raise XFSNoSpaceError(f"No free space for {count} blocks")


def alloc_block_at(f, part_offset, sb, agno, agbno, count):
    """Allocate these blocks; they must be free."""
    space = FreeSpace(f, part_offset, sb, agno)
    space.take(agbno, count)
    space.store()


def free_block(f, part_offset, sb, agno, agbno, count):
    """Free blocks of one AG.  Raises when one of them is free already."""
    space = FreeSpace(f, part_offset, sb, agno)
    space.give(agbno, count)
    space.store()


def free_fsblocks(f, part_offset, sb, extents):
    """Free (fsblock, count) extents, writing each AG's trees once."""
    by_ag = {}
    for fsblock, count in extents:
        by_ag.setdefault(fsblock_to_agno(sb, fsblock), []).append(
            (fsblock_to_agbno(sb, fsblock), count))
    for agno, pieces in sorted(by_ag.items()):
        space = FreeSpace(f, part_offset, sb, agno)
        for agbno, count in pieces:
            space.give(agbno, count)
        space.store()


def alloc_blocks_for_file(f, part_offset, sb, count, agno=None):
    """Allocate blocks for a file, in one extent if possible.

    Returns list of (fsblock, extent_count) tuples.  When no extent is long
    enough the longest ones are used, so the file has as few as possible.
    """
    ags = [agno] if agno is not None else range(sb['sb_agcount'])
    agfs = {ag: read_agf(f, part_offset, sb, ag) for ag in ags}
    if sum(a['agf_freeblks'] for a in agfs.values() if a) < count:
        raise XFSNoSpaceError(f"No free space for {count} blocks")
    out = []
    while count:
        want = min(count, MAXEXTLEN)
        try:
            ag, agbno, got = alloc_block(f, part_offset, sb, want, agno=agno)
        except XFSNoSpaceError:
            longest = {ag: (read_agf(f, part_offset, sb, ag) or
                            {'agf_longest': 0})['agf_longest'] for ag in ags}
            ag = max(longest, key=longest.get)
            if not longest[ag]:
                raise
            ag, agbno, got = alloc_block(f, part_offset, sb,
                                         min(want, longest[ag]), agno=ag)
        out.append((agbno_to_fsblock(sb, ag, agbno), got))
        count -= got
    return out
