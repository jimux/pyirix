"""XFS version 1 directories in blocks, as IRIX writes them.

One block: a leaf (0xFEEB) with entries sorted by name hash, at directory block
0.  More: a tree whose root node (0xFEBE) is at directory block 0.  A node entry
is (greatest hash below, child), and the child is a block number WITHIN THE
DIRECTORY, so the inode's extents must map every leaf and node.  Leaves and the
nodes of one level are linked by the same numbers; 0 means none.
(xfs_da_btree.h, xfs_dir_leaf.h; checked with xfsprogs 3.1.11.)

An insert or remove rewrites one leaf when it can.  When a leaf overflows or
becomes empty the whole directory is written again, its leaves 3/4 full.
"""

import struct

from pyirix.xfs.alloc import alloc_blocks_for_file, free_fsblocks
from pyirix.xfs.constants import (
    XFS_DA_NODE_MAGIC, XFS_DIR_LEAF_MAGIC, XFSCorruptionError, XFSNoSpaceError,
)
from pyirix.xfs.inode import fork_blocks, get_data_fork, get_extents, set_extents
from pyirix.xfs.ondisk import fsblock_to_offset, xfs_da_hashname

LEAF_HDR, NODE_HDR, ENTRY = 32, 16, 8
NAME_HDR = 8                                    # inode number before a name
LEGACY_INDEX = "index in the wrong format of older pyirix versions"


class DirV1:
    """A block-format version 1 directory, opened from its inode."""

    def __init__(self, f, part_offset, sb, inode):
        self.f, self.part_offset, self.sb, self.inode = f, part_offset, sb, inode
        self.bs = sb['sb_blocksize']
        self.map = {}                            # directory block -> fsblock
        for off, start, count in get_extents(f, part_offset, sb, inode):
            for i in range(count):
                self.map[off + i] = start + i
        self.legacy = self._adopt_old_pyirix_leaves()

    def _adopt_old_pyirix_leaves(self):
        """Accept the wrong format older pyirix versions wrote.

        They mapped only the node block and stored disk block numbers in it.
        Its leaves belong to no inode.  Mapping them here makes the directory
        readable, and the next write stores it in the right format.
        """
        if set(self.map) != {0}:
            return False
        magic, count, _level, data = self._header(0)
        if magic != XFS_DA_NODE_MAGIC:
            return False
        blocks = [struct.unpack_from('>I', data, NODE_HDR + i * ENTRY + 4)[0]
                  for i in range(min(count, (self.bs - NODE_HDR) // ENTRY))]
        for i, fsblock in enumerate(blocks):
            self.f.seek(fsblock_to_offset(self.sb, self.part_offset, fsblock) + 8)
            if self.f.read(2) != struct.pack('>H', XFS_DIR_LEAF_MAGIC):
                return False
        self.map.update({i + 1: b for i, b in enumerate(blocks)})
        return True

    # ── Reading ─────────────────────────────────────────────────────

    def _header(self, block):
        if block not in self.map:
            raise XFSCorruptionError(f"directory block {block} is not mapped")
        self.f.seek(fsblock_to_offset(self.sb, self.part_offset, self.map[block]))
        data = self.f.read(self.bs)
        if len(data) < self.bs:
            raise XFSCorruptionError(f"directory block {block} is past the end")
        magic, _pad, count, level = struct.unpack_from('>4H', data, 8)
        return magic, count, level, data

    def _leaf(self, block):
        """[(hash, inode number, name bytes)] of a leaf, checked."""
        magic, count, _x, data = self._header(block)
        if magic != XFS_DIR_LEAF_MAGIC:
            raise XFSCorruptionError(f"directory block {block}: magic {magic:#x}")
        if LEAF_HDR + count * ENTRY > self.bs:
            raise XFSCorruptionError(f"directory block {block}: {count} entries")
        out = []
        for i in range(count):
            hashval, at, length = struct.unpack_from('>IHB', data, LEAF_HDR + i * ENTRY)
            if length == 0 or at < LEAF_HDR + count * ENTRY \
                    or at + NAME_HDR + length > self.bs:
                raise XFSCorruptionError(f"directory block {block}: bad entry {i}")
            out.append((hashval, struct.unpack_from('>Q', data, at)[0],
                        data[at + NAME_HDR:at + NAME_HDR + length]))
        return out

    def _walk(self, hashval=None, block=0, path=(), depth=None):
        """Yield (path, leaf block) in hash order; path = ((node, index), ...).

        With *hashval* only the leaves that can hold it.
        """
        magic, count, level, data = self._header(block)
        if magic != XFS_DA_NODE_MAGIC:
            if depth:
                raise XFSCorruptionError(f"directory block {block}: leaf too high")
            yield path, block
            return
        if not 0 < count <= (self.bs - NODE_HDR) // ENTRY or not 0 < level < 6 \
                or (depth is not None and level != depth):
            raise XFSCorruptionError(f"directory block {block}: bad node")
        for i in range(count):
            greatest, child = struct.unpack_from('>II', data, NODE_HDR + i * ENTRY)
            if hashval is not None and greatest < hashval:
                continue
            if self.legacy:
                child = i + 1
            yield from self._walk(hashval, child, path + ((block, i),), level - 1)
            if hashval is not None and greatest > hashval:
                return

    def entries(self):
        """All entries in hash order, '.' and '..' included."""
        return [e for _path, block in self._walk() for e in self._leaf(block)]

    def problems(self):
        """What a strict reader finds wrong; [] when the directory is good."""
        if self.legacy:
            return [LEGACY_INDEX]
        bad, seen, before, last = [], set(), 0, 0
        try:
            leaves = list(self._walk())
            for i, (path, block) in enumerate(leaves):
                data = self._header(block)[3]
                forw, back = struct.unpack_from('>II', data)
                follow = leaves[i + 1][1] if i + 1 < len(leaves) else 0
                if (forw, back) != (follow, before):
                    bad.append(f"block {block}: wrong neighbours")
                before = block
                seen.add(block)
                entries = self._leaf(block)
                hashes = [e[0] for e in entries]
                if not entries or hashes != sorted(hashes) or hashes[0] < last:
                    bad.append(f"block {block}: empty or out of order")
                    continue
                last = hashes[-1]
                if any(h != xfs_da_hashname(n) for h, _i, n in entries):
                    bad.append(f"block {block}: wrong hash")
                if struct.unpack_from('>H', data, 14)[0] != sum(
                        len(n) for _h, _i, n in entries):
                    bad.append(f"block {block}: wrong namebytes")
                for node, index in reversed(path):
                    _m, count, _l, nd = self._header(node)
                    seen.add(node)
                    if struct.unpack_from('>I', nd, NODE_HDR + index * ENTRY)[0] != last:
                        bad.append(f"block {node}: entry {index} has a wrong hash")
                    if index + 1 < count:
                        break
            names = [n for _h, _i, n in self.entries()]
            if len(set(names)) != len(names):
                bad.append("a name occurs twice")
            if b'.' not in names or b'..' not in names:
                bad.append("no . or ..")
        except XFSCorruptionError as exc:
            bad.append(str(exc))
        if not bad and seen != set(self.map):
            bad.append(f"{len(set(self.map) - seen)} blocks are not in the tree")
        return bad

    # ── Writing ─────────────────────────────────────────────────────

    def _write(self, block, data):
        self.f.seek(fsblock_to_offset(self.sb, self.part_offset, self.map[block]))
        self.f.write(bytes(data))

    def _write_leaf(self, block, entries, forw, back):
        data, at = bytearray(self.bs), self.bs
        for i, (hashval, ino, name) in enumerate(entries):
            at -= NAME_HDR + len(name)
            struct.pack_into('>Q', data, at, ino)
            data[at + NAME_HDR:at + NAME_HDR + len(name)] = name
            struct.pack_into('>IHBB', data, LEAF_HDR + i * ENTRY,
                             hashval, at, len(name), 0)
        end = LEAF_HDR + len(entries) * ENTRY
        struct.pack_into('>IIHHHHHBBHH', data, 0, forw, back, XFS_DIR_LEAF_MAGIC, 0,
                         len(entries), sum(len(e[2]) for e in entries), at, 0, 0,
                         end, at - end)
        self._write(block, data)

    def _fits(self, entries):
        return LEAF_HDR + sum(map(_size, entries)) <= self.bs

    def _replace_leaf(self, path, block, entries):
        """Write a changed leaf and the greatest hashes above it."""
        forw, back = struct.unpack_from('>II', self._header(block)[3])
        self._write_leaf(block, entries, forw, back)
        for node, index in reversed(path):
            _magic, count, _level, data = self._header(node)
            data = bytearray(data)
            struct.pack_into('>I', data, NODE_HDR + index * ENTRY, entries[-1][0])
            self._write(node, data)
            if index + 1 < count:
                break

    def insert(self, name, ino):
        new = (xfs_da_hashname(name), ino, name)
        if not self.legacy:
            leaf = next(self._walk(new[0]), None)
            if leaf is None:                     # greater than every hash
                *_, leaf = self._walk()
            path, block = leaf
            entries = sorted(self._leaf(block) + [new], key=lambda e: e[0])
            if self._fits(entries):
                self._replace_leaf(path, block, entries)
                return
        self.rebuild(self.entries() + [new])

    def remove(self, name):
        """Remove a name.  False if it is not there."""
        for path, block in self._walk(None if self.legacy else xfs_da_hashname(name)):
            entries = self._leaf(block)
            left = [e for e in entries if e[2] != name]
            if len(left) == len(entries):
                continue
            if left and not self.legacy:
                self._replace_leaf(path, block, left)
            else:
                self.rebuild([e for e in self.entries() if e[2] != name])
            return True
        return False

    def rebuild(self, entries):
        """Write the complete directory from its entries."""
        entries = sorted(entries, key=lambda e: e[0])
        leaves = [entries]
        if not self._fits(entries):
            leaves, room = [], 0
            for entry in entries:
                if room < _size(entry):
                    leaves.append([])
                    room = (self.bs - LEAF_HDR) * 3 // 4
                leaves[-1].append(entry)
                room -= _size(entry)

        # Plan the levels: leaves, then nodes; the root is directory block 0.
        fan = (self.bs - NODE_HDR) // ENTRY
        sizes = [len(leaves)]
        while sizes[-1] > 1:
            sizes.append(-(-sizes[-1] // fan))
        total = sum(sizes)
        self._resize(total)
        first, numbers = 1, []
        for size in sizes:
            numbers.append([0] if size == 1 else list(range(first, first + size)))
            first += size

        def neighbours(row, i):
            return (row[i + 1] if i + 1 < len(row) else 0), (row[i - 1] if i else 0)

        below = []
        for i, leaf in enumerate(leaves):
            self._write_leaf(numbers[0][i], leaf, *neighbours(numbers[0], i))
            below.append((leaf[-1][0], numbers[0][i]))
        for level, row in enumerate(numbers[1:], 1):
            above = []
            for i, block in enumerate(row):
                part = below[i * len(below) // len(row):(i + 1) * len(below) // len(row)]
                data = bytearray(self.bs)
                struct.pack_into('>IIHHHH', data, 0, *neighbours(row, i),
                                 XFS_DA_NODE_MAGIC, 0, len(part), level)
                for k, entry in enumerate(part):
                    struct.pack_into('>II', data, NODE_HDR + k * ENTRY, *entry)
                self._write(block, data)
                above.append((part[-1][0], block))
            below = above
        self.legacy = False

    def _resize(self, total):
        """Give the directory exactly the blocks 0 .. total - 1."""
        args = self.f, self.part_offset, self.sb
        attr = sum(n for _b, n in fork_blocks(*args, self.inode, 'attr'))
        have = [self.map[k] for k in sorted(self.map)]
        mapped = {s + i for _o, s, n in get_extents(*args, self.inode) for i in range(n)}
        tree = [b for b, n in fork_blocks(*args, self.inode) if b not in mapped]
        spare, have = have[total:] + tree, have[:total]
        if len(have) < total:
            for start, count in alloc_blocks_for_file(*args, total - len(have)):
                have.extend(range(start, start + count))
        most = get_data_fork(self.inode, self.sb)[1] // 16
        if len(_runs(have)) > most:
            # too scattered for the inode: move everything together
            spare += have
            have = [b for start, count in alloc_blocks_for_file(*args, total)
                    for b in range(start, start + count)]
            if len(_runs(have)) > most:
                raise XFSNoSpaceError(
                    f"free space is too scattered for a directory of {total} blocks")
        if spare:
            free_fsblocks(*args, [(b, 1) for b in spare])
        set_extents(self.inode, self.sb, _runs(have))
        self.inode['di_nblocks'] += attr
        self.inode['di_size'] = total * self.bs
        self.map = dict(enumerate(have))


def _size(entry):
    return ENTRY + NAME_HDR + len(entry[2])


def _runs(blocks):
    """[(directory block, fsblock, count)] of a list of fsblocks."""
    out = []
    for i, block in enumerate(blocks):
        if out and out[-1][1] + out[-1][2] == block:
            out[-1][2] += 1
        else:
            out.append([i, block, 1])
    return [tuple(x) for x in out]


def create_v1(f, part_offset, sb, inode, entries):
    """Turn a short-form directory into a block one; [(name bytes, inode)]."""
    set_extents(inode, sb, [])
    directory = DirV1(f, part_offset, sb, inode)
    directory.rebuild([(xfs_da_hashname(n), i, n) for n, i in entries])
