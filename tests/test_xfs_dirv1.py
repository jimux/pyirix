"""Version 1 directories larger than one block."""
import random
import struct

import pytest

from pyirix.xfs import operations as ops, repair
from pyirix.xfs.dirv1 import DirV1
from pyirix.xfs.inode import get_extents, read_inode, write_inode, set_extents
from pyirix.xfs.ondisk import fsblock_to_offset, xfs_da_hashname
from pyirix.xfs.alloc import alloc_block, free_block
from test_xfs_space import consistent, make  # noqa: F401  (fixture)


def _names(f, sb, path):
    return sorted(e["name"] for e in ops.list_dir(f, 0, sb, path))


def _blocks(f, sb, path):
    """{directory block: bytes}, read here without the code under test."""
    inode = read_inode(f, 0, sb, ops.resolve_path(f, 0, sb, path))
    out = {}
    for off, start, count in get_extents(f, 0, sb, inode):
        for i in range(count):
            f.seek(fsblock_to_offset(sb, 0, start + i))
            out[off + i] = f.read(sb["sb_blocksize"])
    return out, inode


def test_node_block_as_in_xfs_da_btree_h(make):  # noqa: F811
    f, sb = make()
    ops.mkdir(f, 0, sb, "/d")
    names = [f"file_name_long_{i:04d}" for i in range(400)]
    for i, name in enumerate(names):
        ops.create_file(f, 0, sb, "/d/" + name, b"")
    blocks, inode = _blocks(f, sb, "/d")
    assert inode["di_size"] == len(blocks) * sb["sb_blocksize"]
    forw, back, magic, _pad, count, level = struct.unpack_from(">IIHHHH", blocks[0])
    assert (forw, back, magic, level) == (0, 0, 0xFEBE, 1) and count == len(blocks) - 1
    found, before = [], 0
    for i in range(count):
        greatest, child = struct.unpack_from(">II", blocks[0], 16 + 8 * i)
        leaf = blocks[child]                    # KeyError: not mapped
        forw, back, magic, _pad, n, namebytes = struct.unpack_from(">IIHHHH", leaf)
        assert magic == 0xFEEB and back == before
        before = child
        hashes = []
        for k in range(n):
            h, at, length = struct.unpack_from(">IHB", leaf, 32 + 8 * k)
            found.append(leaf[at + 8:at + 8 + length].decode())
            hashes.append(h)
            namebytes -= length
        assert namebytes == 0 and hashes == sorted(hashes) and hashes[-1] == greatest
    assert forw == 0 and sorted(found) == sorted(names + [".", ".."])
    consistent(f)


@pytest.mark.parametrize("seed", range(3))
def test_random_names_against_a_model(make, seed):  # noqa: F811
    rnd = random.Random(seed)
    f, sb = make(32)
    ops.mkdir(f, 0, sb, "/d")
    model = set()
    for step in range(900):
        grow = step < 500
        if rnd.random() < (.85 if grow else .1) or not model:
            name = "".join(chr(rnd.choice([rnd.randrange(97, 123), 0xE9]))
                           for _ in range(rnd.choice([1, 8, 30, 255])))
            if name in model:
                continue
            ops.create_file(f, 0, sb, "/d/" + name, b"")
            model.add(name)
        else:
            name = rnd.choice(sorted(model))
            ops.delete_file(f, 0, sb, "/d/" + name)
            model.remove(name)
        if step % 150 == 0:
            assert _names(f, sb, "/d") == sorted(model)
            consistent(f)
    assert _names(f, sb, "/d") == sorted(model)
    consistent(f)
    for name in sorted(model):
        ops.delete_file(f, 0, sb, "/d/" + name)
    ops.rmdir(f, 0, sb, "/d")
    consistent(f)


def test_two_levels_of_nodes(make):  # noqa: F811
    f, sb = make(64)
    ino = ops.mkdir(f, 0, sb, "/d")
    target = ops.create_file(f, 0, sb, "/target", b"")
    inode = read_inode(f, 0, sb, ino)
    dots = [(xfs_da_hashname(b"."), ino, b"."),
            (xfs_da_hashname(b".."), sb["sb_rootino"], b"..")]
    many = [b"%05d" % i + b"x" * 240 for i in range(7000)]
    set_extents(inode, sb, [])
    DirV1(f, 0, sb, inode).rebuild(
        dots + [(xfs_da_hashname(n), target, n) for n in many])
    d = DirV1(f, 0, sb, inode)
    assert d._header(0)[2] == 2 and d.problems() == []
    for n in many[::50]:
        assert d.remove(n)
    for n in many[::50]:
        d.insert(n[:100], target)
    write_inode(f, 0, sb, ino, inode)
    left = sorted(set(many) - set(many[::50]) | {n[:100] for n in many[::50]})
    assert sorted(e[2] for e in d.entries()) == [b".", b".."] + left
    assert d.problems() == []


def test_names_with_the_same_hash(make):  # noqa: F811
    """One hash filling more than one leaf."""
    f, sb = make()
    ops.mkdir(f, 0, sb, "/d")
    # Each byte is shifted by 7 bits more than the next, so bits 7 of a byte
    # and 0 of the one before it cancel: these pairs all give the same hash.
    pairs = [bytes([a, b]) for a in range(256) for b in range(256)
             if a << 7 ^ b == 0x61 << 7 ^ 0x61 and 0x2F not in (a, b) and a and b]
    names = [p + q + r + s for p in pairs for q in pairs for r in pairs
             for s in pairs][:16]
    assert len({xfs_da_hashname(n) for n in names}) == 1 and len(names) == 16
    names = [n + b"z" * 192 + m for n in names for m in names][:40]
    assert len({xfs_da_hashname(n) for n in names}) == 1
    for n in names:
        ops.create_file(f, 0, sb, "/d/" + n.decode("latin-1"), b"")
    for n in names[::2]:
        ops.delete_file(f, 0, sb, "/d/" + n.decode("latin-1"))
    assert _names(f, sb, "/d") == sorted(n.decode("latin-1") for n in names[1::2])
    consistent(f)


def test_scattered_free_space(make):  # noqa: F811
    """More pieces than the inode can list: the directory is moved together."""
    f, sb = make(16)
    ops.mkdir(f, 0, sb, "/d")
    held = []
    for i in range(1500):
        ops.create_file(f, 0, sb, f"/d/some_longer_file_name_{i:05d}", b"")
        if i % 40 == 0:                          # break up what comes next
            held.append(alloc_block(f, 0, sb, 1))
    _blocks_, inode = _blocks(f, sb, "/d")
    assert len(_blocks_) > 15
    for ag, block, count in held:
        free_block(f, 0, sb, ag, block, count)
    ops.write_superblock(f, 0, sb)
    consistent(f)


def test_old_pyirix_index_is_reported_read_and_replaced(make):  # noqa: F811
    f, sb = make()
    ops.mkdir(f, 0, sb, "/d")
    names = [f"file_name_long_{i:04d}" for i in range(180)]
    for name in names:
        ops.create_file(f, 0, sb, "/d/" + name, b"")
    ino = ops.resolve_path(f, 0, sb, "/d")
    inode = read_inode(f, 0, sb, ino)
    fsblocks = [s + i for _o, s, n in get_extents(f, 0, sb, inode) for i in range(n)]
    f.seek(fsblock_to_offset(sb, 0, fsblocks[0]))
    node = bytearray(f.read(sb["sb_blocksize"]))
    for i, block in enumerate(fsblocks[1:]):     # as v1_leaf_to_node wrote it
        struct.pack_into(">I", node, 16 + 8 * i + 4, block)
    f.seek(fsblock_to_offset(sb, 0, fsblocks[0]))
    f.write(node)
    set_extents(inode, sb, [(0, fsblocks[0], 1)])
    inode["di_size"] = sb["sb_blocksize"]
    write_inode(f, 0, sb, ino, inode)

    assert not repair.check_xfs(f, 0).ok
    assert _names(f, sb, "/d") == names
    ops.create_file(f, 0, sb, "/d/one_more", b"")
    assert _names(f, sb, "/d") == names + ["one_more"]
    consistent(f)


@pytest.mark.parametrize("name", ["", ".", "..", "x" * 256, "\u20ac"])
def test_names_that_cannot_be_stored(make, name):  # noqa: F811
    f, sb = make()
    f.seek(0)
    before = f.read()
    with pytest.raises(Exception):
        ops.create_file(f, 0, sb, "/" + name, b"x")
    f.seek(0)
    assert f.read() == before
