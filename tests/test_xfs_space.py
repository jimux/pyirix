"""XFS block and inode accounting, judged by more than pyirix's own reader.

``owners`` gives every block of the file system exactly one owner.  With
PYIRIX_XFS_DB set to an xfs_db of xfsprogs 3.1.11 or older (newer ones do not
know IRIX's version 1 directories) its ``check`` command judges as well.
"""
import collections
import os
import random
import struct
import subprocess

import pytest

from pyirix.xfs import operations as ops, repair
from pyirix.xfs.alloc import FreeSpace, read_agf, read_free_list
from pyirix.xfs.constants import XFSError, XFSNoSpaceError
from pyirix.xfs.ialloc import _load_inobt
from pyirix.xfs.inode import fork_blocks, read_file_data, read_inode, write_inode
from pyirix.xfs.mkfs import mkfs_xfs
from pyirix.xfs.ondisk import agino_to_ino, fsblock_to_agbno, fsblock_to_agno
from pyirix.xfs.superblock import read_superblock

XFS_DB = os.environ.get("PYIRIX_XFS_DB")


@pytest.fixture
def make(tmp_path):
    files = []

    def _make(size_mb=16, **kw):
        path = str(tmp_path / f"{len(files)}.xfs")
        mkfs_xfs(path, size_mb=size_mb, with_volume_header=False, **kw)
        f = open(path, "r+b")
        files.append(f)
        return f, read_superblock(f, 0)
    yield _make
    for f in files:
        f.close()


def owners(f):
    """{(ag, block): [owner, ...]} read from the disk, and the superblock."""
    sb = read_superblock(f, 0)
    own = collections.defaultdict(list)
    per_block = sb["sb_blocksize"] // sb["sb_inodesize"]

    def add(ag, start, count, who):
        for b in range(start, start + count):
            own[ag, b].append(who)

    log = sb["sb_logstart"]
    add(fsblock_to_agno(sb, log), fsblock_to_agbno(sb, log), sb["sb_logblocks"], "log")
    free = inodes = inodes_free = 0
    for ag in range(sb["sb_agcount"]):
        add(ag, 0, 1, "headers")
        space = FreeSpace(f, 0, sb, ag)
        for start, count in space.extents:
            add(ag, start, count, "free")
        for b in space._bno_blocks + space._cnt_blocks:
            add(ag, b, 1, "space tree")
        _slots, listed, problem = read_free_list(f, 0, sb, ag, space.agf)
        assert problem is None
        for b in listed:
            add(ag, b, 1, "free list")
        free += (sum(space.counts) + len(listed)
                 + len(space._bno_blocks + space._cnt_blocks) - 2)
        _agi, recs, blocks = _load_inobt(f, 0, sb, ag)
        for b in blocks:
            add(ag, b, 1, "inode tree")
        for rec in recs:
            add(ag, rec["ir_startino"] // per_block, max(1, 64 // per_block), "inodes")
            inodes += 64
            inodes_free += rec["ir_freecount"]
            for bit in range(64):
                if rec["ir_free"] >> bit & 1:
                    continue
                ino = agino_to_ino(sb, ag, rec["ir_startino"] + bit)
                inode = read_inode(f, 0, sb, ino)
                held = fork_blocks(f, 0, sb, inode) + fork_blocks(f, 0, sb, inode, "attr")
                assert inode["di_nblocks"] == sum(n for _b, n in held)
                for block, count in held:
                    add(fsblock_to_agno(sb, block), fsblock_to_agbno(sb, block),
                        count, f"inode {ino}")
    assert (sb["sb_fdblocks"], sb["sb_icount"], sb["sb_ifree"]) == \
        (free, inodes, inodes_free)
    return own, sb


def consistent(f):
    f.flush()
    own, sb = owners(f)
    for ag in range(sb["sb_agcount"]):
        length = read_agf(f, 0, sb, ag)["agf_length"]
        wrong = {b: own.get((ag, b)) for b in range(length)
                 if len(own.get((ag, b), ())) != 1}
        assert not wrong, f"AG{ag}: blocks without exactly one owner: " \
                          f"{dict(list(wrong.items())[:5])}"
    assert repair.check_xfs(f, 0).ok
    if XFS_DB:
        out = subprocess.run([XFS_DB, "-r", "-f", "-c", "check", f.name],
                             capture_output=True, text=True)
        lines = [ln for ln in (out.stdout + out.stderr).splitlines()
                 if "v1 dirs" not in ln and "totally zeroed log" not in ln]
        assert not lines and out.returncode == 0, lines[:5]


def _image(f):
    f.seek(0)
    return f.read()


@pytest.mark.parametrize("agcount", [1, 4])
def test_new_file_system(make, agcount):
    f, sb = make(64, agcount=agcount)
    # xfsprogs mkfs/xfs_mkfs.c: an empty list is first 0, last size - 1
    for ag in range(sb["sb_agcount"]):
        agf = read_agf(f, 0, sb, ag)
        assert (agf["agf_flfirst"], agf["agf_fllast"], agf["agf_flcount"]) == (0, 127, 0)
    consistent(f)


@pytest.mark.parametrize("seed", range(4))
def test_random_operations_against_a_model(make, seed):
    rnd = random.Random(seed)
    f, sb = make(16 if seed % 2 else 32)
    dirs = [f"/dir{i}" for i in range(12)]
    for d in dirs:
        ops.mkdir(f, 0, sb, d)
    model = {}
    for step in range(260):
        roll = rnd.random()
        if roll < .55 or not model:
            path = f"{rnd.choice(dirs)}/n{step}"
            model[path] = rnd.randbytes(rnd.choice([0, 1, 4096, 4097, 9000, 150000]))
            ops.create_file(f, 0, sb, path, model[path])
        elif roll < .7:
            path = rnd.choice(sorted(model))
            model[path] = rnd.randbytes(rnd.randrange(90000))
            ops.write_file(f, 0, sb, path, model[path])
        else:
            path = rnd.choice(sorted(model))
            ops.delete_file(f, 0, sb, path)
            del model[path]
        if step % 40 == 0:
            consistent(f)
    consistent(f)
    for path, data in model.items():
        inode = read_inode(f, 0, sb, ops.resolve_path(f, 0, sb, path))
        assert read_file_data(f, 0, sb, inode) == data


def test_full_and_fragmented_disk(make):
    """More than 510 free extents: trees of two levels, and back."""
    f, sb = make(8)
    at_start = sb["sb_fdblocks"]
    dirs = [f"/d{i}" for i in range(24)]
    for d in dirs:
        ops.mkdir(f, 0, sb, d)
    names = []

    def fill(tag):
        for i in range(10000):
            path = f"{dirs[i % 24]}/{tag}{i}"
            before = _image(f) if sb["sb_fdblocks"] < 24 else None
            try:
                ops.create_file(f, 0, sb, path, b"x" * 100)
            except XFSNoSpaceError:
                assert _image(f) == before, "a failed create changed the image"
                return
            names.append(path)

    fill("a")
    consistent(f)
    deepest = 0
    for i, path in enumerate(names[::2]):
        ops.delete_file(f, 0, sb, path)
        deepest = max(deepest, read_agf(f, 0, sb, 0)["agf_bno_level"])
        if 508 <= i <= 513:
            consistent(f)
    assert deepest == 2
    assert read_agf(f, 0, sb, 0)["agf_flcount"] < 10
    del names[::2]
    consistent(f)
    before = _image(f)
    with pytest.raises(XFSError):               # 40 extents do not fit the inode
        ops.create_file(f, 0, sb, "/frag", b"y" * 4096 * 40)
    assert _image(f) == before
    fill("b")
    consistent(f)
    for path in names:
        ops.delete_file(f, 0, sb, path)
    for d in dirs:
        ops.rmdir(f, 0, sb, d)
    consistent(f)
    assert read_agf(f, 0, sb, 0)["agf_bno_level"] == 1
    chunks = sb["sb_icount"] // 64 - 1
    root = read_inode(f, 0, sb, sb["sb_rootino"])
    trees = _load_inobt(f, 0, sb, 0)[2]
    assert sb["sb_fdblocks"] == at_start - 4 * chunks - root["di_nblocks"] - len(trees) + 1


def test_a_file_with_two_names_survives_losing_one(make):
    f, sb = make()
    ino = ops.create_file(f, 0, sb, "/a", b"A" * 5000)
    ops._add_dir_entry(f, 0, sb, sb["sb_rootino"], "b", ino)
    inode = read_inode(f, 0, sb, ino)
    inode["di_nlink"] = inode["di_onlink"] = 2
    write_inode(f, 0, sb, ino, inode)
    ops.delete_file(f, 0, sb, "/a")
    assert ops.resolve_path(f, 0, sb, "/a") is None
    assert ops.resolve_path(f, 0, sb, "/b") == ino
    inode = read_inode(f, 0, sb, ino)
    assert inode["di_onlink"] == 1
    assert read_file_data(f, 0, sb, inode) == b"A" * 5000
    consistent(f)
    ops.delete_file(f, 0, sb, "/b")
    consistent(f)


def test_repair_of_the_free_list_old_versions_left(make):
    f, sb = make()
    at = 512                                     # AGF of AG 0
    f.seek(at + 40)
    f.write(struct.pack(">3I", 0, 0, 0))         # as the old mkfs wrote it
    assert not repair.check_xfs(f, 0).ok
    space = FreeSpace(f, 0, sb, 0)               # then IRIX adds four blocks
    four = [space.starts[0] + i for i in range(4)]
    space.take(four[0], 4)
    space.store()
    f.seek(3 * 512)
    f.write(struct.pack(">5I", 0xFFFFFFFF, *four))
    f.seek(at + 40)
    f.write(struct.pack(">3I", 0, 4, 4))
    sb["sb_fdblocks"] += 4
    ops.write_superblock(f, 0, sb)
    assert not repair.check_xfs(f, 0).ok
    assert repair.repair_free_list(f, 0, dry_run=False)["changed"]
    assert read_free_list(f, 0, sb, 0, read_agf(f, 0, sb, 0))[1] == four
    consistent(f)


def test_check_of_a_cut_off_image_fails_without_raising(make):
    f, _sb = make()
    f.truncate(4096)
    assert not repair.check_xfs(f, 0).ok
