"""The EFS free-space bitmap: bit order, inode tables, and failed writes.

The model of a disk IRIX wrote comes from three real ones (see builder.py):
bits are least significant first and unused inode-table blocks are marked free.
"""
import io
import random
import struct

import pytest

from pyirix.efs import operations as ops, reader, repair
from pyirix.efs.builder import mkfs_efs


def _build(tmp_path, blocks=6000, n=12):
    p = str(tmp_path / "t.efs")
    files = {f"/d{i % 3}/f{i}": bytes([i + 1]) * (700 * i + 1) for i in range(n)}
    mkfs_efs(p, files=files, with_volume_header=False, size_blocks=blocks)
    return p, files


def _irix_free(f, sb):
    """Blocks IRIX sees as free, written out here on purpose, not imported."""
    f.seek((sb['fs_bmblock'] or 2) * 512)
    bm = f.read(sb['fs_bmsize'])
    return {b for b in range(sb['fs_size']) if bm[b // 8] >> (b % 8) & 1}


def _owned(f, sb):
    return [b for _i, bn, n in repair.iter_owned_extents(f, 0, sb)
            for b in range(bn, bn + n)]


def _inode_blocks(sb):
    return {sb['fs_firstcg'] + cg * sb['fs_cgfsize'] + i
            for cg in range(sb['fs_ncg']) for i in range(sb['fs_cgisize'])}


def _consistent(f):
    sb = reader.read_superblock(f, 0)
    owned = _owned(f, sb)
    assert len(owned) == len(set(owned)), "a block is in two files"
    free = _irix_free(f, sb)
    assert not set(owned) & free, "IRIX sees blocks of files as free"
    assert not set(owned) & _inode_blocks(sb), "file data in an inode table"
    assert len(free - _inode_blocks(sb)) == sb['fs_tfree']
    assert repair.check_efs(f).ok


def test_mkfs_bitmap_matches_irix_order(tmp_path):
    p, _ = _build(tmp_path)
    with open(p, 'rb') as f:
        _consistent(f)


def test_random_writes_against_a_model(tmp_path):
    p, model = _build(tmp_path, blocks=9000)
    rnd = random.Random(7)
    with open(p, 'r+b') as f:
        sb = reader.read_superblock(f, 0)
        for step in range(150):
            data = rnd.randbytes(rnd.choice([0, 1, 511, 512, 513, 5000, 40000]))
            if rnd.random() < .5:
                path = rnd.choice(sorted(model))
                ops.write_file(f, 0, sb, path, data)
            else:
                path = f"/d{rnd.randrange(3)}/new{step}"
                ops.create_file(f, 0, sb, path, data)
            model[path] = data
            _consistent(f)
        for path, data in model.items():
            ino = ops.resolve_path(f, 0, sb, path)
            assert reader.read_file_data(
                f, 0, sb, reader.read_inode(f, 0, sb, ino)) == data


def test_inode_tables_marked_free_are_not_used(tmp_path):
    p, _ = _build(tmp_path)
    with open(p, 'r+b') as f:
        sb = reader.read_superblock(f, 0)
        bm = ops._read_bitmap(f, 0, sb)
        for b in _inode_blocks(sb):                 # as on an IRIX disk
            bm[b // 8] |= 1 << (b % 8)
        ops._write_bitmap(f, 0, sb, bm)
        ops.create_file(f, 0, sb, "/big", bytes(512 * (sb['fs_tfree'] - 40)))
        _consistent(f)


def test_wrong_bitmap_is_refused_then_rebuilt(tmp_path):
    p, _ = _build(tmp_path)
    with open(p, 'r+b') as f:
        sb = reader.read_superblock(f, 0)
        bm = ops._read_bitmap(f, 0, sb)
        ops._write_bitmap(f, 0, sb, bytes(
            int(f"{x:08b}"[::-1], 2) for x in bm))   # the old bit order
        assert not repair.check_efs(f).ok
        f.seek(0)
        before = f.read()
        with pytest.raises(ops.EFSError, match="bitmap is wrong"):
            ops.create_file(f, 0, sb, "/x", bytes(512 * (sb["fs_tfree"] - 40)))
        f.seek(0)
        assert f.read() == before
        assert repair.rebuild_bitmap(f, 0, dry_run=False)['changed']
        _consistent(f)


def test_failed_create_leaves_the_image_alone(tmp_path):
    p, _ = _build(tmp_path)
    with open(p, 'r+b') as f:
        sb = reader.read_superblock(f, 0)
        with pytest.raises(ops.EFSNoSpaceError):
            for i in range(10000):
                f.seek(0)
                before, sb_before = f.read(), dict(sb)
                ops.create_file(f, 0, sb, f"/n{i}", b"x")
        f.seek(0)
        assert f.read() == before and sb == sb_before
        _consistent(f)


def test_other_names_survive_an_insert(tmp_path):
    p, _ = _build(tmp_path)
    with open(p, 'r+b') as f:
        sb = reader.read_superblock(f, 0)
        ops.create_file(f, 0, sb, "/caf\xe9", b"1")
        ops.create_file(f, 0, sb, "/plain", b"2")
        assert ops.resolve_path(f, 0, sb, "/caf\xe9") is not None
        with pytest.raises(ops.EFSPathError):
            ops.create_file(f, 0, sb, "/\u20ac", b"3")


def test_staged_file_reads_like_the_file_it_becomes():
    from pyirix.staged import StagedFile
    rnd = random.Random(3)
    base = rnd.randbytes(30001)
    real, model = io.BytesIO(base), io.BytesIO(base)
    staged = StagedFile(real)
    for _ in range(400):
        off = rnd.randrange(31000)
        if rnd.random() < .5:
            off = min(off, model.seek(0, 2))
            d = rnd.randbytes(rnd.randrange(9000))
            for x in (staged, model):
                x.seek(off)
                x.write(d)
        else:
            n = rnd.randrange(9000)
            staged.seek(off)
            model.seek(off)
            assert staged.read(n) == model.read(n)
    assert real.getvalue() == base
    staged.commit()
    assert real.getvalue() == model.getvalue()
