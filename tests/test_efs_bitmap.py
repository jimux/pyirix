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
    # inodes 0 and 1 count as used; a folder's size covers all its blocks
    used = 0
    for bn in sorted(_inode_blocks(sb)):
        f.seek(bn * 512)
        for raw in struct.iter_unpack(">H6xI16xh98x", f.read(512)):
            used += raw[0] != 0
    assert sb['fs_tinode'] == 4 * len(_inode_blocks(sb)) - 2 - used
    for ino, size, blocks in _folders(f, sb):
        assert size == 512 * blocks, ino
    assert repair.check_efs(f).ok


def _folders(f, sb):
    held = {}
    for ino, _bn, n in repair.iter_owned_extents(f, 0, sb):
        held[ino] = held.get(ino, 0) + n
    for ino, n in held.items():
        inode = reader.read_inode(f, 0, sb, ino)
        if inode['mode'] >> 12 == 4:
            yield ino, inode['size'], n


def test_a_loosely_packed_folder_keeps_its_size(tmp_path):
    """IRIX packs folders less tightly.  The new, smaller contents left the
    size at 4 blocks of 5: fsck said POSSIBLE DIR SIZE ERROR."""
    p, _files = _build(tmp_path)
    with open(p, "r+b") as f:
        sb = reader.read_superblock(f, 0)
        for i in range(60):
            ops.create_file(f, 0, sb, f"/d0/a_long_name_{i:03d}", b"")
        ino = ops.resolve_path(f, 0, sb, "/d0")
        inode = reader.read_inode(f, 0, sb, ino)
        ext, = inode['extents']
        f.seek(ext['bn'] * 512)
        blocks = f.read(ext['length'] * 512)
        names = {n for n, _i in reader.read_dir_entries(f, 0, sb, inode)}
        # as after many deletes: only the first name is left in each block
        kept = set()
        for at in range(0, len(blocks), 512):
            f.seek(ext['bn'] * 512 + at + 3)
            f.write(b"\x03" if not at else b"\x01")
        kept = {n for n, _i in reader.read_dir_entries(f, 0, sb, inode)}
        assert 0 < len(kept) < len(names) and ext['length'] > 2
        ops.create_file(f, 0, sb, "/d0/new", b"x")
        after = reader.read_inode(f, 0, sb, ino)
        assert after['size'] == inode['size']
        assert {n for n, _i in reader.read_dir_entries(f, 0, sb, after)} == kept | {"new"}
        report = repair.check_efs(f)
        assert not [x for x in report if x.code == "dir_size" and x.level != "PASS"]
        f.seek(sb['fs_firstcg'] * 512 + ino * 128 + 8)
        f.write(struct.pack(">i", inode['size'] - 512))
        assert [x.level for x in repair.check_efs(f) if x.code == "dir_size"] == ["FAIL"]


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
        # The largest file that the wrong bitmap has room for must meet a block
        # of another file.
        room = len(_irix_free(f, sb) - _inode_blocks(sb))
        for blocks in range(room, 0, -1):
            try:
                ops.create_file(f, 0, sb, "/x", bytes(512 * blocks))
            except ops.EFSNoSpaceError:
                continue                         # no room for its extent table
            except ops.EFSError as exc:
                assert "bitmap is wrong" in str(exc)
                break
            pytest.fail("wrote over a block of another file, or missed it")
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


def _links(f, sb):
    """{directory inode: (links it says, links by counting names)}."""
    said, seen = {}, {}
    todo, done = [2], set()
    while todo:
        ino = todo.pop()
        done.add(ino)
        inode = reader.read_inode(f, 0, sb, ino)
        said[ino] = inode['nlink']
        for ext in reader.get_all_extents(f, 0, inode):
            for bn in range(ext['bn'], ext['bn'] + ext['length']):
                f.seek(bn * 512)
                block = f.read(512)
                assert block[:2] == b"\xbe\xef"
                for slot in block[4:4 + block[3]]:
                    child = struct.unpack_from('>I', block, slot * 2)[0]
                    name = block[slot * 2 + 5:slot * 2 + 5 + block[slot * 2 + 4]]
                    kind = reader.read_inode(f, 0, sb, child)['mode'] >> 12
                    if kind == 4:
                        seen[child] = seen.get(child, 0) + 1
                        if name not in (b".", b".."):
                            assert child not in done
                            todo.append(child)
    return {i: (n, seen[i]) for i, n in said.items()}


def test_mkdir(tmp_path):
    p, files = _build(tmp_path, blocks=9000)
    with open(p, "r+b") as f:
        sb = reader.read_superblock(f, 0)
        made = [ops.mkdir(f, 0, sb, d, uid=3, gid=4) for d in ("/n", "/n/deep", "/d1/n")]
        for i in range(60):                      # the parent grows past one block
            ops.mkdir(f, 0, sb, f"/n/directory_{i:02d}")
        files["/n/deep/f"] = b"deep" * 900
        ops.create_file(f, 0, sb, "/n/deep/f", files["/n/deep/f"])
        inode = reader.read_inode(f, 0, sb, made[1])
        assert (oct(inode['mode']), inode['uid'], inode['gid']) == ('0o40755', 3, 4)
        for path, data in files.items():
            ino = ops.resolve_path(f, 0, sb, path)
            assert reader.read_file_data(f, 0, sb, reader.read_inode(f, 0, sb, ino)) == data
        links = _links(f, sb)
        assert len(links) == 1 + 3 + 63
        assert all(said == counted for said, counted in links.values()), links
        _consistent(f)
        for bad in ("/n", "/nowhere/n", "/n/" + "x" * 256):
            f.seek(0)
            before = f.read()
            with pytest.raises(ops.EFSError):
                ops.mkdir(f, 0, sb, bad)
            f.seek(0)
            assert f.read() == before


def test_superblock_as_irix_mkfs_writes_it(tmp_path):
    """fsck of IRIX 6.5.5 refuses fs_bmblock 2; eight IRIX disks have 0, and
    the superblock copy in the last block of the partition, outside fs_size."""
    p = str(tmp_path / "disk")
    mkfs_efs(p, files={"/a": b"a" * 5000}, size_blocks=9000)
    with open(p, "rb") as f:
        head = f.read(512)
        blocks, first = struct.unpack_from(">ii", head, 312 + 7 * 12)
        f.seek(first * 512 + 512)
        block = f.read(512)
        size, firstcg, cgfsize = struct.unpack_from(">3i", block)
        ncg, = struct.unpack_from(">h", block, 18)
        bmsize, = struct.unpack_from(">i", block, 44)
        bmblock, replica = struct.unpack_from(">2i", block, 56)
        assert bmblock == 0
        assert replica == blocks - 1 and size <= replica
        assert size == firstcg + ncg * cgfsize and bmsize == (size + 7) // 8
        assert blocks <= 9000
        f.seek((first + replica) * 512)
        assert f.read(512)[:92] == block[:92]
        f.seek(0, 2)
        assert f.tell() == (first + blocks) * 512
