"""An EFS made for a disk of a given size has inodes for that disk, as IRIX's has."""
import pytest

from pyirix.efs import operations as ops, reader
from pyirix.efs.builder import EFSFullError, mkfs_efs
from test_efs_bitmap import _consistent


def _make(tmp_path, blocks, files):
    path = str(tmp_path / "t.efs")
    mkfs_efs(path, files=files, with_volume_header=False, size_blocks=blocks)
    return path


@pytest.mark.parametrize("blocks", [6000, 80000, 400000])
def test_inodes_follow_the_size_of_the_disk(tmp_path, blocks):
    files = {f"/d/f{i}": b"%d" % i * 500 for i in range(100)}
    with open(_make(tmp_path, blocks, files), "r+b") as f:
        sb = reader.read_superblock(f, 0)
        inodes = sb["fs_ncg"] * sb["fs_cgisize"] * 4
        assert blocks / 13 < inodes < blocks / 7        # IRIX's disks: 8 to 13
        _consistent(f)


def test_the_disk_takes_more_than_128_new_files(tmp_path):
    with open(_make(tmp_path, 80000, {"/a": b"a"}), "r+b") as f:
        sb = reader.read_superblock(f, 0)
        for i in range(400):
            ops.create_file(f, 0, sb, "/new%d" % i, b"%d" % i)
        _consistent(f)


def test_files_that_just_fit_still_fit(tmp_path):
    """The inodes for later use give way to the files."""
    data, low, high = {"/a": bytes(range(256)) * 8000}, 4000, 8000      # 4000 blocks
    while high - low > 1:
        middle = (low + high) // 2
        try:
            _make(tmp_path, middle, data)
            high = middle
        except EFSFullError:
            low = middle
    assert high < 4100                          # 40 blocks of inodes, not 100
    with open(_make(tmp_path, high, data), "rb") as f:
        _consistent(f)
        sb = reader.read_superblock(f, 0)
        number = dict(reader.read_dir_entries(f, 0, sb, reader.read_inode(f, 0, sb, 2)))["a"]
        assert reader.read_file_data(f, 0, sb, reader.read_inode(f, 0, sb, number)) == data["/a"]
