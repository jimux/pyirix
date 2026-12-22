"""mkfs makes a sound filesystem for a block size, or none."""
import pytest

from pyirix.xfs import mkfs_xfs, operations as ops, read_superblock
from pyirix.xfs.repair import check_xfs


@pytest.mark.parametrize("blocksize", [512, 1024, 3000, 32768, 65536])
def test_block_sizes_the_layout_does_not_fit(tmp_path, blocksize):
    path = tmp_path / "x.img"
    with pytest.raises(ValueError):
        mkfs_xfs(str(path), size_mb=16, blocksize=blocksize)
    assert not path.exists()


@pytest.mark.parametrize("blocksize, groups", [(2048, 1), (4096, 4), (8192, 1), (16384, 4)])
def test_the_others_take_files(tmp_path, blocksize, groups):
    path = tmp_path / "x.img"
    mkfs_xfs(str(path), size_mb=64, blocksize=blocksize, agcount=groups,
             with_volume_header=False)
    with open(path, "r+b") as f:
        sb = read_superblock(f, 0)
        for n in range(80):
            ops.create_file(f, 0, sb, f"/file{n}", bytes([n]) * (n * 300))
        assert check_xfs(f, 0).ok
