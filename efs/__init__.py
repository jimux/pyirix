"""EFS filesystem tools for SGI disc images: read, extract, and create (mkfs)."""
from pyirix.efs.reader import (
    EFS_ROOT_INODE,
    find_efs_partition,
    read_superblock,
    read_vh,
    vh_checksum_ok,
    read_volume_directory,
    read_inode,
    read_dir_entries,
    read_file_data,
    read_symlink_target,
    list_recursive,
    count_files,
    extract_recursive,
)
from pyirix.efs.builder import (
    EFSImageBuilder,
    build_volume_header,
    layout_vd_entries,
    mkfs_efs,
)

# Host directory/tar -> EFS images live in pyirix.efs.media; imported lazily by
# callers (from pyirix.efs.media import ...) so ``python -m pyirix.efs.media``
# does not re-import an already-loaded submodule.
from pyirix.efs.repair import (
    check_efs,
    verify_checksum,
    recover_superblock,
    find_replica_superblock,
)
