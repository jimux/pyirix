"""Unpacking an image or a package changes nothing outside the output folder.

Links of IRIX media are often absolute.  Followed on the host, they lead to the
host's own files.
"""

import os
import struct

import pytest

from pyirix.dist import archive, media_walker
from pyirix.efs import reader
from pyirix.efs.builder import mkfs_efs
from pyirix.hostpath import host_path, new_file_path
from pyirix.iso import extract as iso
from pyirix.xfs import image, mkfs, operations
from pyirix.xfs.superblock import read_superblock


@pytest.fixture
def host(tmp_path):
    """A folder of the host that must not change."""
    d = tmp_path / "host"
    d.mkdir()
    (d / "conf").write_text("mine")
    os.chmod(d / "conf", 0o644)
    os.chmod(d, 0o755)
    yield d
    assert sorted(os.listdir(d)) == ["conf"]
    assert (d / "conf").read_text() == "mine"
    assert (d / "conf").stat().st_mode & 0o777 == 0o644
    assert d.stat().st_mode & 0o777 == 0o755


def _package(folder, lines):
    """A product `p`; lines are (path, link target or bytes)."""
    folder.mkdir()
    idb, sw = "", b""
    for path, what in lines:
        head = f"0644 root sys {path} {path} p.sw.base"
        if isinstance(what, str):
            idb += f"l {head} symval({what})\n"
        else:
            idb += f"f {head} size({len(what)}) off({len(sw)})\n"
            sw += struct.pack(">H", len(path)) + path.encode() + what
    (folder / "p.idb").write_text(idb)
    (folder / "p.sw").write_bytes(sw)
    return folder


def test_package_with_absolute_link(tmp_path, host):
    cd = _package(tmp_path / "cd", [
        ("usr/first", b"first"), ("usr/lib/cron", str(host)),
        ("usr/lib/cron/conf", b"from the CD")])
    out = tmp_path / "out"
    assert archive.extract_product(cd, "p", out)["files"] == 2
    # where IRIX would have it: below the folder, not on the host
    assert (out / str(host).lstrip("/") / "conf").read_bytes() == b"from the CD"
    assert os.readlink(out / "usr/lib/cron") == str(host)


def test_package_with_dots(tmp_path, host):
    cd = _package(tmp_path / "cd", [
        ("usr/first", b"first"), ("../host/conf", b"from the CD"),
        ("up", "../.."), ("up/host/conf", b"by a link"),
        ("../host/link", "nowhere")])
    archive.extract_product(cd, "p", tmp_path / "out")
    assert (tmp_path / "out/host/conf").read_bytes() == b"by a link"


def test_walk_media_hashes_such_a_file(tmp_path, host):
    cd = _package(tmp_path / "cd", [
        ("usr/first", b"first"), ("usr/lib/cron", str(host)),
        ("usr/lib/cron/conf", b"from the CD")])
    out = tmp_path / "corpus"
    media_walker.walk_media(cd, out)
    report = media_walker.validate_output(cd, out)
    assert report["ok"], report["problems"]
    assert report["counts"]["files_hash_ok"] == 2


def test_staging_folder_is_removed_without_touching_link_targets(tmp_path, host):
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "file").symlink_to(host / "conf")
    (staging / "dir").symlink_to(host)
    (staging / "locked").mkdir()
    (staging / "locked/x").write_text("x")
    os.chmod(staging / "locked", 0o555)
    media_walker._rmtree(staging)
    assert not staging.exists()


def _stale_links(tmp_path, host):
    """An output folder of an earlier run, with links where files go now."""
    out = tmp_path / "out"
    (out / "sub").mkdir(parents=True)
    (out / "etc").symlink_to(host)
    (out / "sub/conf").symlink_to(host / "conf")
    return out


def test_efs(tmp_path, host):
    img = str(tmp_path / "efs")
    mkfs_efs(img, files={"/etc/conf": b"new", "/sub/conf": b"new2"},
             symlinks={"/etc/link": str(host)})
    out = _stale_links(tmp_path, host)
    with open(img, "rb") as f:
        part, _ = reader.find_efs_partition(f)
        sb = reader.read_superblock(f, part)
        stats = reader.extract_recursive(f, part, sb, 2, "/", str(out))
    assert stats["errors"] == 0
    assert (out / "etc/conf").read_bytes() == b"new"
    assert (out / "sub/conf").read_bytes() == b"new2"
    assert os.readlink(out / "etc/link") == str(host)


def test_xfs(tmp_path, host):
    img = str(tmp_path / "xfs")
    mkfs.mkfs_xfs(img, size_mb=32)
    out = _stale_links(tmp_path, host)
    with open(img, "r+b") as f:
        part = image.find_xfs_partition(f)
        part = part[0] if part else 0
        sb = read_superblock(f, part)
        operations.mkdir(f, part, sb, "/etc")
        operations.mkdir(f, part, sb, "/sub")
        operations.create_file(f, part, sb, "/etc/conf", b"new")
        operations.create_file(f, part, sb, "/sub/conf", b"new2")
        stats = operations.extract_recursive(
            f, part, sb, sb["sb_rootino"], "/", str(out))
    assert stats["errors"] == 0, stats
    assert (out / "etc/conf").read_bytes() == b"new"
    assert (out / "sub/conf").read_bytes() == b"new2"


def test_iso_wants_an_empty_folder(tmp_path, host, monkeypatch):
    img = tmp_path / "bad.iso"
    b = bytearray(0x9000)
    b[0x8001:0x8006] = b"CD001"
    img.write_bytes(b)
    monkeypatch.setattr(iso, "_extract_with", lambda *a, **k: (-1, "timed out", True))
    monkeypatch.setattr(iso, "available_backends", lambda: ["xorriso"])
    with pytest.raises(ValueError, match="must be empty"):
        iso.extract_recursive(str(img), str(host))
    with pytest.raises(RuntimeError):
        iso.extract_recursive(str(img), str(tmp_path / "new"))


def test_host_path(tmp_path):
    root = tmp_path / "root"
    (root / "a").mkdir(parents=True)
    (root / "a/abs").symlink_to("/b/c")
    (root / "a/rel").symlink_to("../../../b")
    (root / "loop").symlink_to("loop")
    assert host_path(root, "/a/abs/x") == root / "b/c/x"
    assert host_path(root, "a/rel/x/") == root / "b/x"
    assert host_path(root, "a/abs") == root / "a/abs"
    assert host_path(root, "../../x") == root / "x"
    with pytest.raises(OSError):
        host_path(root, "loop/x")
    # an output folder that is itself a link stays one
    (tmp_path / "alias").symlink_to(root)
    assert new_file_path(tmp_path / "alias", "/").is_symlink()
