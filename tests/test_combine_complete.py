"""A combined image is complete, or it is not built."""

import os
import sys

import pytest

from pyirix.dist import combine
from pyirix.efs import builder, reader


@pytest.fixture
def cds(tmp_path, monkeypatch):
    for cd in ("one", "two"):
        d = tmp_path / "cds" / cd / "dist"
        d.mkdir(parents=True)
        (d / f"{cd}.idb").write_text("d 0755 root sys usr x one.sw.base\n")
        (d / f"{cd}.sw").write_bytes(cd.encode() * 3000)
    out = tmp_path / "combo.img"
    monkeypatch.setitem(combine.CONFIGS, "test", {
        "cds": ["one", "two"], "output": str(out), "dist_subdir": "auto",
        "extract_base": tmp_path / "cds", "per_cd_layout": True})

    def run(*args):
        monkeypatch.setattr(sys, "argv", ["combine", "--suite", "test", *args])
        return combine.main()
    return tmp_path / "cds", out, run


def test_complete(cds):
    _src, out, run = cds
    assert run("build") == 0 and run("verify") == 0
    assert os.listdir(out.parent).count("combo.img.partial") == 0


def test_missing_cd(cds, capsys):
    src, out, run = cds
    out.write_text("the old image")
    (src / "two").rename(src / "elsewhere")
    assert run("build") == 1
    assert "CD two" in capsys.readouterr().err
    assert out.read_text() == "the old image"
    assert run("--allow-missing", "build") == 0


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_unreadable_file(cds, capsys):
    src, out, run = cds
    os.chmod(src / "one/dist/one.sw", 0)
    assert run("build") == 1
    assert "one.sw" in capsys.readouterr().err and not out.exists()


def test_failed_build_keeps_the_old_image(cds, monkeypatch):
    _src, out, run = cds
    out.write_text("the old image")

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(combine, "build_volume_header", full)
    with pytest.raises(OSError):
        run("build")
    assert out.read_text() == "the old image"


def test_verify_sees_a_wrong_bitmap(cds):
    _src, out, run = cds
    assert run("build") == 0
    with open(out, "r+b") as f:
        part, _ = reader.find_efs_partition(f)
        sb = reader.read_superblock(f, part)
        f.seek(part + 2 * 512)
        f.write(b"\xff" * sb["fs_bmsize"])       # everything free
    assert run("verify") == 1


def test_builder_raises_when_its_own_check_fails(tmp_path, monkeypatch):
    pack = builder.pack_superblock

    def wrong(*a, **k):
        raw = bytearray(pack(*a, **k))
        raw[60] ^= 1                             # the checksum no longer fits
        return bytes(raw)
    monkeypatch.setattr(builder, "pack_superblock", wrong)
    with pytest.raises(builder.EFSReadbackError):
        builder.mkfs_efs(str(tmp_path / "x"), files={"/a": b"a"})
