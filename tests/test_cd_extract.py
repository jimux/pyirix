"""The bulk extractor finds its library and does not take half a CD for a whole one."""
import importlib
import tarfile

import pytest

from pyirix import library, tmpdir
from pyirix.dist import analyzer
from pyirix.efs import extract

ENTRY = {"num": 1, "source": "cd.tar", "target": "cd", "format": "tar_nested", "label": "CD"}


@pytest.fixture
def lib(tmp_path, monkeypatch):
    monkeypatch.setenv("QEMU_SGI_SOFTWARE_LIBRARY", str(tmp_path))
    (tmp_path / "src" / "top" / "dist").mkdir(parents=True)
    for i in range(9):
        (tmp_path / "src" / "top" / "dist" / f"f{i}").write_bytes(b"%d" % i * 9000)
    with tarfile.open(tmp_path / "cd.tar", "w") as t:
        t.add(tmp_path / "src" / "top", "top")
    for module in (extract, analyzer):
        importlib.reload(module)
    yield tmp_path
    monkeypatch.undo()
    for module in (extract, analyzer):
        importlib.reload(module)


def test_the_library_is_found(lib, monkeypatch):
    assert extract.EXTRACT_BASE == analyzer.EXTRACT_BASE == lib / "extraced_irix_cds"
    monkeypatch.delenv("QEMU_SGI_SOFTWARE_LIBRARY")
    (lib / tmpdir.WORKSPACE_MARKER).touch()
    monkeypatch.setattr(library, "__file__", str(lib / "repo" / "library.py"))
    assert library.software_library() == lib / "software_library"


def test_an_extraction_that_stopped_is_done_again(lib):
    whole = (lib / "cd.tar").read_bytes()
    (lib / "cd.tar").write_bytes(whole[:len(whole) // 2])
    assert extract.extract_entry(ENTRY) is False
    target = extract.EXTRACT_BASE / "cd"
    assert not extract.is_extracted(target)
    (lib / "cd.tar").write_bytes(whole)
    assert extract.extract_entry(ENTRY) is True
    assert len(list((target / "dist").iterdir())) == 9
    assert [p.name for p in extract.EXTRACT_BASE.iterdir()] == ["cd"]


def test_force_replaces_the_old_tree(lib):
    assert extract.extract_entry(ENTRY)
    (extract.EXTRACT_BASE / "cd" / "dist" / "stale").touch()
    assert extract.extract_entry(ENTRY, force=True)
    assert len(list((extract.EXTRACT_BASE / "cd" / "dist").iterdir())) == 9


def test_the_summary_counts_what_was_done(lib, monkeypatch, capsys):
    monkeypatch.setattr(extract, "MANIFEST", [ENTRY])
    monkeypatch.setattr("sys.argv", ["extract"])
    for want in "1 extracted, 0 skipped, 0 failed", "0 extracted, 1 skipped, 0 failed":
        assert extract.main() == 0
        assert want in capsys.readouterr().out
