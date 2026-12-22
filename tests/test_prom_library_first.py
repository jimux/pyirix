"""A bare PROM name means the library's file, not one lying loose in the workspace."""
import pytest

from pyirix.prom import prom_loader


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    library = tmp_path / "PROM_library"
    (library / "bins/cpu/ip35").mkdir(parents=True)
    (library / "bins/cpu/ip35/a.img").write_bytes(b"library")
    monkeypatch.setattr(prom_loader, "PROM_DIR", tmp_path)
    monkeypatch.setattr(prom_loader, "PROM_LIBRARY_DIR", library)
    return tmp_path


@pytest.mark.parametrize("content, said", [(b"library", False), (b"another", True)])
def test_the_library_comes_first(workspace, capsys, content, said):
    (workspace / "a.img").write_bytes(content)
    ours = workspace / "PROM_library/bins/cpu/ip35/a.img"
    assert prom_loader.get_prom_path("a.img") == ours
    assert (str(workspace / "a.img") in capsys.readouterr().err) == said
    for name in ("cpu/ip35/a.img", "bins/cpu/ip35/a.img", "PROM_library/bins/cpu/ip35/a.img"):
        assert prom_loader.get_prom_path(name) == ours
    assert prom_loader.get_prom_path("./a.img") == workspace / "a.img"


def test_a_loose_file_the_library_does_not_have(workspace):
    (workspace / "b.img").write_bytes(b"x")
    assert prom_loader.get_prom_path("b.img") == workspace / "b.img"
    assert prom_loader.get_prom_path("c.img") is None
