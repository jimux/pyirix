"""inst: only -I selects for installation, and an unknown product is an error."""
import json

import pytest

from pyirix.inst.cli import main


@pytest.fixture
def dist(tmp_path):
    for name in "one", "two", "three":
        (tmp_path / f"{name}.idb").write_text(
            f"f 0644 root sys usr/{name} src/{name} {name}.sw.base size(3) off(13)\n")
        (tmp_path / f"{name}.sw").write_bytes(b"im001V530P00\0" + b"abc")
    return str(tmp_path)


def _plan(dist, capsys, *more):
    assert main(["-f", dist, "--plan", *more]) == 0
    return json.loads(capsys.readouterr().out)["products"]


def test_keep_is_not_install(dist, capsys):
    assert _plan(dist, capsys) == ["one", "three", "two"]
    assert _plan(dist, capsys, "-K", "two") == ["one", "three"]
    assert _plan(dist, capsys, "-I", "one", "-I", "two", "-K", "two") == ["one"]


def test_remove_is_refused_not_installed(dist, capsys):
    assert main(["-f", dist, "--plan", "-R", "two"]) == 2
    said = capsys.readouterr()
    assert not said.out and "-R" in said.err


def test_an_unknown_product_is_an_error(dist, capsys):
    assert main(["-f", dist, "--list", "-I", "one"]) == 0
    assert main(["-f", dist, "--list", "-I", "nothere"]) == 1
    assert "nothere" in capsys.readouterr().err
