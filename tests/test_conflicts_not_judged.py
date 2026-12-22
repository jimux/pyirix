"""CDs are safe to combine only when their products and versions are known."""
import sqlite3
from pathlib import Path

from pyirix.dist.pkg_analyzer import (
    CDInfo, ConflictAnalyzer, PackageDatabase, ProductInfo)
from pyirix.efs.builder import mkfs_efs


def cd(name, *products):
    return CDInfo(name, Path(name), [
        ProductInfo(p, p, "", "V650", version, None, name) for p, version in products])


def safe(*cds):
    return ConflictAnalyzer().analyze(list(cds)).safe_to_combine


def test_what_is_not_known_is_not_safe(capsys):
    assert safe(cd("a", ("eoe", 10)), cd("b", ("eoe", 20)))
    assert safe(cd("a", ("eoe", None)), cd("b", ("dev", None)))     # nothing to compare
    assert not safe(cd("a", ("eoe", None)), cd("b", ("eoe", None)))
    assert not safe(cd("a", ("eoe", 10)), cd("b"))
    assert not safe()
    ConflictAnalyzer().analyze([cd("a", ("eoe", 10)), cd("b")]).print_summary()
    said = capsys.readouterr().out
    assert "no product found on b" in said and "OK" not in said


def test_results_of_an_older_scanner_are_not_used(tmp_path):
    image = tmp_path / "cd.img"
    mkfs_efs(str(image), files={"/dist/readme": b"x"})
    db = PackageDatabase(tmp_path / "p.db")
    db.store(db.compute_hash(image), "cd.img", 1, cd("cd.img", ("wrong", 1)))
    db.close()
    # as a database from before the scan had a version
    con = sqlite3.connect(tmp_path / "p.db")
    con.execute("ALTER TABLE images DROP COLUMN scan_version")
    con.commit()
    con.close()
    db = PackageDatabase(tmp_path / "p.db")
    assert not db.is_cached(image)
    assert db.scan_or_lookup(image).products == []
    assert db.is_cached(image)
    db.close()
