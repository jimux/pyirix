"""A check that looked at nothing, or could not see the damage, must not say good."""
import pytest

from pyirix import disk_integrity
from pyirix.dist import audit, media_walker, pkg_analyzer
from pyirix.xfs import operations as ops
from pyirix.xfs.compare import audit_against_golden
from test_xfs_space import make  # noqa: F401  (fixture)


@pytest.fixture
def pair(make, tmp_path):  # noqa: F811
    """A golden with 300 files and an exact copy to damage."""
    f, sb = make()
    home = ops.mkdir(f, 0, sb, "/usr")
    assert home
    for i in range(300):
        ops.create_file(f, 0, sb, "/usr/file%03d" % i, b"x" * 5000)
    f.flush()
    data = bytearray(open(f.name, "rb").read())
    copy = tmp_path / "candidate.xfs"
    copy.write_bytes(data)
    return f.name, copy, data


def test_an_equal_copy_is_clean(pair):
    golden, copy, _ = pair
    report = audit_against_golden(str(copy), golden)
    assert report["verdict"] == "CLEAN" and report["bytes_missing"] == 0
    # 300 files need at least 300 / 16 blocks of inodes
    assert report["structures_in_golden"] > 300 // 16


def _lost(pair, data):
    golden, copy, _ = pair
    copy.write_bytes(data)
    report = audit_against_golden(str(copy), golden)
    assert report["verdict"] == "STRUCTURES LOST"
    return [d[1:3] for d in report["lost_detail"]]


def test_one_lost_inode_block_is_seen(pair):
    data = pair[2]
    at = next(i for i in range(4096, len(data), 4096)
              if data[i:i + 2] == b"IN" and i % (512 * 1024) >= 4096)
    data[at:at + 4096] = bytes(4096)
    assert _lost(pair, data) == [(at, "inodes")]


def test_one_lost_header_sector_is_seen(pair):
    data = pair[2]
    assert data[512:516] == b"XAGF"
    data[512:1024] = bytes(512)
    assert _lost(pair, data) == [(512, "AG free-space header")]


def test_a_candidate_cut_short_is_not_clean(pair):
    data = pair[2]
    last = max(i for i in range(0, len(data), 4096) if data[i:i + 2] == b"IN")
    assert (last, "inodes") in _lost(pair, data[:last])


def test_a_golden_without_xfs_is_refused(tmp_path):
    blank = tmp_path / "blank"
    blank.write_bytes(bytes(1 << 20))
    with pytest.raises(ValueError):
        audit_against_golden(str(blank), str(blank))


def test_integrity_needs_a_file_to_look_at(pair):
    golden = pair[0]
    assert disk_integrity.scan(golden, dirs=["/usr"]).passed
    nothing = disk_integrity.scan(golden, dirs=["/not/there"])
    assert not nothing.passed
    assert "PASS" not in disk_integrity.format_report(nothing)


def test_a_long_run_of_zeros_at_the_start_is_no_loss():
    data = bytes(9000) + b"code"
    assert disk_integrity.classify(data, len(data)) is None
    assert disk_integrity.classify(bytes(9000), 9000) == disk_integrity.WIPED_ZERO
    assert disk_integrity.classify(b" \n" * 5000, 10000) == disk_integrity.WIPED_WHITESPACE


def test_audit_of_nothing_is_no_success(monkeypatch, capsys):
    monkeypatch.setattr(audit, "_list_installed_products", lambda disk: [])
    assert audit._main(["--disk", "d", "--dist-image", "i"]) == 2

    monkeypatch.setattr(audit, "_list_installed_products", lambda disk: ["eoe"])
    monkeypatch.setattr(audit, "_find_idb_in_dist_image", lambda image, product: None)
    assert audit._main(["--disk", "d", "--dist-image", "i"]) == 2
    assert "not audited: eoe" in capsys.readouterr().out


def test_preflight_of_nothing_is_not_safe(tmp_path, capsys):
    assert pkg_analyzer.run_preflight([("cd", tmp_path)]) is False
    assert "no product found" in capsys.readouterr().err


def test_validating_an_empty_source_is_not_ok(tmp_path):
    source, out = tmp_path / "cd", tmp_path / "out"
    source.mkdir()
    (source / "README").write_text("no package here")
    media_walker.walk_media(source, out)
    report = media_walker.validate_output(source, out)
    assert not report["ok"]
    assert "nothing_found_in_source" in [p["type"] for p in report["problems"]]


def test_a_broken_tardist_is_a_problem(tmp_path):
    source, out = tmp_path / "cd", tmp_path / "out"
    source.mkdir()
    (source / "broken.tardist").write_bytes(b"not a tar file")
    media_walker.walk_media(source, out)
    report = media_walker.validate_output(source, out)
    assert "tardist_unreadable" in [p["type"] for p in report["problems"]]
