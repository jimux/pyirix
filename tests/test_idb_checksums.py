"""Every extracted file is checked against the size and sum(...) of its idb.

The idb's sum is that of `sum -r` over the unpacked file: 7509 files of 53 real
packages were compared.
"""

import struct
import subprocess

import pytest

from pyirix.dist import archive, media_walker
from pyirix.dist.idb import parse_idb

HEADER = b"im001V630P00\0"


def _record(path, payload):
    return struct.pack(">H", len(path)) + path.encode() + payload


def _line(path, data, off=None, cmpsize=0):
    at = f"off({off}) " if off is not None else ""
    return (f"f 0644 root sys {path} src/{path} p.sw.base sum({archive.bsd_sum(data)}) "
            f"size({len(data)}) {at}cmpsize({cmpsize})\n")


def _package(folder, idb, sw):
    folder.mkdir()
    (folder / "p.idb").write_text(idb)
    (folder / "p.sw").write_bytes(HEADER + sw)
    return folder


def test_sum_is_sum_r():
    for data in (b"", b"abc\n", bytes(range(256)) * 15, bytes(range(256)) * 50):
        want = subprocess.run(["sum", "-r"], input=data, capture_output=True, check=True)
        assert archive.bsd_sum(data) == int(want.stdout.split()[0])
    # usr/relnotes/patchSG0003890/TC of a real CD
    assert archive.bsd_sum(b"chap\ttitle\n1\tPatch SG0003890 Release Note\n") == 20061


@pytest.mark.parametrize("damage", ["cr", "cut", "one byte"])
def test_damaged_archive(tmp_path, damage):
    a, b = b"line 1\nline 2\n" * 400, b"other\n" * 1000
    idb = _line("usr/a", a, 13)
    sw = _record("usr/a", a)
    idb += _line("usr/b", b, 13 + len(sw))
    sw += _record("usr/b", b)
    if damage == "cr":                   # as on a real copy of a CD
        sw = sw.replace(b"\n", b"\r")
    elif damage == "cut":
        sw = sw[:-1]
    else:
        sw = sw[:-1] + b"X"
    cd = _package(tmp_path / "cd", idb, sw)
    got = archive.extract_product(cd, "p", tmp_path / "out")
    wrong = {w["install_path"] for w in got["wrong"]}
    assert wrong == ({"/usr/a", "/usr/b"} if damage == "cr" else {"/usr/b"})
    assert got["files"] == 2 - len(wrong)
    assert not (tmp_path / "out/usr/b").exists()
    with pytest.raises(archive.ArchiveError):
        archive.extract_to_dir(cd / "p.sw", parse_idb(cd / "p.idb"), tmp_path / "out2")
    with pytest.raises(archive.ArchiveError):
        archive.build_tar(cd / "p.sw", parse_idb(cd / "p.idb"), tmp_path / "x.tar")
    assert not (tmp_path / "x.tar").exists()
    media_walker.walk_media(cd, tmp_path / "corpus")
    assert not media_walker.validate_output(cd, tmp_path / "corpus")["ok"]


def test_two_files_of_one_path_and_no_offsets(tmp_path):
    """Impact and MolecularInventor discs: the idb gives no off(), and lists one
    path twice with other lengths."""
    one, two = b"README of babelViewer\n" * 9, b"README of miApp\n" * 7
    after = b"what follows\n" * 20
    for n, (x, y) in enumerate([(one, two), (two, one)]):
        idb = _line("usr/README", one) + _line("usr/README", two) + _line("usr/z", after)
        sw = _record("usr/README", x) + _record("usr/README", y) + _record("usr/z", after)
        cd = _package(tmp_path / f"cd{n}", idb, sw)
        got = archive.extract_product(cd, "p", tmp_path / f"out{n}")
        assert (got["files"], got["wrong"]) == (3, [])
        assert (tmp_path / f"out{n}/usr/README").read_bytes() == two
        assert (tmp_path / f"out{n}/usr/z").read_bytes() == after


def test_compressed_to_the_same_length(tmp_path):
    """usr/relnotes/molinv_eoe/TC of a real CD: 86 bytes, 86 when compressed."""
    def compress(codes):                 # 9-bit codes, low bit first
        bits = "".join(format(c, "09b")[::-1] for c in codes)
        bits += "0" * (-len(bits) % 8)
        return b"\x1f\x9d\x90" + bytes(
            int(bits[i:i + 8][::-1], 2) for i in range(0, len(bits), 8))

    # code 257 is the pair "ab": two bytes of text, nine bits here
    text, codes = b"abcdefgh", list(b"abcdefgh")
    while len(packed := compress(codes)) > len(text):
        text, codes = text + b"ab", codes + [257]
    assert len(packed) == len(text) and archive._decompress_lzw(packed) == text
    cd = _package(tmp_path / "cd", _line("usr/TC", text, 13, len(packed)), _record("usr/TC", packed))
    got = archive.extract_product(cd, "p", tmp_path / "out")
    assert got["wrong"] == [] and (tmp_path / "out/usr/TC").read_bytes() == text
    media_walker.walk_media(cd, tmp_path / "corpus", retain_extractions=False)
    report = media_walker.validate_output(cd, tmp_path / "corpus")
    assert report["ok"], report["problems"]


def test_entry_without_contents_has_no_record(tmp_path):
    data = b"real contents\n"
    idb = _line("usr/marker", b"") + _line("usr/marker/file", data)
    cd = _package(tmp_path / "cd", idb, _record("usr/marker/file", data))
    got = archive.extract_product(cd, "p", tmp_path / "out")
    assert (got["files"], got["wrong"]) == (1, [])
    assert (tmp_path / "out/usr/marker/file").read_bytes() == data
