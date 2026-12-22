"""Writes must not throw away changes that are still in the log."""
import struct

import pytest

from pyirix.xfs import discard_pending_log, log_state, operations as ops, repair
from pyirix.xfs.log import XFSLogNotEmptyError
from pyirix.xfs.ondisk import fsblock_to_offset
from pyirix.xfs.superblock import read_superblock
from test_xfs_space import make  # noqa: F401  (fixture)


def _op(flags, data=b""):
    return struct.pack(">IIBBH", 7, len(data), 0x69, flags, 0) + data


def _trans(kind):
    return [_op(1), _op(0, struct.pack(">4sIII", b"TRAN", kind, 7, 1)),
            _op(0, b"\xaa" * 700), _op(2)]


def _put(f, sb, block, cycle, tail, operations):
    """Write one log record as xlog_sync does, cycle numbers included."""
    body = b"".join(operations)
    size = len(body)
    body = bytearray(body.ljust(-(-size // 512) * 512, b"\0"))
    head = bytearray(512)
    struct.pack_into(">4s3IQQ3I", head, 0, b"\xfe\xed\xba\xbe", cycle, 1, size,
                     cycle << 32 | block, tail, 0, 0, len(operations))
    for i in range(len(body) // 512):
        head[44 + 4 * i:48 + 4 * i] = body[512 * i:512 * i + 4]
        struct.pack_into(">I", body, 512 * i, cycle)
    base = fsblock_to_offset(sb, 0, sb["sb_logstart"])
    total = sb["sb_logblocks"] * 8
    for i, at in enumerate(range(0, 512 + len(body), 512)):
        f.seek(base + (block + i) % total * 512)
        f.write((head + body)[at:at + 512])


@pytest.mark.parametrize("kinds, state", [
    ([27, 27], "idle"), ([3, 27], "pending"), ([15], "pending"), ([], "clean")])
def test_states(make, kinds, state):  # noqa: F811
    f, sb = make()
    assert log_state(f, 0, sb)[0] == "empty"
    tail = 5 << 32 | 100
    _put(f, sb, 60, 5, tail, _trans(3))          # older than the tail: done
    for i, kind in enumerate(kinds):
        _put(f, sb, 100 + 10 * i, 5, tail, _trans(kind))
    if not kinds:
        _put(f, sb, 100, 5, tail, [_op(0x20, b"Unmount!")])
    assert log_state(f, 0, sb)[0] == state
    f.seek(0)
    before = f.read()
    if state != "pending":
        assert discard_pending_log(f, 0, sb) is None
        ops.create_file(f, 0, sb, "/a", b"1")
        return
    for call in (lambda: ops.create_file(f, 0, sb, "/a", b"1"),
                 lambda: ops.mkdir(f, 0, sb, "/d")):
        with pytest.raises(XFSLogNotEmptyError, match="boot IRIX.*shut it down.*discard_pending_log"):
            call()
    f.seek(0)
    assert f.read() == before
    assert [x.level for x in repair.check_xfs(f, 0) if x.code == "log_pending"] == ["WARN"]
    report = repair.check_xfs(f, 0)
    assert not report.judged and not report.ok and not report.by_level("FAIL")
    assert {x.level for x in report if x.code in ("free_list", "ag_trees", "root_inode", "dir_tree")} == {"WARN"}
    said = discard_pending_log(f, 0, sb)
    assert said == f"discarded {len(kinds)} transactions waiting in the XFS log"
    assert repair.check_xfs(f, 0).ok
    assert discard_pending_log(f, 0, sb) is None
    ops.create_file(f, 0, sb, "/a", b"1")


def test_record_that_wraps_around_the_end(make):  # noqa: F811
    f, sb = make()
    end = sb["sb_logblocks"] * 8
    _put(f, sb, end - 2, 5, 5 << 32 | end - 2, _trans(27))
    assert log_state(f, 0, sb)[0] == "idle"
    _put(f, sb, end - 2, 5, 5 << 32 | end - 2, _trans(4))
    assert log_state(f, 0, sb) == ("pending", 1)


def test_unreadable_log_counts_as_pending(make):  # noqa: F811
    f, sb = make()
    f.seek(fsblock_to_offset(sb, 0, sb["sb_logstart"]) + 5000)
    f.write(b"something")
    with pytest.raises(XFSLogNotEmptyError):
        ops.create_file(f, 0, sb, "/a", b"1")
    assert "cannot be read" in discard_pending_log(f, 0, sb)


def test_repairs_wait_until_the_log_is_empty(make):  # noqa: F811
    """IRIX could replay the old header over the repaired one."""
    f, sb = make()
    ops.create_file(f, 0, sb, "/a", b"1")
    for ag in range(sb["sb_agcount"]):           # as the old mkfs and IRIX left it
        f.seek(ag * sb["sb_agblocks"] * sb["sb_blocksize"] + 512 + 40)
        f.write(struct.pack(">3I", 0, 0, 0))
    f.seek(100)
    version, = struct.unpack(">H", f.read(2))
    f.seek(100)
    f.write(struct.pack(">H", version | 0x4000))
    _put(f, sb, 100, 5, 5 << 32 | 100, _trans(3))
    f.seek(0)
    before = f.read()
    with pytest.raises(XFSLogNotEmptyError):
        repair.repair_free_list(f, 0, dry_run=False)
    with pytest.raises(XFSLogNotEmptyError):
        repair.repair_version_bits(f, 0, dry_run=False)
    _report, actions = repair.repair_xfs(f, 0, dry_run=False)
    assert [a["changed"] for _name, a in actions] == [False]
    assert "boot IRIX" in actions[0][1]["reason"]
    f.seek(0)
    assert f.read() == before
    discard_pending_log(f, 0, read_superblock(f, 0))
    assert repair.repair_free_list(f, 0, dry_run=False)["changed"]
    assert repair.repair_version_bits(f, 0, dry_run=False)["changed"]
