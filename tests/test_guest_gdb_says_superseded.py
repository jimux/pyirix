"""H247: pyirix.debug.guest_gdb is an old copy and must say so.

The maintained driver lives in sgi-irix-re's pyirix_qemu/guest_gdb.py; this
copy carried the same faults (64-bit kernel addresses cut to 32 bits and gdb
command files under /workspace) and nothing in sgi-irix-re imports it.
"""


def test_the_old_copy_names_the_maintained_driver():
    from pyirix.debug import guest_gdb

    doc = (guest_gdb.__doc__ or "").lower()
    assert "superseded" in doc, doc[:200]
    assert "pyirix_qemu/guest_gdb.py" in doc, doc[:200]
