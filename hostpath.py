"""Where a path of an IRIX image or package goes below a host folder.

Links of the image are followed as IRIX would follow them with the folder as
its root: ``/etc/x`` is ``ROOT/etc/x`` and ``..`` stops at ROOT.  Without this,
a file below a link that the image itself brought is written wherever that link
points on the host.
"""

import errno
import os
from pathlib import Path


def host_path(root, path) -> Path:
    """The place of *path* below *root*.  A link at the end is not followed."""
    todo = [p for p in str(path).split('/') if p][::-1]
    done, links = [], 0
    while todo:
        part = todo.pop()
        if part == '.':
            continue
        if part == '..':
            del done[-1:]
            continue
        here = os.path.join(root, *done, part)
        if todo and os.path.islink(here):
            links += 1
            if links > 40:
                raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), str(path))
            target = os.readlink(here)
            if target.startswith('/'):
                done = []
            todo += [p for p in target.split('/') if p][::-1]
            continue
        done.append(part)
    return Path(root, *done)


def new_file_path(root, path) -> Path:
    """`host_path`, ready to be written: its folder exists, and it is no link."""
    dst = host_path(root, path)
    if dst == Path(root):            # the folder itself may be a link
        return dst
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_symlink():
        dst.unlink()
    return dst
