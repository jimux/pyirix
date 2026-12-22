"""Where the software library (IRIX CD images and trees made from them) lies.

``QEMU_SGI_SOFTWARE_LIBRARY`` names it, as for the harness; without it, it is
``software_library/`` of the workspace, or beside the modules of a checkout that
belongs to no workspace.
"""

import os
from pathlib import Path

from pyirix.tmpdir import WORKSPACE_MARKER

LIBRARY_ENV = "QEMU_SGI_SOFTWARE_LIBRARY"


def software_library() -> Path:
    named = os.environ.get(LIBRARY_ENV)
    if named:
        return Path(named).expanduser()
    here = Path(__file__).resolve().parent
    for d in (here, *here.parents):
        if (d / WORKSPACE_MARKER).exists():
            return d / "software_library"
    return here / "software_library"
