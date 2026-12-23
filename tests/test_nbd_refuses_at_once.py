"""An image that qemu-nbd refuses is refused when qemu-nbd has said so, not after the time limit."""
import shutil
import time

import pytest

from pyirix.nbd import NbdError, QemuNbd


@pytest.mark.skipif(not shutil.which('qemu-nbd'), reason='no qemu-nbd')
def test_a_damaged_image(tmp_path, monkeypatch):
    monkeypatch.setenv('PYIRIX_TMPDIR', str(tmp_path / 's'))
    image = tmp_path / 'x.qcow2'
    image.write_bytes(b'QFI\xfb' + b'\xff' * 4000)
    began = time.monotonic()
    with pytest.raises(NbdError, match='qcow2 version'):
        QemuNbd(image, readonly=True).__enter__()
    assert time.monotonic() - began < 5
    assert not list((tmp_path / 's').iterdir())
