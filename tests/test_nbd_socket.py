"""A qcow2 opens however long the path of the scratch folder is."""
import shutil
import subprocess

import pytest

from pyirix.nbd import QemuNbd


@pytest.mark.skipif(not shutil.which('qemu-nbd'), reason='no qemu-nbd')
@pytest.mark.parametrize('length', [1, 60, 200])
def test_a_long_scratch_path(tmp_path, monkeypatch, length):
    image, scratch = tmp_path / 'x.qcow2', tmp_path / ('s' * length)
    subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', image, '1M'], check=True)
    monkeypatch.setenv('PYIRIX_TMPDIR', str(scratch))
    manager = QemuNbd(image)
    with manager as f:
        f.write(b'IRIX')
        f.seek(0)
        assert f.read(4) == b'IRIX'
    assert not list(scratch.iterdir())
