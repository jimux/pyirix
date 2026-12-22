"""Reading through the cache gives what a plain file would give."""
import random
import shutil
import subprocess

import pytest

from pyirix import nbd
from pyirix.xfs.image import open_disk_image

pytestmark = pytest.mark.skipif(not shutil.which("qemu-nbd"), reason="no qemu-nbd")
SIZE = 3 * 1024 * 1024 + 512            # the last cache block is a short one


@pytest.fixture
def image(tmp_path, monkeypatch):
    monkeypatch.setenv("PYIRIX_TMPDIR", str(tmp_path))
    raw, path = tmp_path / "x.raw", tmp_path / "x.qcow2"
    raw.write_bytes(random.Random(3).randbytes(SIZE))
    subprocess.run(["qemu-img", "convert", "-O", "qcow2", raw, path], check=True)
    return path, bytearray(raw.read_bytes())


@pytest.mark.parametrize("blocks", [2, 512])
def test_random_reads_and_writes_against_a_model(image, monkeypatch, blocks):
    monkeypatch.setattr(nbd, "_CACHE_BLOCKS", blocks)       # 2: always full
    path, model = image
    r = random.Random(blocks)
    lengths = [1, 256, 512, 4096, 65535, 65536, 65537, 200000]
    with open_disk_image(path, writable=True) as f:
        for _ in range(1500):
            at = r.choice([r.randrange(SIZE), r.randrange(SIZE // 65536) * 65536,
                           SIZE - r.randrange(1, 5000)])
            n = min(r.choice(lengths), SIZE - at)
            f.seek(at)
            if r.random() < 0.5:
                assert f.read(n) == model[at:at + n]
            else:
                data = r.randbytes(n)
                assert f.write(data) == n
                model[at:at + n] = data
            assert f.tell() == at + n
        f.seek(SIZE - 10)
        assert f.read(100) == model[-10:] and f.read(5) == b""
    with open_disk_image(path) as f:                         # what the image holds
        assert f.read() == model


def test_small_reads_close_together_are_one_request(image, monkeypatch):
    path, model = image
    asked = []
    request = nbd.NbdFile._request
    monkeypatch.setattr(nbd.NbdFile, "_request",
                        lambda self, *a, **k: asked.append(a) or request(self, *a, **k))
    with open_disk_image(path) as f:
        for at in range(0, 65536, 256):
            f.seek(at)
            assert f.read(256) == model[at:at + 256]
    assert len(asked) == 1


def test_a_failed_write_leaves_nothing_in_the_cache(image, monkeypatch):
    path, model = image
    with open_disk_image(path, writable=True) as f:
        assert f.read(512) == model[:512]
        reply = f._flush_reply

        def refuse(handle):
            reply(handle)
            raise nbd.NbdError("no space")
        monkeypatch.setattr(f, "_flush_reply", refuse)
        f.seek(0)
        with pytest.raises(nbd.NbdError):
            f.write(b"new" * 100)
        monkeypatch.setattr(f, "_flush_reply", reply)
        f.seek(0)
        assert f.read(300) == b"new" * 100      # read again, not remembered
