"""pkg_analyzer reads CD images, orders them oldest first and lists conflicts."""
from pathlib import Path

import pytest

from pyirix.dist import pkg_analyzer
from pyirix.dist.pkg_analyzer import (
    CDInfo, EFSImageScanner, FamilyResolver, PackageDatabase, ProductInfo)
from pyirix.dist.parser import Corpus, HardwareConfig
from pyirix.efs.builder import mkfs_efs

from test_spec_parser import make_spec

IDB = (b'f 0444 root sys usr/a src/a eoe.sw64.lib sum(1) size(20) off(0)\n'
       b'f 0444 root sys usr/b src/b eoe.sw.base sum(1) size(20) off(0) mach(CPUBOARD=IP22)\n')


@pytest.fixture
def image(tmp_path):
    path = tmp_path / 'cd.img'
    spec = make_spec(8, {'sw64': {'lib': []}, 'sw': {'base': []}}, product='eoe')
    mkfs_efs(str(path), files={'dist/eoe': spec, 'dist/eoe.idb': IDB})
    return path


def cd(name, version, v_code):
    product = ProductInfo('eoe', 'eoe', '', v_code, version, '', name, [], [])
    return CDInfo(name=name, path=Path(name), products=[product],
                  version_family='', median_timestamp=version)


def test_a_cd_image_is_scanned(image):
    found = EFSImageScanner().scan_image(image)
    assert [p.product_name for p in found.products] == ['eoe']
    assert found.products[0].subsystem_names == ['eoe.sw.base', 'eoe.sw64.lib']


def test_a_cd_image_is_simulated(image):
    corpus = Corpus()
    assert corpus.load_image(image) == 2
    assert corpus.conflicts(HardwareConfig.indy()).install_size == 20


@pytest.mark.parametrize('order', [1, -1])
def test_the_overlay_follows_the_foundation(tmp_path, order):
    # build-dist lets the files of a later image replace those of an earlier one
    db = PackageDatabase(tmp_path / 'packages.db')
    cds = [cd('IRIX 6.5 Foundation 1.img', 100, 'V630'),
           cd('IRIX 6.5.22 Overlays 1.img', 200, 'V650')]
    for c in cds[::order]:
        db.store(c.name, c.name, 1, c)
    names = [image[1] for image in FamilyResolver(db).resolve(['base_os']).selected_images]
    db.close()
    assert names == [c.name for c in cds]


def test_a_version_conflict_is_printed(monkeypatch, capsys):
    monkeypatch.setattr(pkg_analyzer, '_resolve_cds',
                        lambda args: [cd('one', 100, 'V630'), cd('two', 200, 'V530')])
    assert pkg_analyzer.cmd_conflicts(None) == 1
    assert 'ts=         100  one' in capsys.readouterr().out
