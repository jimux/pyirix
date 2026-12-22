"""Every reader of an .idb finds the subsystem, whatever its name looks like.

The names are from real media.
"""
import pytest

from pyirix.dist.analyzer import parse_idb_subsystems
from pyirix.dist.idb import parse_line
from pyirix.dist.parser import _parse_idb_text
from pyirix.dist.pkg_analyzer import DepExprParser

NAMES = ['eoe.sw.base', 'eoe.sw64.lib', '4Dwm.sw.4Dwm', '4Dwm.man.relnotes',
         'c++_fe.sw.c++', 'motif21_dev.sw.Xm-debug', 'fw_guile.sw-compat.lib',
         'patchSG0005401.modules_sw.mipspro', 'explore4_3_4.3d.base']


@pytest.mark.parametrize('name', NAMES)
@pytest.mark.parametrize('line', [
    'f 0444 root sys usr/lib/a.b.c src/a.b.c {} sum(1) size(20) cmpsize(3)',
    'f 0444 root sys usr/lib/a src/a sum(1) size(20) cmpsize(3) {}',
])
def test_every_reader_finds_the_name(tmp_path, name, line):
    line = line.format(name)
    path = tmp_path / 'p.idb'
    path.write_text(line + '\n')
    assert parse_line(line).subsystem == name
    assert list(_parse_idb_text(line)) == [name]
    assert list(parse_idb_subsystems(path)) == [name]


def test_a_version_number_is_no_subsystem():
    # websetup.idb
    line = 'f 0444 root sys usr/a src/a 3.1.1 sum(1) size(20) websetup.sw.base'
    assert parse_line(line).subsystem == 'websetup.sw.base'
    assert list(_parse_idb_text(line)) == ['websetup.sw.base']


@pytest.mark.parametrize('name', NAMES)
def test_a_dependency_on_an_absent_subsystem_is_not_met(name):
    assert DepExprParser({name}, None).evaluate(name) is True
    assert DepExprParser(set(), None).evaluate(name) is False
