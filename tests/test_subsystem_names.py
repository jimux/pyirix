"""Every reader of an .idb finds the subsystem, whatever its name looks like.

The names are from real media.
"""
import pytest

from pyirix.dist.analyzer import parse_idb_subsystems
from pyirix.dist.idb import parse_line
from pyirix.dist.parser import Corpus, HardwareConfig, Subsystem, _parse_idb_text
from pyirix.dist.pkg_analyzer import DepExprParser, TARGET_CONFIGS, parse_idb_hardware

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


INDY, O2 = TARGET_CONFIGS['indy'], TARGET_CONFIGS['o2']


@pytest.mark.parametrize('line', [
    'f 0444 root sys usr/a src/a p.sw.x size(20) mach(CPUBOARD=IP22 CPUBOARD=IP28)',
    'f 0444 root sys usr/a src/a mach(CPUBOARD=IP22) size(20) p.sw.x',
    'f 0444 root sys usr/a src/a p.sw.x size(20) mach(CPUBOARD=IP22) exitop("run $rbase/usr/a.b")',
    'l 0000 root sys usr/a src/a p.sw.x size(20) mach(CPUBOARD=IP22) symval(../../sbin/hinv)',
])
def test_the_machine_is_read_from_every_line(line):
    here = {'total_files': 1, 'total_size': 20, 'target_files': 1, 'target_size': 20,
            'fully_excluded': False}
    gone = dict(here, target_files=0, target_size=0, fully_excluded=True)
    assert parse_idb_hardware(line, INDY) == {'p.sw.x': here}
    assert parse_idb_hardware(line, O2) == {'p.sw.x': gone}


@pytest.mark.parametrize('expr, kept', [
    ('!noship && (gfx_eoe.sw.dso || gfx_eoe.sw32.dso)', set()),
    ('(gfx_eoe.sw.dso) && CPUBOARD=IP32', {'eoe.sw.gfx'}),
    ('(gfx_eoe.sw.dso) && CPUBOARD=IP22', set())])
def test_a_build_expression_keeps_nothing_from_installation(expr, kept):
    corpus = Corpus()
    corpus._subsystems['eoe.sw.gfx'] = Subsystem(
        'eoe.sw.gfx', 'eoe', 'sw', 'gfx', 1, 1, 1, [], expr, 'd')
    assert corpus.conflicts(HardwareConfig.indy()).keep_set == kept
