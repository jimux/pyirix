"""simulate and combine report what inst would, and not what only the build needed.

The cases are those of the IRIX 6.5 foundation with the 6.5.5 overlays.  What
inst did with them is known from the system installed from these CDs.
"""
from argparse import Namespace

import pytest

from pyirix.dist import pkg_analyzer
from pyirix.dist.parser import Corpus, HardwareConfig
from pyirix.efs.builder import mkfs_efs

from test_spec_parser import entry, make_spec


def product(folder, name, subs, **spec):
    """subs: {subsystem of image sw: prereq groups}; each has one file of 20 bytes"""
    folder.mkdir(exist_ok=True)
    (folder / name).write_bytes(make_spec(8, {'sw': subs}, product=name, attrs=(), **spec))
    (folder / (name + '.idb')).write_text(''.join(
        f'f 0444 root sys usr/{s} src/{s} {name}.sw.{s} size(20) off(0)\n' for s in subs))
    return folder


def conflicts(*folders):
    corpus = Corpus()
    corpus.load_dirs(folders)
    return [(c.kind, c.subsystem) for c in corpus.conflicts(HardwareConfig.indy()).conflicts]


def test_names_of_the_build_are_no_prerequisites(tmp_path):
    # the old simulator: "motif_eoe.sw.mwm requires motif21_eoe.sw.mwm"
    assert conflicts(product(tmp_path / 'cd', 'motif_eoe', {'mwm': []},
                             expr='!noship && motif21_eoe.sw.mwm')) == []


def test_the_expression_still_restricts_the_hardware(tmp_path):
    assert conflicts(product(tmp_path / 'cd', 'x', {'y': []}, expr='CPUBOARD=IP30')) == [
        ('hw_restricted', 'x.sw.y')]


def test_a_missing_and_a_too_new_prerequisite(tmp_path):
    # x_eoe.sw.xdps needs the applications CD; x_eoe.sw.pex fits only the old server
    old = product(tmp_path / 'old', 'xdps', {'xdps': [['dps_eoe.sw.dpsfonts']]})
    assert conflicts(old) == [('missing_prereq', 'xdps.sw.xdps')]
    product(old, 'dps_eoe', {'dpsfonts': []})
    assert conflicts(old) == []


def test_what_an_older_version_replaced_stays_replaced(tmp_path):
    # inventor_eoe asks for eoe.sw.unix, which only the foundation's base names
    cd = product(tmp_path / '1', 'eoe', {'base': []}, replaces=entry('eoe.sw.unix', 1, 5))
    product(cd, 'inventor_eoe', {'inventor': [['eoe.sw.unix']]})
    overlay = product(tmp_path / '2', 'eoe', {'base': []}, version=8)
    assert conflicts(cd) == conflicts(cd, overlay) == conflicts(overlay, cd) == []
    assert conflicts(product(tmp_path / '3', 'inventor_eoe', {'inventor': [['eoe.sw.unix']]}),
                     overlay) == [('missing_prereq', 'inventor_eoe.sw.inventor')]


@pytest.mark.parametrize('low, high, fits', [
    (7, 7, True), (8, 9, False), (1, 6, False), (3, 0, True), (8, 0, False)])
def test_version_ranges(low, high, fits):
    from pyirix.dist.parser import Prereq
    assert Prereq('eoe', 'sw', 'base', low, high).version_satisfied(7) == fits


def test_image_and_folder_agree(tmp_path, capsys):
    cd = product(tmp_path / 'dist', 'eoe', {'base': [], 'x': [['no.sw.where']]})
    image = tmp_path / 'cd.img'
    mkfs_efs(str(image), files={f'deep/dist/{p.name}': p.read_bytes() for p in cd.iterdir()})
    said = []
    for source in ({'dist': [cd]}, {'image': [image]}):
        assert pkg_analyzer.cmd_simulate(Namespace(target='indy', **source)) == 1
        said.append(capsys.readouterr().out.split('Target:')[1])
    assert said[0] == said[1]
    assert '2 total, 2 selected' in said[0] and 'MISSING PREREQ: eoe.sw.x' in said[0]


def test_nothing_read_is_an_error(tmp_path, capsys):
    (tmp_path / 'x.img').write_bytes(bytes(100000))
    for source in ({'dist': [tmp_path]}, {'image': [tmp_path / 'x.img']}, {'dist': [tmp_path / 'no']}):
        assert pkg_analyzer.cmd_simulate(Namespace(target='indy', **source)) == 1
        assert 'ERROR' in capsys.readouterr().err
