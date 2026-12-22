"""parse_spec reads every subsystem of a pd001 spec, for the known types.

The layouts are those of real files: type 6 pegamento_mips4 and java_eoe,
type 8 impactdm (hardware attributes on an image), prereq groups in eoe.
"""
import struct

import pytest

from pyirix.dist.parser import Corpus, HardwareConfig, parse_spec


def short(n):
    return struct.pack('>H', n)


def long(n):
    return struct.pack('>I', n)


def text(s):
    return short(len(s)) + s.encode()


def entry(name, lo=0, hi=0x7fffffff):
    return b''.join(text(x) for x in name.split('.')) + long(lo) + long(hi)


def entries(names):
    return short(len(names)) + b''.join(entry(n) for n in names)


def make_spec(typ, images, product='prod', attrs=('mGFXBOARD=MGRAS',), replaces=b'',
              version=7, expr=''):
    """images: {image: {subsystem: [prereq group, ...]}}, replaces: one more entry"""
    out = b'pd001V630P00' + short(0x07c4) + short(1) + short(0x07c3) + b'\0\0'
    out = out[:20] + bytes([typ]) + text(product) + text('A product') + b'P5' + long(1)
    out += short(0)
    if typ > 7:
        out += short(0) + short(0)
    out += short(len(images))
    for image, subs in images.items():
        out += short(0x5800) + text(image) + text('An image') + short(2) + short(9999) + long(version)
        if typ > 7:
            out += long(0) + short(len(attrs)) + b''.join(map(text, attrs)) + short(len(subs))
        elif typ > 5:
            out += long(len(subs))
        else:
            out += long(0) + long(0) + long(len(subs))
        for name, groups in subs.items():
            out += short(0x0852) + text(name) + text('A subsystem') + text(expr) + long(0)
            out += short(1 + bool(replaces)) + entry('maint*.prod_sw.' + name) + replaces
            out += short(len(groups)) + b''.join(map(entries, groups)) + short(0)
            if typ > 5:
                out += entries(['other.sw.' + name])
            if typ > 7:
                out += short(0) + short(1) + text('T/usr')
            if typ > 8:
                out += entries(['prod.sw.old'])
    return out


IMAGES = {
    'man': {'relnotes': []},
    'sw': {'base': [['eoe.sw.base']],
           'extra': [['a.sw.x', 'b.sw.x'], ['c.sw.x']]},
}


@pytest.mark.parametrize('typ', [5, 6, 8, 9])
@pytest.mark.parametrize('attrs', [(), ('mGFXBOARD=MGRAS',)])
def test_every_subsystem_is_read(typ, attrs, capsys):
    subs = parse_spec(make_spec(typ, IMAGES, attrs=attrs), 'made')
    assert [s.name for s in subs] == ['prod.man.relnotes', 'prod.sw.base', 'prod.sw.extra']
    assert [[p.subsystem_name for p in g] for g in subs[2].prereq_groups] == [
        ['a.sw.x', 'b.sw.x'], ['c.sw.x']]
    assert {s.version for s in subs} == {7}
    assert capsys.readouterr().err == ''


def test_a_file_that_is_cut_off_is_named(capsys):
    data = make_spec(8, IMAGES)
    subs = parse_spec(data[:-60], 'cut.spec')
    assert 0 < len(subs) < 3
    assert 'cut.spec' in capsys.readouterr().err


def corpus(tmp_path, *products):
    for name, groups in products:
        (tmp_path / name).write_bytes(make_spec(8, {'sw': {'x': groups}}, name, ()))
        (tmp_path / (name + '.idb')).write_text(
            f'f 0444 root sys usr/{name} {name} {name}.sw.x sum(1) size(2) cmpsize(0)\n')
    c = Corpus()
    c.load_dir(tmp_path)
    return [(k.kind, k.prereq.subsystem_name)
            for k in c.conflicts(HardwareConfig.indy()).conflicts if k.subsystem == 'prod.sw.x']


GROUPS = [['a.sw.x', 'b.sw.x'], ['c.sw.x']]


def test_one_satisfied_group_is_enough(tmp_path):
    assert corpus(tmp_path, ('prod', GROUPS), ('c', [])) == []


def test_half_a_group_is_not_enough(tmp_path):
    assert corpus(tmp_path, ('prod', GROUPS), ('a', [])) == [('missing_prereq', 'b.sw.x')]


@pytest.mark.parametrize('replaced, conflicts', [
    (entry('old.sw32.x', 0, 99), []),
    (entry('old.sw32.x', 0, 4), [('missing_prereq', 'old.sw32.x')]),
    (entry('else.sw32.x', 0, 99), [('missing_prereq', 'old.sw32.x')])])
def test_a_replacement_satisfies_the_prereq(tmp_path, monkeypatch, replaced, conflicts):
    # new.sw.x replaces versions 0..99 of old.sw32.x; prod asks for 5 or later
    monkeypatch.setitem(globals(), 'entries', lambda names: short(len(names)) + b''.join(
        entry(n, 5) for n in names))
    (tmp_path / 'new').write_bytes(make_spec(8, {'sw': {'x': []}}, 'new', (), replaced))
    (tmp_path / 'new.idb').write_text('f 0444 root sys usr/new new new.sw.x sum(1) size(2)\n')
    assert corpus(tmp_path, ('prod', [['old.sw32.x']])) == conflicts
