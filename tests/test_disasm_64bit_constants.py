"""The listing of a 64-bit PROM has the whole address of a register."""
import struct

import pytest

pytest.importorskip("capstone")
from pyirix.debug.mips_disasm import MipsDisassembler  # noqa: E402

LUI_9200, DSLL, SD, LD = 0x3c029200, 0x00021438, 0xfc430000, 0xdc430000
ORI, DADDIU = 0x34420000, 0x64420000


def last_annotation(platform, *words):
    code = struct.pack(">%dI" % len(words), *words)
    lines = MipsDisassembler("mips64", platform=platform).disassemble(code, 0xbfc00000)
    assert len(lines) == len(words) and lines[-1].mnemonic != ".word"
    return lines[-1].annotation


@pytest.mark.parametrize("step", [ORI, DADDIU])
def test_the_last_step_counts(step):
    """0x9200000001000028; it was named PI_CPU_PROTECT, which is ...1000000"""
    words = [LUI_9200, DSLL, step | 0x100, DSLL]
    assert last_annotation("ip27", *words, step | 0x28, LD).startswith(
        "; IO 0x1000028 Hub register widget (IP27).PI_CALIAS_SIZE ")
    assert last_annotation("ip27", *words, step | 0x20, LD | 8).startswith(
        "; IO 0x1000028 Hub register widget (IP27).PI_CALIAS_SIZE ")
    assert last_annotation("ip27", *words, SD).startswith(
        "; IO 0x1000000 Hub register widget (IP27).PI_CPU_PROTECT ")


def test_ip35():
    words = [0x3c029000, DSLL, ORI | 0x3000, DSLL, ORI | 0x80, SD]
    assert last_annotation("ip35", *words).startswith(
        "; HSPEC 0x30000080 HSPEC console (IP35).CHAR ")


def test_a_register_that_is_overwritten_is_forgotten():
    words = [LUI_9200, DSLL, ORI | 0x100, DSLL, 0xdc820000, LD]     # ld v0, 0(a0)
    assert last_annotation("ip27", *words) == ""
