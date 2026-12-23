"""Challenge and Onyx addresses have the names of their own hardware."""
import hashlib
import struct

import pytest

from pyirix.prom import hardware_defs as hd

capstone = pytest.importorskip("capstone")
from pyirix.debug.mips_disasm import MipsDisassembler  # noqa: E402

EVEREST = ("everest", "ip19", "ip21", "ip25")


@pytest.mark.parametrize("platform", EVEREST)
@pytest.mark.parametrize("address, name", [
    (0x18000008, "EV_SPNUM"),
    (0x18000200, "EV_SYSCONFIG"),
    (0x18000408, "EV_UART_DATA"),
    (0x18000830, "EV_CIPL0"),
    (0x18020000, "EV_RTC"),
    (0x400093000, "EPC_NVRTC"),
    (0x40009a100, "EPC_ISTAT"),
    (0x440000008, "IO4_MAPRAM"),
    (0x448000000, "EPC_LWIN_LOPROM"),
    (0x448100000, "EPC_LWIN_HIPROM"),
])
def test_names_from_the_headers(platform, address, name):
    assert hd.annotate_address(address, platform)[1] == name
    for other in ("ip22", "ip27", "ip35"):
        assert hd.annotate_address(address, other) is None


@pytest.mark.parametrize("platform, address, name", [
    ("ip19", 0xb8000408, "EV_UART_DATA"),               # KSEG1
    ("ip19", 0xffffffffb8000408, "EV_UART_DATA"),
    ("ip19", 0xb009a100, "EPC_ISTAT"),                  # small window of IP19
    ("ip21", 0x9000000418000408, "EV_UART_DATA"),       # CC_ADDR of IP21
    ("ip25", 0x9000000018000408, "EV_UART_DATA"),
    ("ip25", 0x900000040009a100, "EPC_ISTAT"),
])
def test_each_boards_form_of_an_address(platform, address, name):
    assert hd.annotate_address(address, platform)[1] == name


def test_one_address_with_three_meanings():
    names = {p: hd.annotate_address(0x18000910, p)[1] for p in EVEREST}
    assert names == {
        "ip19": "EV_ECCSB_DIS", "ip21": "EV_DIAGREG", "ip25": "EV_ECCSB",
        "everest": "EV_ECCSB_DIS/EV_DIAGREG/EV_ECCSB"}
    assert hd.annotate_address(0x18000500, "ip19") is None      # IP25 only


def test_config_register_of_a_slot():
    address = 0x18008000 + (3 << 11) + (2 << 3)     # EV_CONFIGADDR(3, 0, 2)
    _, name, text = hd.annotate_address(address, "ip25")
    assert name == "EV_CONFIG slot 3 reg 0x02"
    assert "IO4_CONF_ADAP" in text


@pytest.mark.parametrize("platform", EVEREST)
def test_what_the_headers_do_not_name_has_no_name(platform):
    for address in (0x18000020, 0x18000a08, 0x1b000000, 0x40009b000):
        assert hd.annotate_address(address, platform) is None


def octane_names(platform):
    """Every 4 bytes of the registers, and a sample of each range"""
    addresses = [*range(0x0f000000, 0x0f030000, 4), *range(0x0ff00000, 0x0ff60000, 4),
                 *range(0x10000000, 0x10000800, 4), *range(0x18000000, 0x18000800, 4),
                 *range(0x0f000000, 0x20000000, 0x10404), *range(0x90000000, 0xa0000000, 0x10404)]
    lines = [hd.format_annotation(a, platform) for a in addresses]
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


@pytest.mark.parametrize("platform", ["ip30", None])
def test_the_octane_keeps_its_names(platform):
    """The digest is that of e48120d, before other platforms lost them"""
    assert octane_names(platform) == "e6c769dcd153d5cd56344867b3254a45656873c72d477b05cadb9f0d04dcc6f1"


@pytest.mark.parametrize("platform", [(), ("ip30",)])
def test_the_octane_keeps_its_names_after_lui(platform):
    lui = [hd.get_lui_annotation(i, *platform) or "" for i in range(0x10000)]
    assert hashlib.sha256("\n".join(lui).encode()).hexdigest() == (
        "5b8e8a3ae605381d97216a7a46c2cbd80146b58ff7c18cfa4d6adfbd4c675cac")


@pytest.mark.parametrize("platform", EVEREST + ("ip22", "ip27", "ip35"))
def test_only_the_octane_has_octane_names(platform):
    for address in (0x0f000000, 0x0ff00000, 0x10000000, 0x1b000000, 0x90000000):
        assert hd.annotate_address(address, platform) is None
    for imm in (0x0f00, 0x0ff0, 0x1000, 0x1800, 0x9000):
        assert hd.get_lui_annotation(imm, platform) is None


def lui(r, imm): return 0x3c000000 | r << 16 | imm
def ori(r, imm): return 0x34000000 | r << 21 | r << 16 | imm
def daddiu(r, imm): return 0x64000000 | r << 21 | r << 16 | imm
def dsll(r): return r << 16 | r << 11 | 16 << 6 | 0x38
def ld(rt, imm, r): return 0xdc000000 | r << 21 | rt << 16 | imm


def last_annotation(platform, *words):
    code = struct.pack(">%dI" % len(words), *words)
    lines = MipsDisassembler("mips64", platform=platform).disassemble(code, 0xbfc00000)
    assert len(lines) == len(words) and lines[-1].mnemonic != ".word"
    return lines[-1].annotation


@pytest.mark.parametrize("platform, words, address", [
    # as in the PROMs: IP21 at 0xbfc03e60, IP25 at 0xbfc034ac and 0xbfc00878
    ("ip21", [lui(2, 0x9000), ori(2, 4), dsll(2), ori(2, 0x1800), dsll(2), ori(2, 0x400)],
     "0x9000000418000408"),
    ("ip25", [lui(2, 0x9000), dsll(2), ori(2, 0x1800), dsll(2), ori(2, 0x400)],
     "0x9000000018000408"),
    ("ip25", [lui(2, 0x9000), daddiu(2, 0), dsll(2), daddiu(2, 0x1800), dsll(2), daddiu(2, 0x400)],
     "0x9000000018000408"),
    ("ip19", [lui(2, 0xb800), ori(2, 0x400)], "0xb8000408"),
])
def test_listing_names_the_register(platform, words, address):
    text = last_annotation(platform, *words, ld(3, 8, 2))
    assert text.startswith(f"; {address} Everest CC.EV_UART_DATA ")


def test_listing_forgets_an_overwritten_register():
    code = [lui(2, 0xb800), ld(2, 0, 4), ld(3, 0x408, 2)]
    assert last_annotation("ip19", *code) == ""


def test_listing_keeps_the_names_of_the_prom():
    assert "PROM.+0x13b4" in last_annotation("ip19", lui(4, 0xbfc0), daddiu(4, 0x13b4))
