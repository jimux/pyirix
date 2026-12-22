# SGI PROM analysis - Configuration (PROM-general)
"""
Platform definitions (IP4-IP32) with sizes, interleave info.
Memory map constants and KSEG address mappings.

This is the PROM-general configuration owned by pyirix.prom and re-exported
by sgi_mcp.config. Ghidra/MCP-specific constants (GHIDRA_*) live in
sgi_mcp.config, not here.
"""

from dataclasses import dataclass
from typing import Optional, Tuple
from pathlib import Path


# PROM library root. The PROM images live under <workspace>/PROM_library, where
# the workspace root is the marker dir (.qemu-sgi-workspace) — NOT necessarily
# parents[2]. The code lives in a focused sub-repo (sgi-irix-re), so parents[2]
# is the REPO root and PROM_library is NOT under it (a real bug: relative PROM
# names resolved to nothing). Resolve the workspace root the way the rest of the
# tooling does; parents[2] is only a last resort.
def _prom_workspace_root() -> Path:
    try:
        import sgi_workspace
        return Path(sgi_workspace.workspace_root())
    except Exception:
        p = Path(__file__).resolve()
        for anc in [p] + list(p.parents):
            if (anc / ".qemu-sgi-workspace").exists():
                return anc
    return Path(__file__).resolve().parents[2]


PROM_DIR = _prom_workspace_root()
PROM_LIBRARY_DIR = PROM_DIR / "PROM_library"


# Memory map constants (KSEG1 addresses - uncached)
PROM_BASE = 0xbfc00000
MC_BASE = 0xbfa00000  # Memory Controller
HPC3_BASE = 0xbfb80000  # HPC3 (IP22/IP24)
HPC1_BASE = 0x1fb80000  # HPC1 (IP12/IP20)
IOC2_IP22 = 0xbfbd9000  # IOC2 for Indigo2
IOC2_IP24 = 0xbfbd9880  # IOC2 for Indy
GIO_GFX = 0xbf000000  # GIO64 Graphics slot
GIO_EXP0 = 0xbf400000  # GIO64 Expansion slot 0
GIO_EXP1 = 0xbf600000  # GIO64 Expansion slot 1

# Newport REX3 base addresses
REX3_BASE = 0xbf0f0000  # REX3 register base


# PROM header offsets
ENTRY_POINT_OFFSET = 0x18
PRINTF_VECTOR_OFFSET = 0x80
EXCEPTION_BEV_OFFSET = 0x180  # Exception vector in BEV mode (offset from PROM base)
EXCEPTION_NORMAL_OFFSET = 0x200  # TLB miss in normal mode


# KSEG address mappings
def kseg0_to_phys(addr: int) -> int:
    """Convert KSEG0 (cached) address to physical."""
    if 0x80000000 <= addr < 0xa0000000:
        return addr - 0x80000000
    return addr


def kseg1_to_phys(addr: int) -> int:
    """Convert KSEG1 (uncached) address to physical."""
    if 0xa0000000 <= addr < 0xc0000000:
        return addr - 0xa0000000
    return addr


def phys_to_kseg0(addr: int) -> int:
    """Convert physical address to KSEG0 (cached)."""
    if addr < 0x20000000:
        return addr + 0x80000000
    return addr


def phys_to_kseg1(addr: int) -> int:
    """Convert physical address to KSEG1 (uncached)."""
    if addr < 0x20000000:
        return addr + 0xa0000000
    return addr


def prom_offset_to_addr(offset: int, code_offset: int = 0,
                        code_base: int = PROM_BASE) -> int:
    """Convert a PROM FILE offset to its address.

    Plain PROM: ``code_offset == 0`` and ``code_base == PROM_BASE``, so this is
    the classic ``PROM_BASE + offset``. SN0/SN1 container: the MIPS image starts
    at ``code_offset`` and is based at ``code_base`` (both from the container
    header, i.e. ``PromCodeImage.code_offset``/``.code_base``), so a raw file
    offset must be rebased: ``code_base + (offset - code_offset)``.

    Carrying the classic form across a container lands every address off by
    ``code_offset`` — 0x1000 for ``ip35prom.img`` (code offset 0x1000 at header
    field 0x98). Callers that have a ``PromCodeImage`` (from
    ``load_prom_code``/``extract_prom_code``) MUST pass its ``code_offset`` and
    ``code_base`` rather than assume zero.
    """
    return code_base + (offset - code_offset)


def addr_to_prom_offset(addr: int, code_offset: int = 0,
                        code_base: Optional[int] = None,
                        code_size: int = 0) -> Optional[int]:
    """Convert a PROM address to its FILE offset (container-aware).

    ``code_offset``/``code_base``/``code_size`` come from the container header
    (``PromCodeImage``). When ``code_base`` is given, the address is mapped inside
    that code segment first; otherwise — and for a plain PROM — the classic
    KSEG1/KSEG0 rule is used.

    Address-form note: ``PromCodeImage.code_base`` is the **KSEG1** (0xbfc00000)
    form (``prom_code_base`` = phys + 0xa0000000). The same bytes are reachable at
    the K2 / "compat" form ``0xC0000000_xxxxxxxx`` (low 32 bits = phys + 0x1fc00000),
    which differs from ``code_base`` by 0xA0000000. Both forms are accepted here.
    """
    if code_base is not None and code_size:
        lo_base = code_base
        hi_base = code_base + code_size
        for cand in (addr, addr & 0xFFFFFFFF):
            if lo_base <= cand < hi_base:
                return code_offset + (cand - code_base)
        # K2/compat form: its 32-bit base is code_base - 0xA0000000
        k2_base = lo_base - 0xA0000000
        for cand in (addr, addr & 0xFFFFFFFF):
            if k2_base <= cand < k2_base + code_size:
                return code_offset + (cand - k2_base)
    # Classic KSEG1
    if 0xbfc00000 <= addr < 0xc0000000:
        return addr - 0xbfc00000
    # Classic KSEG0
    if 0x9fc00000 <= addr < 0xa0000000:
        return addr - 0x9fc00000
    return None


@dataclass
class PlatformInfo:
    """Information about an SGI platform."""
    name: str
    ip_number: str
    typical_sizes: Tuple[int, ...]  # Expected PROM sizes in bytes
    cpu_arch: str  # "mips1", "mips2", "mips3", "mips4", "mips64"
    endian: str  # "big", "little"
    interleave: int  # Byte interleave for multi-chip PROMs
    has_mc: bool  # Has Memory Controller
    has_hpc: int  # HPC version (0=none, 1=HPC1, 3=HPC3)
    has_ioc: int  # IOC version (0=none, 2=IOC2)
    description: str
    # IP30 Octane specific
    has_heart: bool = False  # Has Heart ASIC (IP30)
    has_xbow: bool = False   # Has Xbow crossbar (IP30)
    # IP32 O2 specific
    has_crime: bool = False  # Has CRIME ASIC (IP32)


# Platform definitions
PLATFORMS = {
    "ip4": PlatformInfo(
        name="Professional IRIS 4D/50",
        ip_number="IP4",
        typical_sizes=(262144,),  # 256KB
        cpu_arch="mips1",
        endian="big",
        interleave=1,
        has_mc=False,
        has_hpc=0,
        has_ioc=0,
        description="Early MIPS workstation"
    ),
    "ip6": PlatformInfo(
        name="4D/20",
        ip_number="IP6",
        typical_sizes=(524288,),  # 512KB
        cpu_arch="mips1",
        endian="big",
        interleave=1,
        has_mc=False,
        has_hpc=0,
        has_ioc=0,
        description="Personal IRIS workstation"
    ),
    "ip12": PlatformInfo(
        name="Indigo R3000 / 4D/35",
        ip_number="IP12",
        typical_sizes=(262144, 524288),  # 256KB, 512KB
        cpu_arch="mips1",
        endian="big",
        interleave=1,
        has_mc=False,
        has_hpc=1,
        has_ioc=0,
        description="Indigo with R3000"
    ),
    "ip15": PlatformInfo(
        name="4D/4x0",
        ip_number="IP15",
        typical_sizes=(131072,),  # 128KB
        cpu_arch="mips2",
        endian="big",
        interleave=1,
        has_mc=False,
        has_hpc=0,
        has_ioc=0,
        description="Power Series"
    ),
    "ip17": PlatformInfo(
        name="Crimson",
        ip_number="IP17",
        typical_sizes=(524288,),  # 512KB
        cpu_arch="mips3",
        endian="big",
        interleave=1,
        has_mc=False,
        has_hpc=0,
        has_ioc=0,
        description="Crimson deskside"
    ),
    "ip20": PlatformInfo(
        name="Indigo R4000",
        ip_number="IP20",
        typical_sizes=(524288,),  # 512KB
        cpu_arch="mips3",
        endian="big",
        interleave=1,
        has_mc=True,
        has_hpc=1,
        has_ioc=0,
        description="Indigo with R4000"
    ),
    "ip22": PlatformInfo(
        name="Indigo2",
        ip_number="IP22",
        typical_sizes=(524288,),  # 512KB
        cpu_arch="mips3",
        endian="big",
        interleave=1,
        has_mc=True,
        has_hpc=3,
        has_ioc=2,
        description="Indigo2 (Full House)"
    ),
    "ip24": PlatformInfo(
        name="Indy",
        ip_number="IP24",
        typical_sizes=(524288,),  # 512KB
        cpu_arch="mips3",
        endian="big",
        interleave=1,
        has_mc=True,
        has_hpc=3,
        has_ioc=2,
        description="Indy (Guinness)"
    ),
    "ip26": PlatformInfo(
        name="Indigo2 Power",
        ip_number="IP26",
        typical_sizes=(524288,),  # 512KB
        cpu_arch="mips64",  # R8000 uses 64-bit instructions
        endian="big",
        interleave=1,
        has_mc=True,
        has_hpc=3,
        has_ioc=2,
        description="Indigo2 with R8000 (MIPS64)"
    ),
    "ip19": PlatformInfo(
        name="Onyx (R4400, Everest IP19)",
        ip_number="IP19",
        # The built PROM's ELF LOAD segment (the CPU PROM itself): "j entry" at
        # 0x000, vectors, then entry at 0x3c0; 96720 B (0x179d0).
        typical_sizes=(96720,),
        cpu_arch="mips3",  # R4400 (MIPS III)
        endian="big",
        interleave=1,
        has_mc=True,
        has_hpc=0,      # Everest uses EPC/IO4, not HPC1/HPC3
        has_ioc=0,      # no IOC2
        description="Onyx R4400 / Everest IP19 (Everest)"
    ),
    "ip21": PlatformInfo(
        name="POWER Onyx (R8000, Everest IP21)",
        ip_number="IP21",
        # The built PROM's ELF LOAD segment: linked at 0x800000041fc00000
        # (K1), the loader reads it at 0xbfc00000; 167665 B (0x28ef1).
        typical_sizes=(167665,),
        cpu_arch="mips64",  # R8000 (TFP, MIPS IV 64-bit)
        endian="big",
        interleave=1,
        has_mc=True,
        has_hpc=0,      # Everest uses EPC/IO4, not HPC1/HPC3
        has_ioc=0,      # no IOC2
        description="POWER Onyx R8000 (Everest IP21)"
    ),
    "ip25": PlatformInfo(
        name="POWER Challenge XL / Onyx (R10000, Everest IP25)",
        ip_number="IP25",
        # V6/ip25prom-1MB-4-2-1_9.hex decodes to 0x1f200 B (127488 B), the ELF
        # LOAD segment of the same build; a 32-bit word swap yields the
        # big-endian PROM image (j entry at 0x0, mfc0 k0,sr at 0x440).
        typical_sizes=(127488,),
        cpu_arch="mips64",  # R10000 (MIPS IV)
        endian="big",
        interleave=1,
        has_mc=True,
        has_hpc=0,      # Everest uses EPC/IO4, not HPC1/HPC3
        has_ioc=0,      # no IOC2
        description="POWER Challenge XL / Onyx R10000 (Everest IP25)"
    ),
    "ip27": PlatformInfo(
        name="Origin 200/2000 (Onyx2)",
        ip_number="IP27",
        # SN0 container file sizes measured in the corpus (raw flash differs);
        # ip27prom.img and its possible duplicate.
        typical_sizes=(912760, 895760),
        cpu_arch="mips64",  # R10000 (MIPS IV)
        endian="big",
        interleave=1,
        has_mc=False,   # Hub ASIC integrates memory; no IP22-class MC
        has_hpc=0,      # Hub/IOC3/Bridge, not HPC1/HPC3
        has_ioc=0,      # IOC3, not IOC2
        description="Origin 200/2000 Onyx2 (Hub/Xbow/Bridge, SN0 container)"
    ),
    "ip28": PlatformInfo(
        name="Indigo2 Impact",
        ip_number="IP28",
        typical_sizes=(524288,),  # 512KB
        cpu_arch="mips64",  # R10000 uses 64-bit instructions
        endian="big",
        interleave=1,
        has_mc=True,
        has_hpc=3,
        has_ioc=2,
        description="Indigo2 with R10000 (MIPS64)"
    ),
    "ip30": PlatformInfo(
        name="Octane",
        ip_number="IP30",
        typical_sizes=(1048576,),  # 1MB
        cpu_arch="mips64",  # R10000/R12000 uses 64-bit instructions
        endian="big",
        interleave=1,
        has_mc=False,  # Uses HEART instead
        has_hpc=0,
        has_ioc=0,
        description="Octane workstation (Heart/Xbow architecture)",
        has_heart=True,
        has_xbow=True,
    ),
    "ip32": PlatformInfo(
        name="O2",
        ip_number="IP32",
        typical_sizes=(524288,),  # 512KB
        cpu_arch="mips64",  # R5000/R10000/R12000 uses 64-bit instructions
        endian="big",
        interleave=1,
        has_mc=False,  # Uses CRIME instead
        has_hpc=0,
        has_ioc=0,
        description="O2 workstation (CRIME architecture)",
        has_crime=True,
    ),
    "ip35": PlatformInfo(
        name="Origin 3000/Onyx 3000 (Tezro)",
        ip_number="IP35",
        # SN1 container file size measured in the corpus (raw flash differs).
        typical_sizes=(1477560,),
        cpu_arch="mips64",  # R12000/R14000 (MIPS IV)
        endian="big",
        interleave=1,
        has_mc=False,   # Bedrock/Hub integrates memory; no IP22-class MC
        has_hpc=0,      # Hub/IOC3/Bridge, not HPC1/HPC3
        has_ioc=0,      # IOC3, not IOC2
        description="Origin 3000/Onyx 3000 Tezro (Bedrock, SN1 container)"
    ),
    # --- Project-defined paravirtual platforms (NOT mainstream SGI hardware IDs). ---
    # These are the project's own machines; the fields are sourced from the QEMU machine
    # defs, not a guessed SGI registry row:
    #   * ip54: the pre-virtuix paravirtual machine (obsolete IP54-era; see sgi_octane.c).
    #   * virtuix: the IP55 paravirtual machine (hw/mips/sgi_virtuix.c: SGI_PROM_BASE
    #     0x1fc00000, SGI_PROM_SIZE 512 KiB, big-endian, R5000 = MIPS IV per the machine).
    # Both PROMs are plain mips-vector, 512 KiB, load at 0xbfc00000 (from the detector ledger).
    "ip54": PlatformInfo(
        name="IP54 (project paravirtual, pre-virtuix)",
        ip_number="IP54",
        typical_sizes=(524288,),  # 512KB, measured (PROM_library corpus)
        cpu_arch="mips4",          # project paravirtual machine (R5000-class)
        endian="big",
        interleave=1,
        has_mc=True,
        has_hpc=3,
        has_ioc=2,
        description="Project IP54 paravirtual platform (not an SGI hardware ID)"
    ),
    "virtuix": PlatformInfo(
        name="Virtuix (IP55, project paravirtual)",
        ip_number="IP55",
        typical_sizes=(524288,),  # 512KB = SGI_PROM_SIZE (sgi_virtuix.c)
        cpu_arch="mips4",          # R5000 (sgi_virtuix.c: R5000 = MIPS IV)
        endian="big",              # DEVICE_BIG_ENDIAN
        interleave=1,
        has_mc=True,
        has_hpc=3,
        has_ioc=2,
        description="Project Virtuix IP55 paravirtual platform (not an SGI hardware ID)"
    ),
    # The Everest family's IO4 board firmware (Onyx IP19, POWER Onyx IP21,
    # POWER Challenge/Challenge XL IP25; IP23 in the 1.0 loader's table).  One
    # IO4 flash image carries the segment loader plus the monitor built for each
    # of those boards, so `everest` is the FAMILY a single image belongs to and
    # not any one board's name -- see pyirix/prom/io4.py.  Keyed on the image's
    # bytes (JKSW/JFK4 container), never the filename.
    "everest": PlatformInfo(
        name="Everest IO4 family (IP19 Onyx, IP21 POWER Onyx, IP25 POWER Challenge)",
        ip_number="IO4",
        # The six library images (all JKSW/JFK4, 0.4-1.0 MB); the CPU PROMs
        # live inside the JKSW container as named segments.
        typical_sizes=(697410, 1029914, 1035936, 386488, 369752),
        cpu_arch="mips3",          # IO4 loader/monitors (segldr: -mips3)
        endian="big",
        interleave=1,
        has_mc=False,              # the IO4 board carries its own I/O chips
        has_hpc=0,
        has_ioc=0,
        description="Everest IO4 board PROMs (IP19/IP21/IP25 family; JKSW/JFK4)"
    ),
}


def detect_platform(filename: str, data: Optional[bytes] = None) -> Optional[str]:
    """
    Detect platform from the image's bytes, then from its filename.

    The bytes win when they name the platform themselves: an Everest IO4 board
    PROM (``JKSW`` with a valid ``seginfo_t`` table, or a ``JFK4`` monitor whose
    header checksum validates) is ``"everest"`` whatever the file is called --
    the library files are called ``io4prom*.bin`` (or carry the IP19 CPU-PROM
    string) while one image holds the monitors for IP19, IP21 and IP25 together
    (pyirix/prom/io4.py).  With no ``data``, or for every other image, the
    filename rules below apply unchanged.

    Examples:
        "Indy_ip24prom.070-9101-007.bin" -> "ip24"
        "4D20_ip6prom.BE.bin" -> "ip6"
        any IO4 JKSW/JFK4 image (data=...)  -> "everest"
    """
    if data is not None:
        from .io4 import io4_platform
        platform = io4_platform(data)
        if platform is not None:
            return platform

    filename_lower = filename.lower()

    # Project-defined paravirtual platforms (not SGI hardware IDs) -- explicit, documented
    # extension (see the PLATFORMS entries).  'ip54' also matches the ipNN regex below.
    if 'virtuix' in filename_lower:
        return 'virtuix'

    # Try to find ipXX pattern
    import re
    match = re.search(r'ip(\d+)', filename_lower)
    if match:
        ip_num = f"ip{match.group(1)}"
        if ip_num in PLATFORMS:
            return ip_num

    # Try system name matching
    if 'indy' in filename_lower:
        return 'ip24'
    elif 'indigo_2' in filename_lower or 'indigo2' in filename_lower:
        # Could be IP22, IP26, or IP28
        if 'ip26' in filename_lower:
            return 'ip26'
        elif 'ip28' in filename_lower:
            return 'ip28'
        return 'ip22'
    elif 'indigo' in filename_lower:
        if 'ip20' in filename_lower:
            return 'ip20'
        return 'ip12'
    elif 'o2' in filename_lower:
        return 'ip32'
    elif 'octane' in filename_lower:
        return 'ip30'
    elif 'crimson' in filename_lower:
        return 'ip17'
    elif '4d35' in filename_lower:
        return 'ip12'
    elif '4d20' in filename_lower:
        return 'ip6'
    elif '4d420' in filename_lower or '4d4x0' in filename_lower:
        return 'ip15'
    elif 'professional' in filename_lower and 'iris' in filename_lower:
        return 'ip4'
    # SN machines by system name (the ipNN token is absent in these names):
    # Tezro / Onyx 3000 / Origin 3000 are IP35 (SN1); Onyx2 / Origin 200/2000
    # are IP27 (SN0). 'origin200' matches both Origin 200 and Origin 2000.
    elif 'tezro' in filename_lower or 'onyx3000' in filename_lower \
            or 'origin3000' in filename_lower:
        return 'ip35'
    elif 'onyx2' in filename_lower or 'origin200' in filename_lower:
        return 'ip27'
    # 'POWER Onyx' is the R8000 Everest IP21 (the ipNN token above already
    # matches 'ip21'); 'onyx2'/'onyx3000' are caught above.
    elif 'poweronyx' in filename_lower or 'power_onyx' in filename_lower \
            or 'power onyx' in filename_lower:
        return 'ip21'
    # Everest IP25 (POWER Challenge XL, Onyx R10000): the ipNN token above
    # already matches 'ip25'; these are the system names without it. 'onyx2'
    # and 'onyx3000' are caught above, so a bare 'onyx' is the R10000 Onyx.
    elif 'powerchallenge' in filename_lower \
            or 'power_challenge' in filename_lower \
            or 'everest' in filename_lower or 'onyx' in filename_lower:
        return 'ip25'

    return None


def get_cpu_mode(platform_id: str) -> str:
    """Get Capstone CPU mode for a platform."""
    if platform_id not in PLATFORMS:
        return "mips3"

    platform = PLATFORMS[platform_id]
    return platform.cpu_arch


def is_mips64_platform(platform_id: str) -> bool:
    """Check if a platform uses MIPS64 instructions."""
    if platform_id not in PLATFORMS:
        return False
    return PLATFORMS[platform_id].cpu_arch == "mips64"


def is_heart_xbow_platform(platform_id: str) -> bool:
    """Check if a platform uses Heart/Xbow architecture (IP30)."""
    if platform_id not in PLATFORMS:
        return False
    platform = PLATFORMS[platform_id]
    return getattr(platform, 'has_heart', False) and getattr(platform, 'has_xbow', False)
