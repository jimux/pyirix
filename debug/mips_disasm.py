# SGI PROM Comparative Analysis - MIPS Disassembler
"""
MIPS disassembly with hardware annotations using Capstone.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
import re
import struct
import sys

try:
    from capstone import Cs, CS_ARCH_MIPS, CS_MODE_MIPS32, CS_MODE_MIPS64, CS_MODE_BIG_ENDIAN
    CAPSTONE_AVAILABLE = True
except ImportError:
    CAPSTONE_AVAILABLE = False

from pyirix.prom.config import PROM_BASE, prom_offset_to_addr, addr_to_prom_offset
from pyirix.prom.hardware_defs import (
    EVEREST_PLATFORMS, annotate_address, format_annotation, get_lui_annotation,
)
from pyirix.prom.prom_loader import (
    load_prom, get_prom_metadata, normalize_data, load_prom_code,
)


@dataclass
class DisasmLine:
    """A single disassembled instruction."""
    address: int
    offset: int
    bytes_hex: str
    mnemonic: str
    op_str: str
    annotation: str = ""
    is_branch: bool = False
    branch_target: Optional[int] = None


@dataclass
class LuiTracker:
    """Tracks LUI instructions for address reconstruction.

    ``shifted`` counts ``dsll r,r,0x10`` steps so the SN0/SN1 IO/HSPEC-space
    form is reconstructed: ``lui L; dsll16; ori O; dsll16`` builds the 64-bit
    address ``(L<<48)|(O<<16)`` (IO_BASE/HSPEC_BASE et al.), not a 32-bit one.
    """
    register: str
    value: int
    address: int
    shifted: int = 0
    lo: int = 0
    space: Optional[int] = None
    low: int = 0        # what ori/addiu added to value << 16

    @property
    def number(self) -> int:
        return (self.value << 16) + self.low


# Platforms whose code is followed in 64 bits. The Octane (ip30) needs it too;
# its listings are left as they are for now.
_PLATFORMS_64 = EVEREST_PLATFORMS + ("ip27", "ip35")

_SPACES = {0x90: "HSPEC", 0x92: "IO", 0x94: "MSPEC", 0x96: "UNCAC"}    # SN0, SN1

_MASK64 = 0xffffffffffffffff

_CONSTANT_STEPS = {
    "ori": lambda value, imm: value | (imm & 0xffff),
    "addiu": lambda value, imm: value + imm,
    "daddiu": lambda value, imm: value + imm,
    "dsll": lambda value, imm: value << imm,
    "dsll32": lambda value, imm: value << imm + 32,
}


def _short(addr: int) -> int:
    """Drop the sign extension of a 32-bit address"""
    addr &= _MASK64
    return addr & 0xffffffff if addr >> 31 == 0x1ffffffff else addr


class MipsDisassembler:
    """MIPS disassembler with SGI hardware annotations."""

    def __init__(self, mode: str = "mips3", code_offset: int = 0,
                 code_base: Optional[int] = None, code_size: int = 0,
                 platform: Optional[str] = None):
        if not CAPSTONE_AVAILABLE:
            raise RuntimeError("Capstone library not available. Install with: pip install capstone")

        # Select mode based on CPU architecture
        if mode in ("mips1", "mips2"):
            cs_mode = CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN
        else:
            cs_mode = CS_MODE_MIPS64 | CS_MODE_BIG_ENDIAN

        self.cs = Cs(CS_ARCH_MIPS, cs_mode)
        self.cs.detail = True

        # Track LUI instructions for address reconstruction
        self.lui_values: Dict[str, LuiTracker] = {}

        # Container code image (SN0/SN1), if any: a decoded JAL target is a
        # VMA, and turning it back into a FILE offset needs the segment's
        # origin. For a plain PROM these stay (0, None, 0) and the classic
        # `addr - PROM_BASE` rule is used unchanged.
        self.code_offset = code_offset
        self.code_base = code_base
        self.code_size = code_size
        # Platform id (e.g. "ip35") selects the platform-specific hardware
        # annotation map; None keeps the shared/legacy map (unchanged).
        self.platform = platform
        # The 64-bit value of each register, where it is known (_annotate_64)
        self.values: Dict[str, int] = {}

    def disassemble(
        self,
        data: bytes,
        base_address: int = PROM_BASE,
        max_instructions: int = 0,
        annotate: bool = True
    ) -> List[DisasmLine]:
        """
        Disassemble MIPS binary data.

        Gap-tolerant: capstone's linear sweep stops at the first word it cannot
        decode, so a plain `cs.disasm` over a whole image silently truncates at
        the first embedded data blob. When that happens this skips the
        undecodable word as a `.word 0x........` line and resumes, so a scan
        covers the whole input instead of returning a false negative.

        Args:
            data: Binary data to disassemble
            base_address: Base address for disassembly
            max_instructions: Maximum instructions (0 = all)
            annotate: Add hardware annotations

        Returns:
            List of DisasmLine objects
        """
        lines = []
        count = 0
        i = 0
        n = len(data)

        while i < n:
            if max_instructions > 0 and count >= max_instructions:
                break

            decoded_any = False
            for insn in self.cs.disasm(data[i:], base_address + i):
                decoded_any = True

                offset = insn.address - base_address
                bytes_hex = insn.bytes.hex()
                mnemonic = insn.mnemonic
                op_str = insn.op_str

                annotation = ""
                is_branch = False
                branch_target = None

                if annotate:
                    annotation = self._annotate_instruction(insn)

                # Detect branch/jump instructions
                if mnemonic in ('b', 'beq', 'bne', 'bgtz', 'blez', 'bltz', 'bgez',
                               'j', 'jal', 'jr', 'jalr', 'beql', 'bnel'):
                    is_branch = True
                    branch_target = self._extract_branch_target(insn)

                lines.append(DisasmLine(
                    address=insn.address,
                    offset=offset,
                    bytes_hex=bytes_hex,
                    mnemonic=mnemonic,
                    op_str=op_str,
                    annotation=annotation,
                    is_branch=is_branch,
                    branch_target=branch_target
                ))

                count += 1
                i = insn.address - base_address + (insn.size or 4)
                if max_instructions > 0 and count >= max_instructions:
                    break

            if max_instructions > 0 and count >= max_instructions:
                break

            if not decoded_any:
                # Undecodable word (embedded data): emit it verbatim and move on
                # rather than stopping the whole scan here.
                word_bytes = data[i:i + 4]
                word = int.from_bytes(word_bytes.ljust(4, b'\x00'), 'big')
                lines.append(DisasmLine(
                    address=base_address + i,
                    offset=i,
                    bytes_hex=word_bytes.hex(),
                    mnemonic='.word',
                    op_str=f'0x{word:08x}',
                ))
                count += 1
                i += 4

        return lines

    def _annotate_64(self, insn) -> str:
        """Follow the constants that code builds in registers, in 64 bits.

        IP21 builds 0x9000000418000408 with lui, ori, dsll, ori, dsll, ori,
        others with daddiu or dsll32; the tracker used for the other platforms
        has no bits 32 to 47 and does not see the last step.
        """
        mnemonic = insn.mnemonic
        ops = [op.strip() for op in insn.op_str.split(",")]

        memory = re.fullmatch(r'(-?\w+)?\s*\((\$\w+)\)', ops[-1])
        annotation = ""
        if memory:
            base = self.values.get(memory[2])
            if base is not None:
                annotation = "; " + " ".join(
                    self._address_and_name(base + int(memory[1] or "0", 0))).rstrip()

        value = None
        if mnemonic == "lui":
            imm = int(ops[1], 0)
            value = (imm ^ 0x8000) - 0x8000 << 16
            name = get_lui_annotation(imm, self.platform)
            annotation = f"; {name}" if name else ""
        elif len(ops) == 3 and mnemonic in _CONSTANT_STEPS:
            source = self._value(ops[1])
            if source is not None:
                value = _CONSTANT_STEPS[mnemonic](source, int(ops[2], 0))
                address, name = self._address_and_name(value)
                if name:
                    annotation = f"; = {address} {name}"

        if value is not None:
            self.values[ops[0]] = value & _MASK64
        elif mnemonic in ("addu", "daddu") and ops[:2] == ["$at", "$at"]:
            pass    # the assembler adds an index: name the table's address
        elif not (memory and mnemonic.startswith("s")
                  or mnemonic[0] in "bj" or mnemonic.startswith(("mt", "dmt"))):
            self.values.pop(ops[0], None)
        return annotation

    def _address_and_name(self, addr: int) -> Tuple[str, str]:
        addr = _short(addr)
        name = format_annotation(addr, self.platform)
        space = _SPACES.get(addr >> 56)
        if self.platform in EVEREST_PLATFORMS or space is None:
            return f"0x{addr:08x}", name
        phys = addr & 0x00ffffffffffffff
        return f"{space} 0x{phys:x}", name or format_annotation(phys, self.platform)

    def _value(self, register: str) -> Optional[int]:
        return 0 if register == "$zero" else self.values.get(register)

    def _annotate_instruction(self, insn) -> str:
        """Generate annotation for an instruction."""
        mnemonic = insn.mnemonic
        op_str = insn.op_str

        if self.platform in _PLATFORMS_64 and mnemonic != "jal":
            return self._annotate_64(insn)

        # Track LUI for address reconstruction
        if mnemonic == "lui":
            parts = op_str.split(",")
            if len(parts) == 2:
                reg = parts[0].strip()
                try:
                    imm = int(parts[1].strip(), 0)
                    self.lui_values[reg] = LuiTracker(reg, imm, insn.address)

                    # Check if this is a known base address
                    lui_ann = get_lui_annotation(imm, self.platform)
                    if lui_ann:
                        return f"; {lui_ann}"
                except ValueError:
                    pass

        # SN0/SN1 IO-space form: lui L ; dsll r,r,0x10 ; ori r,r,O ; dsll r,r,0x10
        # -> r = (L<<48)|(O<<16). Track the dsll steps on the LUI tracker so a
        # following load/store can reconstruct the 64-bit SPACE|phys address
        # (IO_BASE/HSPEC_BASE/...), which a 32-bit reconstruction cannot reach.
        if mnemonic == "dsll":
            p = op_str.replace(",", " ").split()
            if len(p) >= 3 and p[0] == p[1] and p[2] in ("0x10", "16"):
                tr = self.lui_values.get(p[0])
                if tr is not None:
                    tr.shifted += 1
                    if tr.shifted >= 2:
                        tr.space = (tr.value << 48) | (tr.lo << 16)

        # Check load/store with register offset for hardware access
        if mnemonic in ('lw', 'sw', 'lh', 'sh', 'lb', 'sb', 'ld', 'sd', 'lwu', 'lhu', 'lbu'):
            # Parse "rt, offset(rs)" format
            match = re.match(r'(\$\w+),\s*(-?\w+)?\s*\((\$\w+)\)', op_str)
            if match:
                rt, offset_str, rs = match.groups()
                try:
                    offset = int(offset_str, 0) if offset_str else 0

                    # SN0/SN1 IO-space form (64-bit): base built by
                    # lui;dsll16;ori;dsll16 -> (L<<48)|(O<<16) = SPACE|phys.
                    if rs in self.lui_values and self.lui_values[rs].space is not None:
                        addr = self.lui_values[rs].space + offset
                        space = (addr >> 56) & 0xFF
                        phys = addr & 0x00FFFFFFFFFFFFFF
                        sname = {0x90: "HSPEC", 0x92: "IO", 0x94: "MSPEC",
                                 0x96: "UNCAC"}.get(space)
                        ann = (format_annotation(addr, self.platform)
                               or format_annotation(phys, self.platform))
                        head = f"{sname} 0x{phys:x}" if sname else f"0x{addr:x}"
                        return f"; {head} {ann}".rstrip() if ann else f"; {head}"

                    # Check if we have a LUI value for this register
                    if rs in self.lui_values:
                        lui = self.lui_values[rs]
                        full_addr = lui.number + offset
                        if full_addr < 0:
                            full_addr += 0x100000000  # Handle sign extension

                        annotation = format_annotation(full_addr, self.platform)
                        if annotation:
                            return f"; 0x{full_addr:08x} {annotation}"
                        else:
                            return f"; 0x{full_addr:08x}"
                except ValueError:
                    pass

        # Annotate ORI/ADDIU that complete address formation
        if mnemonic in ('ori', 'addiu'):
            parts = op_str.replace(",", " ").split()
            if len(parts) >= 3:
                rt = parts[0]
                rs = parts[1]
                try:
                    imm = int(parts[2], 0)

                    # Part of an IO-space build (lui;dsll16;ori;dsll16): capture
                    # the low word; the following dsll completes (L<<48)|(O<<16).
                    if rs in self.lui_values and self.lui_values[rs].shifted == 1:
                        self.lui_values[rs].lo = imm & 0xFFFF

                    if rs in self.lui_values:
                        lui = self.lui_values[rs]
                        if mnemonic == "ori":
                            full_addr = lui.number | (imm & 0xffff)
                        else:  # addiu
                            full_addr = lui.number + imm
                            if full_addr < 0:
                                full_addr += 0x100000000

                        # What follows uses the result, also in the same register
                        if not lui.shifted:
                            self.lui_values[rt] = LuiTracker(
                                rt, full_addr >> 16, insn.address,
                                low=full_addr & 0xffff)

                        annotation = format_annotation(full_addr, self.platform)
                        if annotation:
                            return f"; = 0x{full_addr:08x} {annotation}"
                except ValueError:
                    pass

        # Annotate JAL targets
        if mnemonic == "jal":
            try:
                target = int(op_str, 0)
                # Pass the container image so the offset is a FILE offset, not
                # a slice-relative one (they differ by code_offset for SN0/SN1).
                prom_offset = addr_to_prom_offset(
                    target, self.code_offset, self.code_base, self.code_size)
                if prom_offset is not None:
                    return f"; PROM+0x{prom_offset:x}"
            except ValueError:
                pass

        return ""

    def _extract_branch_target(self, insn) -> Optional[int]:
        """Extract branch/jump target address."""
        mnemonic = insn.mnemonic

        if mnemonic in ('jr', 'jalr'):
            return None  # Register-based, can't determine statically

        try:
            # For J/JAL, target is absolute (shifted)
            if mnemonic in ('j', 'jal'):
                return int(insn.op_str, 0)

            # For branches, target is PC-relative
            # Capstone gives us the resolved address
            parts = insn.op_str.split(",")
            if len(parts) >= 2:
                return int(parts[-1].strip(), 0)
        except ValueError:
            pass

        return None

    def reset_lui_tracking(self):
        """Reset LUI tracking state."""
        self.lui_values.clear()


def disassemble_prom(
    filename: str,
    offset: int = 0,
    length: int = 0,
    max_instructions: int = 100,
    annotate: bool = True
) -> List[DisasmLine]:
    """
    Disassemble a PROM file.

    Args:
        filename: PROM filename
        offset: Start offset within the CODE IMAGE (the MIPS segment). For a
            plain PROM this equals the raw file offset; for an SN0/SN1
            container the code segment starts at ``code.file_offset`` (0x1000
            for ip35prom.img), so the raw file offset is
            ``offset + code.file_offset`` — pass the code-image offset, not the
            file offset.
        length: Number of bytes to disassemble (0 = to end or max_instructions)
        max_instructions: Maximum instructions to disassemble
        annotate: Add hardware annotations

    Returns:
        List of DisasmLine objects
    """
    meta = get_prom_metadata(filename)
    if not meta:
        return []

    # SN containers hide the MIPS image behind a header; load_prom_code slices
    # it out and reports the (KSEG1) base it must be disassembled at.
    try:
        code = load_prom_code(filename)
    except ValueError as exc:
        print(f"disassemble_prom: {filename}: {exc}", file=sys.stderr)
        return []
    if code is None:
        return []

    if code.mapping_note:
        print(code.mapping_note, file=sys.stderr)

    data = code.data

    # Calculate range
    start = offset
    if length > 0:
        end = min(start + length, len(data))
    else:
        end = len(data)

    # Slice data
    data_slice = data[start:end]
    base_addr = code.load_address + start

    # Get platform-appropriate mode
    mode = "mips3"  # Default
    if meta.platform:
        from pyirix.prom.config import get_cpu_mode
        mode = get_cpu_mode(meta.platform)

    disasm = MipsDisassembler(
        mode,
        code_offset=code.file_offset,
        code_base=code.load_address,
        code_size=code.code_size,
        platform=meta.platform,
    )
    lines = disasm.disassemble(data_slice, base_addr, max_instructions, annotate)

    # Coverage guard (permanent): a linear sweep that stops early returns a
    # silent false negative. The gap-tolerant walk above should always cover the
    # whole slice; if a future change reintroduces truncation, say so.
    requested = len(data_slice)
    covered = disassembly_coverage(lines)
    if max_instructions == 0 and covered < requested:
        print(f"disassemble_prom: {filename}: disassembly truncated at "
              f"0x{base_addr + covered:08x} ({covered}/{requested} bytes)",
              file=sys.stderr)

    return lines


def disassembly_coverage(lines: List[DisasmLine]) -> int:
    """Bytes of input consumed by a disassembly listing (sum of line sizes)."""
    return sum(len(line.bytes_hex) // 2 for line in lines)


def format_disassembly(lines: List[DisasmLine], show_bytes: bool = True) -> str:
    """
    Format disassembly output.

    Args:
        lines: Disassembly lines
        show_bytes: Include hex bytes in output

    Returns:
        Formatted string
    """
    result = []

    for line in lines:
        if show_bytes:
            text = f"{line.address:08x}  {line.bytes_hex:8s}  {line.mnemonic:8s} {line.op_str}"
        else:
            text = f"{line.address:08x}  {line.mnemonic:8s} {line.op_str}"

        if line.annotation:
            text = f"{text:50s} {line.annotation}"

        result.append(text)

    return "\n".join(result)


def find_function_prologues(data: bytes, base_address: int = PROM_BASE) -> List[Tuple[int, int]]:
    """
    Find function prologues in MIPS code.

    Looks for: addiu $sp, $sp, -N (where N > 0)

    Args:
        data: Binary data to search
        base_address: Base address

    Returns:
        List of (address, stack_frame_size) tuples
    """
    prologues = []

    # MIPS ADDIU $sp, $sp, -N encoding:
    # 0010 01ss ssst tttt iiii iiii iiii iiii
    # s = 29 (sp), t = 29 (sp), i = negative immediate
    # Opcode 0x09, rs=29, rt=29

    for i in range(0, len(data) - 3, 4):
        word = struct.unpack(">I", data[i:i + 4])[0]

        opcode = (word >> 26) & 0x3f
        rs = (word >> 21) & 0x1f
        rt = (word >> 16) & 0x1f
        imm = word & 0xffff

        # Check for ADDIU $sp, $sp, negative
        if opcode == 0x09 and rs == 29 and rt == 29:
            # Sign extend immediate
            if imm & 0x8000:
                imm_signed = imm - 0x10000
                if imm_signed < 0:
                    stack_size = -imm_signed
                    addr = base_address + i
                    prologues.append((addr, stack_size))

    return prologues


def find_function_at(data: bytes, address: int, base_address: int = PROM_BASE) -> Optional[Tuple[int, int]]:
    """
    Find function boundaries containing an address.

    Args:
        data: Binary data
        address: Address to find function for
        base_address: Base address

    Returns:
        (start_address, end_address) or None
    """
    prologues = find_function_prologues(data, base_address)

    # Sort prologues by address
    prologues.sort()

    # Find prologue before target address
    func_start = None
    for addr, _ in prologues:
        if addr <= address:
            func_start = addr
        else:
            break

    if func_start is None:
        return None

    # Find next prologue or end of data
    func_end = base_address + len(data)
    for addr, _ in prologues:
        if addr > func_start:
            func_end = addr
            break

    return (func_start, func_end)
