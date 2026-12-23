# SGI PROM Comparative Analysis - Hardware Register Definitions
"""
Register definitions ported from MAME and NetBSD sources.
Provides hardware annotations for memory-mapped I/O addresses.
"""

from dataclasses import dataclass
from typing import Optional, List, Dict, Tuple


@dataclass
class RegisterDef:
    """Definition of a hardware register."""
    name: str
    offset: int
    size: int  # in bytes (1, 2, 4, 8)
    access: str  # "R", "W", "RW"
    description: str


@dataclass
class DeviceDef:
    """Definition of a hardware device.

    ``platform`` tags a device that exists only on one SGI platform (e.g. the
    IP35 Bedrock/HSPEC blocks); ``None`` means it is shared/legacy and is
    annotated for any platform. This lets the decoder annotate an IP35 PROM with
    the IP35 map instead of the IP22/IP24 default.
    """
    name: str
    base_address: int
    size: int
    registers: List[RegisterDef]
    description: str
    platform: Optional[str] = None


# Memory Controller (MC) registers from mc.cpp
# Base: 0xbfa00000 (KSEG1) / 0x1fa00000 (physical)
MC_REGISTERS = [
    RegisterDef("CPU_CTRL0", 0x0000, 4, "RW", "CPU Control Register 0"),
    RegisterDef("CPU_CTRL1", 0x0008, 4, "RW", "CPU Control Register 1"),
    RegisterDef("WATCHDOG", 0x0010, 4, "RW", "Watchdog Timer"),
    RegisterDef("SYSID", 0x0018, 4, "R", "System ID (rev C=0x03, EISA bit 4)"),
    RegisterDef("RPSS_DIV", 0x0028, 4, "RW", "RPSS Divider"),
    RegisterDef("EEPROM", 0x0030, 4, "RW", "R4000 EEPROM Control (CS:1, CLK:2, DO:3, DI:4)"),
    RegisterDef("REFCNT_PRELOAD", 0x0040, 4, "RW", "Refresh Count Preload"),
    RegisterDef("REFCNT", 0x0048, 4, "R", "Refresh Count"),
    RegisterDef("GIO64_ARB", 0x0080, 4, "RW", "GIO64 Arbitration Parameters"),
    RegisterDef("CPU_TIME", 0x0088, 4, "RW", "Arbiter CPU Time"),
    RegisterDef("BURST_TIME", 0x0098, 4, "RW", "Arbiter Long Burst Time"),
    RegisterDef("MEMCFG0", 0x00c0, 4, "RW", "Memory Configuration 0 (Banks A/B)"),
    RegisterDef("MEMCFG1", 0x00c8, 4, "RW", "Memory Configuration 1 (Banks C/D)"),
    RegisterDef("CPU_MEMACC", 0x00d0, 4, "RW", "CPU Memory Access Config"),
    RegisterDef("GIO_MEMACC", 0x00d8, 4, "RW", "GIO Memory Access Config"),
    RegisterDef("CPU_ERR_ADDR", 0x00e0, 4, "R", "CPU Error Address"),
    RegisterDef("CPU_ERR_STAT", 0x00e8, 4, "RW", "CPU Error Status (write clears)"),
    RegisterDef("GIO_ERR_ADDR", 0x00f0, 4, "R", "GIO Error Address"),
    RegisterDef("GIO_ERR_STAT", 0x00f8, 4, "RW", "GIO Error Status (write clears)"),
    RegisterDef("SYS_SEMAPHORE", 0x0100, 4, "RW", "System Semaphore"),
    RegisterDef("GIO_LOCK", 0x0108, 4, "RW", "GIO Lock"),
    RegisterDef("EISA_LOCK", 0x0110, 4, "RW", "EISA Lock"),
    RegisterDef("GIO64_XLATE_MASK", 0x0150, 4, "RW", "GIO64 Translation Address Mask"),
    RegisterDef("GIO64_XLATE_SUBST", 0x0158, 4, "RW", "GIO64 Translation Substitution Bits"),
    RegisterDef("DMA_INT_CAUSE", 0x0160, 4, "RW", "DMA Interrupt Cause"),
    RegisterDef("DMA_CONTROL", 0x0168, 4, "RW", "DMA Control"),
    RegisterDef("DMA_TLB0_HI", 0x0180, 4, "RW", "DMA TLB Entry 0 High"),
    RegisterDef("DMA_TLB0_LO", 0x0188, 4, "RW", "DMA TLB Entry 0 Low"),
    RegisterDef("DMA_TLB1_HI", 0x0190, 4, "RW", "DMA TLB Entry 1 High"),
    RegisterDef("DMA_TLB1_LO", 0x0198, 4, "RW", "DMA TLB Entry 1 Low"),
    RegisterDef("DMA_TLB2_HI", 0x01a0, 4, "RW", "DMA TLB Entry 2 High"),
    RegisterDef("DMA_TLB2_LO", 0x01a8, 4, "RW", "DMA TLB Entry 2 Low"),
    RegisterDef("DMA_TLB3_HI", 0x01b0, 4, "RW", "DMA TLB Entry 3 High"),
    RegisterDef("DMA_TLB3_LO", 0x01b8, 4, "RW", "DMA TLB Entry 3 Low"),
    RegisterDef("RPSS_COUNTER", 0x1000, 4, "R", "RPSS Counter (time base)"),
    RegisterDef("DMA_MEM_ADDR", 0x2000, 4, "RW", "DMA Memory Address"),
    RegisterDef("DMA_SIZE", 0x2010, 4, "RW", "DMA Line Count and Width"),
    RegisterDef("DMA_STRIDE", 0x2018, 4, "RW", "DMA Line Zoom and Stride"),
    RegisterDef("DMA_GIO_ADDR", 0x2020, 4, "RW", "DMA GIO64 Address"),
    RegisterDef("DMA_GIO_ADDR_START", 0x2028, 4, "RW", "DMA GIO64 Address + Start"),
    RegisterDef("DMA_MODE", 0x2030, 4, "RW", "DMA Mode"),
    RegisterDef("DMA_COUNT", 0x2038, 4, "RW", "DMA Zoom/Byte Count"),
    RegisterDef("DMA_START", 0x2040, 4, "W", "DMA Start"),
    RegisterDef("DMA_RUN", 0x2048, 4, "R", "DMA Run Status"),
]

# HPC3 registers from hpc3.cpp
# Base: 0xbfb80000 (KSEG1) / 0x1fb80000 (physical)
HPC3_REGISTERS = [
    # PBUS DMA channels 0-7 at 0x0000-0x10000, each 0x2000 apart
    RegisterDef("PBUS_DMA0_BP", 0x0000, 4, "R", "PBUS DMA Ch0 Buffer Pointer"),
    RegisterDef("PBUS_DMA0_DP", 0x0004, 4, "RW", "PBUS DMA Ch0 Descriptor Pointer"),
    RegisterDef("PBUS_DMA0_CTRL", 0x1000, 4, "RW", "PBUS DMA Ch0 Control"),

    # SCSI DMA at 0x10000
    RegisterDef("SCSI0_CBP", 0x10000, 4, "R", "SCSI0 Current Buffer Pointer"),
    RegisterDef("SCSI0_NBDP", 0x10004, 4, "RW", "SCSI0 Next Buffer Desc Pointer"),
    RegisterDef("SCSI0_BC", 0x11000, 4, "RW", "SCSI0 Buffer Count"),
    RegisterDef("SCSI0_CTRL", 0x11004, 4, "RW", "SCSI0 DMA Control"),
    RegisterDef("SCSI0_GIO_FIFO", 0x11008, 4, "R", "SCSI0 GIO FIFO Pointer"),
    RegisterDef("SCSI0_DEV_FIFO", 0x1100c, 4, "R", "SCSI0 Device FIFO Pointer"),
    RegisterDef("SCSI0_DMACFG", 0x11010, 4, "RW", "SCSI0 DMA Config"),
    RegisterDef("SCSI0_PIOCFG", 0x11014, 4, "RW", "SCSI0 PIO Config"),

    RegisterDef("SCSI1_CBP", 0x12000, 4, "R", "SCSI1 Current Buffer Pointer"),
    RegisterDef("SCSI1_NBDP", 0x12004, 4, "RW", "SCSI1 Next Buffer Desc Pointer"),
    RegisterDef("SCSI1_BC", 0x13000, 4, "RW", "SCSI1 Buffer Count"),
    RegisterDef("SCSI1_CTRL", 0x13004, 4, "RW", "SCSI1 DMA Control"),
    RegisterDef("SCSI1_DMACFG", 0x13010, 4, "RW", "SCSI1 DMA Config"),
    RegisterDef("SCSI1_PIOCFG", 0x13014, 4, "RW", "SCSI1 PIO Config"),

    # Ethernet at 0x14000
    RegisterDef("ENET_RX_CBP", 0x14000, 4, "RW", "Ethernet Rx Current Buffer Pointer"),
    RegisterDef("ENET_RX_NBDP", 0x14004, 4, "RW", "Ethernet Rx Next Buffer Desc Pointer"),
    RegisterDef("ENET_RX_BC", 0x15000, 4, "R", "Ethernet Rx Buffer Count"),
    RegisterDef("ENET_RX_CTRL", 0x15004, 4, "RW", "Ethernet Rx DMA Control"),
    RegisterDef("ENET_MISC", 0x15014, 4, "RW", "Ethernet Reset/Misc"),
    RegisterDef("ENET_DMACFG", 0x15018, 4, "RW", "Ethernet DMA Config"),
    RegisterDef("ENET_PIOCFG", 0x1501c, 4, "RW", "Ethernet PIO Config"),
    RegisterDef("ENET_TX_CBP", 0x16000, 4, "R", "Ethernet Tx Current Buffer Pointer"),
    RegisterDef("ENET_TX_NBDP", 0x16004, 4, "RW", "Ethernet Tx Next Buffer Desc Pointer"),
    RegisterDef("ENET_TX_BC", 0x17000, 4, "R", "Ethernet Tx Buffer Count"),
    RegisterDef("ENET_TX_CTRL", 0x17004, 4, "RW", "Ethernet Tx DMA Control"),

    # FIFOs
    RegisterDef("PBUS_FIFO", 0x20000, 0x300, "RW", "PBUS FIFO"),
    RegisterDef("SCSI0_FIFO", 0x28000, 0x300, "RW", "SCSI0 FIFO"),
    RegisterDef("SCSI1_FIFO", 0x2a000, 0x300, "RW", "SCSI1 FIFO"),
    RegisterDef("ENET_RX_FIFO", 0x2c000, 0x100, "RW", "Ethernet Rx FIFO"),
    RegisterDef("ENET_TX_FIFO", 0x2e000, 0x140, "RW", "Ethernet Tx FIFO"),

    # Misc registers
    RegisterDef("INTSTAT", 0x30000, 4, "R", "Interrupt Status"),
    RegisterDef("MISC", 0x30004, 4, "RW", "Miscellaneous"),
    RegisterDef("EEPROM", 0x30008, 4, "RW", "Serial EEPROM Control"),

    # SCSI registers (WD33C93B)
    RegisterDef("SCSI0_REGS", 0x40000, 0x8000, "RW", "SCSI0 Controller (WD33C93B)"),
    RegisterDef("SCSI1_REGS", 0x48000, 0x8000, "RW", "SCSI1 Controller (WD33C93B)"),

    # Ethernet chip (SEEQ 8003)
    RegisterDef("ENET_REGS", 0x54000, 0x500, "RW", "Ethernet Controller (SEEQ 8003)"),

    # PIO
    RegisterDef("PIO_DATA", 0x58000, 0x4000, "RW", "PIO Data Channels"),
    RegisterDef("DMA_CONFIG", 0x5c000, 0x1000, "RW", "DMA Configuration"),
    RegisterDef("PIO_CONFIG", 0x5d000, 0x1000, "RW", "PIO Configuration"),

    # BBRAM
    RegisterDef("BBRAM", 0x60000, 0x20000, "RW", "Battery-Backed RAM"),
]

# IOC2 registers from ioc2.cpp (INT3 for Indy/Indigo2)
# IP22: 0xbfbd9000, IP24: 0xbfbd9880
IOC2_REGISTERS = [
    RegisterDef("PI1_DATA", 0x00, 1, "RW", "Parallel Port Data"),
    RegisterDef("PI1_STATUS", 0x01, 1, "R", "Parallel Port Status"),
    RegisterDef("PI1_CTRL", 0x02, 1, "RW", "Parallel Port Control"),
    RegisterDef("PI1_DMA_CTRL", 0x03, 1, "RW", "Parallel Port DMA Control"),
    RegisterDef("PI1_INT_STATUS", 0x04, 1, "RW", "Parallel Port Interrupt Status"),
    RegisterDef("PI1_INT_MASK", 0x05, 1, "RW", "Parallel Port Interrupt Mask"),
    RegisterDef("PI1_TIMER1", 0x06, 1, "RW", "Parallel Port Timer 1"),
    RegisterDef("PI1_TIMER2", 0x07, 1, "RW", "Parallel Port Timer 2"),
    RegisterDef("PI1_TIMER3", 0x08, 1, "RW", "Parallel Port Timer 3"),
    RegisterDef("PI1_TIMER4", 0x09, 1, "RW", "Parallel Port Timer 4"),
    RegisterDef("SCC_A_CMD", 0x0c, 1, "RW", "Serial Port A Command"),
    RegisterDef("SCC_A_DATA", 0x0d, 1, "RW", "Serial Port A Data"),
    RegisterDef("SCC_B_CMD", 0x0e, 1, "RW", "Serial Port B Command"),
    RegisterDef("SCC_B_DATA", 0x0f, 1, "RW", "Serial Port B Data"),
    RegisterDef("KBDC_DATA", 0x10, 1, "RW", "Keyboard Controller Data"),
    RegisterDef("KBDC_STATUS", 0x11, 1, "R", "Keyboard Controller Status"),
    RegisterDef("KBDC_CMD", 0x11, 1, "W", "Keyboard Controller Command"),
    RegisterDef("GC_SELECT", 0x12, 1, "RW", "General Control Select"),
    RegisterDef("GEN_CTRL", 0x13, 1, "RW", "General Control"),
    RegisterDef("FRONT_PANEL", 0x14, 1, "RW", "Front Panel (power/volume buttons)"),
    RegisterDef("SYSTEM_ID", 0x16, 1, "R", "System ID"),
    RegisterDef("READ_REG", 0x18, 1, "R", "Read Register"),
    RegisterDef("DMA_SEL", 0x1a, 1, "RW", "DMA Select"),
    RegisterDef("RESET_REG", 0x1c, 1, "RW", "Reset Register"),
    RegisterDef("WRITE_REG", 0x1e, 1, "RW", "Write Register"),
    # INT3 registers (Guinness layout at 0x20+)
    RegisterDef("INT3_LOCAL0_STATUS", 0x20, 1, "R", "INT3 Local0 Interrupt Status"),
    RegisterDef("INT3_LOCAL0_MASK", 0x21, 1, "RW", "INT3 Local0 Interrupt Mask"),
    RegisterDef("INT3_LOCAL1_STATUS", 0x22, 1, "R", "INT3 Local1 Interrupt Status"),
    RegisterDef("INT3_LOCAL1_MASK", 0x23, 1, "RW", "INT3 Local1 Interrupt Mask"),
    RegisterDef("INT3_MAP_STATUS", 0x24, 1, "R", "INT3 Mappable Interrupt Status"),
    RegisterDef("INT3_MAP_MASK0", 0x25, 1, "RW", "INT3 Mappable Interrupt Mask 0"),
    RegisterDef("INT3_MAP_MASK1", 0x26, 1, "RW", "INT3 Mappable Interrupt Mask 1"),
    RegisterDef("INT3_MAP_POLARITY", 0x27, 1, "RW", "INT3 Mappable Interrupt Polarity"),
    RegisterDef("INT3_TIMER_CLEAR", 0x28, 1, "W", "INT3 Timer Interrupt Clear"),
    RegisterDef("INT3_ERROR_STATUS", 0x29, 1, "R", "INT3 Error Status"),
    RegisterDef("PIT_COUNTER0", 0x2c, 1, "RW", "8254 PIT Counter 0"),
    RegisterDef("PIT_COUNTER1", 0x2d, 1, "RW", "8254 PIT Counter 1"),
    RegisterDef("PIT_COUNTER2", 0x2e, 1, "RW", "8254 PIT Counter 2"),
    RegisterDef("PIT_CTRL", 0x2f, 1, "W", "8254 PIT Control"),
]

# Newport REX3 registers from newport.cpp
# Base: 0xbf0f0000
REX3_REGISTERS = [
    RegisterDef("DRAWMODE1", 0x0000, 4, "RW", "Draw Mode Register 1"),
    RegisterDef("DRAWMODE0", 0x0004, 4, "RW", "Draw Mode Register 0"),
    RegisterDef("LSMODE", 0x0008, 4, "RW", "Line Stipple Mode"),
    RegisterDef("LSPATTERN", 0x000c, 4, "RW", "Line Stipple Pattern"),
    RegisterDef("LSPATSAVE", 0x0010, 4, "RW", "Line Stipple Pattern Save"),
    RegisterDef("ZPATTERN", 0x0014, 4, "RW", "Z Pattern"),
    RegisterDef("COLORBACK", 0x0018, 4, "RW", "Background Color"),
    RegisterDef("COLORVRAM", 0x001c, 4, "RW", "VRAM Foreground Color"),
    RegisterDef("ALPHAREF", 0x0020, 4, "RW", "Alpha Reference"),
    RegisterDef("SMASK0X", 0x0024, 4, "RW", "Screenmask 0 X"),
    RegisterDef("SMASK0Y", 0x0028, 4, "RW", "Screenmask 0 Y"),
    RegisterDef("SETUP", 0x002c, 4, "RW", "Setup"),
    RegisterDef("STEPZ", 0x0030, 4, "RW", "Z Step"),
    RegisterDef("XSTART", 0x0100, 4, "RW", "X Start"),
    RegisterDef("YSTART", 0x0104, 4, "RW", "Y Start"),
    RegisterDef("XEND", 0x0108, 4, "RW", "X End"),
    RegisterDef("YEND", 0x010c, 4, "RW", "Y End"),
    RegisterDef("XSAVE", 0x0110, 4, "RW", "X Save"),
    RegisterDef("XYSTART", 0x0114, 8, "RW", "XY Start (Packed)"),
    RegisterDef("XYEND", 0x0118, 8, "RW", "XY End (Packed)"),
    RegisterDef("XYMOVE", 0x011c, 4, "RW", "XY Move"),
    RegisterDef("COLORI", 0x0130, 4, "RW", "Color Index"),
    RegisterDef("COLORRED", 0x0134, 4, "RW", "Red Component"),
    RegisterDef("COLORALPHA", 0x0138, 4, "RW", "Alpha Component"),
    RegisterDef("COLORGREEN", 0x013c, 4, "RW", "Green Component"),
    RegisterDef("COLORBLUE", 0x0140, 4, "RW", "Blue Component"),
    RegisterDef("SLOPERED", 0x0144, 4, "RW", "Red Slope"),
    RegisterDef("SLOPEGREEN", 0x014c, 4, "RW", "Green Slope"),
    RegisterDef("SLOPEBLUE", 0x0150, 4, "RW", "Blue Slope"),
    RegisterDef("WRMASK", 0x0200, 4, "RW", "Write Mask"),
    RegisterDef("HOTEFLAG", 0x0204, 4, "R", "HOTEFLAG"),
    RegisterDef("XSTARTI_FRAC", 0x0300, 4, "RW", "X Start Integer/Frac"),
    RegisterDef("YSTARTI_FRAC", 0x0308, 4, "RW", "Y Start Integer/Frac"),
    RegisterDef("XENDI_FRAC", 0x0310, 4, "RW", "X End Integer/Frac"),
    RegisterDef("YENDI_FRAC", 0x0318, 4, "RW", "Y End Integer/Frac"),
    RegisterDef("STATUS", 0x0800, 4, "R", "Status Register"),
    RegisterDef("GIOFLAG", 0x0804, 4, "R", "GIO Flag"),
    RegisterDef("DCBMODE", 0x0c00, 4, "RW", "DCB Mode"),
    RegisterDef("DCBDATA0", 0x0c04, 4, "RW", "DCB Data 0"),
    RegisterDef("DCBDATA1", 0x0c08, 4, "RW", "DCB Data 1"),
]


# =============================================================================
# IP30 Octane Hardware Definitions (Heart/Xbow Architecture)
# =============================================================================

# Heart ASIC registers (Octane memory/interrupt controller)
# Base: 0x0ff00000 (physical) / varies by widget
HEART_REGISTERS = [
    # Widget registers
    RegisterDef("HEART_WID_ID", 0x00000, 8, "R", "Widget Identification"),
    RegisterDef("HEART_WID_STAT", 0x00008, 8, "RW", "Widget Status"),
    RegisterDef("HEART_WID_ERR_UPPER", 0x00010, 8, "RW", "Widget Error Address Upper"),
    RegisterDef("HEART_WID_ERR_LOWER", 0x00018, 8, "RW", "Widget Error Address Lower"),
    RegisterDef("HEART_WID_CONTROL", 0x00020, 8, "RW", "Widget Control"),
    RegisterDef("HEART_WID_REQ_TIMEOUT", 0x00030, 8, "RW", "Widget Request Timeout"),
    RegisterDef("HEART_WID_INTDEST_UPPER", 0x00038, 8, "RW", "Widget Interrupt Dest Upper"),
    RegisterDef("HEART_WID_INTDEST_LOWER", 0x00040, 8, "RW", "Widget Interrupt Dest Lower"),
    RegisterDef("HEART_WID_ERR_CMDWORD", 0x00048, 8, "R", "Widget Error Command Word"),
    RegisterDef("HEART_WID_LLP", 0x00050, 8, "RW", "Widget LLP Configuration"),
    RegisterDef("HEART_WID_TARG_FLUSH", 0x00058, 8, "W", "Widget Target Flush"),

    # Heart-specific configuration
    RegisterDef("HEART_MODE", 0x00000, 8, "RW", "Heart Mode Register"),
    RegisterDef("HEART_SDRAM_MODE", 0x00008, 8, "RW", "SDRAM Mode"),
    RegisterDef("HEART_MEM_REF", 0x00010, 8, "RW", "Memory Refresh"),
    RegisterDef("HEART_MEM_REQ_ARB", 0x00018, 8, "RW", "Memory Request Arbitration"),

    # Memory configuration
    RegisterDef("HEART_MEMCFG0", 0x00100, 8, "RW", "Memory Configuration 0"),
    RegisterDef("HEART_MEMCFG1", 0x00108, 8, "RW", "Memory Configuration 1"),
    RegisterDef("HEART_MEMCFG2", 0x00110, 8, "RW", "Memory Configuration 2"),
    RegisterDef("HEART_MEMCFG3", 0x00118, 8, "RW", "Memory Configuration 3"),

    # Status and error registers
    RegisterDef("HEART_STATUS", 0x00200, 8, "R", "Heart Status"),
    RegisterDef("HEART_BERR_ADDR", 0x00208, 8, "R", "Bus Error Address"),
    RegisterDef("HEART_BERR_MISC", 0x00210, 8, "R", "Bus Error Miscellaneous"),
    RegisterDef("HEART_AC_BANK_STS", 0x00218, 8, "R", "AC Bank Status"),

    # Interrupt registers
    RegisterDef("HEART_IMR0", 0x10000, 8, "RW", "Interrupt Mask Register 0"),
    RegisterDef("HEART_IMR1", 0x10008, 8, "RW", "Interrupt Mask Register 1"),
    RegisterDef("HEART_IMR2", 0x10010, 8, "RW", "Interrupt Mask Register 2"),
    RegisterDef("HEART_IMR3", 0x10018, 8, "RW", "Interrupt Mask Register 3"),
    RegisterDef("HEART_SET_ISR", 0x10020, 8, "W", "Set Interrupt Status"),
    RegisterDef("HEART_CLR_ISR", 0x10028, 8, "W", "Clear Interrupt Status"),
    RegisterDef("HEART_ISR", 0x10030, 8, "R", "Interrupt Status Register"),
    RegisterDef("HEART_IMSR", 0x10038, 8, "R", "Interrupt Mode Status Register"),
    RegisterDef("HEART_CAUSE", 0x10040, 8, "R", "Interrupt Cause"),

    # CPU access regions
    RegisterDef("HEART_PIU_ACCESS", 0x20000, 8, "RW", "PIU Access"),
]

# Xbow Crossbar registers (widget interconnect)
# Base: 0x10000000 + widget offset
XBOW_REGISTERS = [
    RegisterDef("XBOW_WID_ID", 0x00, 4, "R", "Crossbow Widget ID"),
    RegisterDef("XBOW_WID_STAT", 0x08, 4, "RW", "Crossbow Widget Status"),
    RegisterDef("XBOW_WID_ERR_UPPER", 0x10, 4, "RW", "Error Address Upper"),
    RegisterDef("XBOW_WID_ERR_LOWER", 0x18, 4, "RW", "Error Address Lower"),
    RegisterDef("XBOW_WID_CONTROL", 0x20, 4, "RW", "Widget Control"),
    RegisterDef("XBOW_WID_REQ_TIMEOUT", 0x28, 4, "RW", "Request Timeout"),
    RegisterDef("XBOW_WID_INTDEST", 0x30, 4, "RW", "Interrupt Destination"),
    RegisterDef("XBOW_WID_ERR_CMDWORD", 0x38, 4, "R", "Error Command Word"),
    RegisterDef("XBOW_WID_LLP", 0x40, 4, "RW", "LLP Configuration"),
    RegisterDef("XBOW_WID_TARG_FLUSH", 0x48, 4, "W", "Target Flush"),
    RegisterDef("XBOW_WID_ARB_RELOAD", 0x50, 4, "RW", "Arbitration Reload Interval"),
    RegisterDef("XBOW_WID_PERF_CTR_A", 0x58, 4, "RW", "Performance Counter A"),
    RegisterDef("XBOW_WID_PERF_CTR_B", 0x60, 4, "RW", "Performance Counter B"),
    RegisterDef("XBOW_WID_NIC", 0x68, 4, "RW", "Number In Can (NIC)"),

    # Link registers for ports 8-F (0x100 per link)
    RegisterDef("XBOW_LINK8_IBUF_FLUSH", 0x100, 4, "W", "Link 8 Input Buffer Flush"),
    RegisterDef("XBOW_LINK8_CTRL", 0x108, 4, "RW", "Link 8 Control"),
    RegisterDef("XBOW_LINK8_STATUS", 0x110, 4, "R", "Link 8 Status"),
    RegisterDef("XBOW_LINK8_ARB_UPPER", 0x118, 4, "RW", "Link 8 Arbitration Upper"),
    RegisterDef("XBOW_LINK8_ARB_LOWER", 0x120, 4, "RW", "Link 8 Arbitration Lower"),
    RegisterDef("XBOW_LINK8_STATUS_CLR", 0x128, 4, "W", "Link 8 Status Clear"),
    RegisterDef("XBOW_LINK8_RESET", 0x130, 4, "W", "Link 8 Reset"),
    RegisterDef("XBOW_LINK8_AUX_STATUS", 0x138, 4, "R", "Link 8 Auxiliary Status"),

    # Additional links follow same pattern at +0x40 each
    RegisterDef("XBOW_LINK9_CTRL", 0x148, 4, "RW", "Link 9 Control"),
    RegisterDef("XBOW_LINKA_CTRL", 0x188, 4, "RW", "Link A Control"),
    RegisterDef("XBOW_LINKB_CTRL", 0x1c8, 4, "RW", "Link B Control"),
    RegisterDef("XBOW_LINKC_CTRL", 0x208, 4, "RW", "Link C Control"),
    RegisterDef("XBOW_LINKD_CTRL", 0x248, 4, "RW", "Link D Control"),
    RegisterDef("XBOW_LINKE_CTRL", 0x288, 4, "RW", "Link E Control"),
    RegisterDef("XBOW_LINKF_CTRL", 0x2c8, 4, "RW", "Link F Control"),
]

# BRIDGE ASIC registers (PCI to XIO bridge, used on IP30)
BRIDGE_REGISTERS = [
    RegisterDef("BRIDGE_WID_ID", 0x00000, 4, "R", "Bridge Widget ID"),
    RegisterDef("BRIDGE_WID_STAT", 0x00004, 4, "RW", "Bridge Widget Status"),
    RegisterDef("BRIDGE_WID_ERR_UPPER", 0x00008, 4, "RW", "Error Address Upper"),
    RegisterDef("BRIDGE_WID_ERR_LOWER", 0x0000c, 4, "RW", "Error Address Lower"),
    RegisterDef("BRIDGE_WID_CONTROL", 0x00010, 4, "RW", "Widget Control"),
    RegisterDef("BRIDGE_WID_REQ_TIMEOUT", 0x00014, 4, "RW", "Request Timeout"),
    RegisterDef("BRIDGE_WID_RESP_UPPER", 0x0001c, 4, "RW", "Response Buffer Upper"),
    RegisterDef("BRIDGE_WID_RESP_LOWER", 0x00020, 4, "RW", "Response Buffer Lower"),
    RegisterDef("BRIDGE_WID_TST_PIN_CTRL", 0x00024, 4, "RW", "Test Pin Control"),
    RegisterDef("BRIDGE_DIR_MAP", 0x00080, 4, "RW", "Direct Map"),
    RegisterDef("BRIDGE_RAM_PERR", 0x00088, 4, "RW", "RAM Parity Error"),
    RegisterDef("BRIDGE_ARB", 0x0008c, 4, "RW", "Arbitration"),
    RegisterDef("BRIDGE_NIC", 0x00090, 4, "RW", "Number In Can"),
    RegisterDef("BRIDGE_BUS_TIMEOUT", 0x00094, 4, "RW", "Bus Timeout"),
    RegisterDef("BRIDGE_PCI_BUS_TIMEOUT", 0x00098, 4, "RW", "PCI Bus Timeout"),
    RegisterDef("BRIDGE_PCI_CFG", 0x0009c, 4, "RW", "PCI Configuration"),
    RegisterDef("BRIDGE_PCI_ERR_UPPER", 0x000a0, 4, "R", "PCI Error Upper"),
    RegisterDef("BRIDGE_PCI_ERR_LOWER", 0x000a4, 4, "R", "PCI Error Lower"),
    RegisterDef("BRIDGE_INT_STATUS", 0x00100, 4, "R", "Interrupt Status"),
    RegisterDef("BRIDGE_INT_ENABLE", 0x00104, 4, "RW", "Interrupt Enable"),
    RegisterDef("BRIDGE_INT_RST_STAT", 0x00108, 4, "RW", "Interrupt Reset Status"),
    RegisterDef("BRIDGE_INT_MODE", 0x0010c, 4, "RW", "Interrupt Mode"),
    RegisterDef("BRIDGE_INT_DEV", 0x00110, 4, "RW", "Interrupt Device"),
    RegisterDef("BRIDGE_INT_HOST_ERR", 0x00114, 4, "RW", "Interrupt Host Error"),
    RegisterDef("BRIDGE_INT_ADDR0", 0x00118, 8, "RW", "Interrupt Address 0"),
    # Device registers
    RegisterDef("BRIDGE_DEVICE0", 0x00200, 4, "RW", "Device 0 Control"),
    RegisterDef("BRIDGE_DEVICE1", 0x00208, 4, "RW", "Device 1 Control"),
    RegisterDef("BRIDGE_DEVICE2", 0x00210, 4, "RW", "Device 2 Control"),
    RegisterDef("BRIDGE_DEVICE3", 0x00218, 4, "RW", "Device 3 Control"),
    RegisterDef("BRIDGE_DEVICE4", 0x00220, 4, "RW", "Device 4 Control"),
    RegisterDef("BRIDGE_DEVICE5", 0x00228, 4, "RW", "Device 5 Control"),
    RegisterDef("BRIDGE_DEVICE6", 0x00230, 4, "RW", "Device 6 Control"),
    RegisterDef("BRIDGE_DEVICE7", 0x00238, 4, "RW", "Device 7 Control"),
    # Write request buffer
    RegisterDef("BRIDGE_WR_REQ_BUF0", 0x00240, 4, "RW", "Write Request Buffer 0"),
    # RRB (Read Request Buffer)
    RegisterDef("BRIDGE_EVEN_RESP", 0x00280, 4, "RW", "Even RRB Response"),
    RegisterDef("BRIDGE_ODD_RESP", 0x00284, 4, "RW", "Odd RRB Response"),
    RegisterDef("BRIDGE_RESP_STATUS", 0x00288, 4, "R", "RRB Response Status"),
    RegisterDef("BRIDGE_RESP_CLEAR", 0x0028c, 4, "W", "RRB Response Clear"),
    # PCI type 0/1 config
    RegisterDef("BRIDGE_PCI_TYPE0_CFG", 0x20000, 0x1000, "RW", "PCI Type 0 Config Space"),
    RegisterDef("BRIDGE_PCI_TYPE1_CFG", 0x28000, 0x1000, "RW", "PCI Type 1 Config Space"),
]


# Build device definitions
# ---------------------------------------------------------------------------
# IP35 (Origin 3000 / Onyx 3000 / Tezro) — Bedrock / SN1.
# Registers/offsets below are MEASURED from the ip35prom.img decode this
# session (HSPEC console cells, Bedrock NI doorbell/cells, ELSC channel block);
# they are tagged platform="ip35" so they annotate only IP35 PROMs.
# ---------------------------------------------------------------------------
IP35_HSPEC_CONSOLE_REGISTERS = [
    RegisterDef("BAUD", 0x08, 4, "RW", "Console baud divisor (PROM writes 0xb71b00/N)"),
    RegisterDef("STATUS", 0x28, 4, "RW", "Console status (bit0 = char ready; also bit 0x40)"),
    RegisterDef("CHAR", 0x80, 4, "RW", "Console char register (write=tx, read=rx; input at 0xbfc0cda0)"),
    RegisterDef("CHAR2", 0xA8, 4, "RW", "Console char register (secondary)"),
]

# Additional NI offsets MEASURED as referenced in ip35prom.img (lui+ori/addiu
# materialisation). Purposes are NOT measured, so they are labelled by offset
# only -- no invented names.
IP35_NI_EXTRA_REGISTERS = [
    RegisterDef("REG_0038", 0x38, 4, "?", "NI register 0x38 (referenced in ip35prom; purpose unmeasured)"),
    RegisterDef("REG_0050", 0x50, 4, "?", "NI register 0x50 (referenced in ip35prom; purpose unmeasured)"),
    RegisterDef("REG_0058", 0x58, 4, "?", "NI register 0x58 (referenced in ip35prom; purpose unmeasured)"),
    RegisterDef("REG_0090", 0x90, 4, "?", "NI register 0x90 (referenced in ip35prom; purpose unmeasured)"),
    RegisterDef("REG_00A8", 0xA8, 4, "?", "NI register 0xA8 (referenced in ip35prom; purpose unmeasured)"),
    RegisterDef("REG_00B0", 0xB0, 4, "?", "NI register 0xB0 (referenced in ip35prom; purpose unmeasured)"),
    RegisterDef("REG_00B8", 0xB8, 4, "?", "NI register 0xB8 (referenced in ip35prom; purpose unmeasured)"),
    RegisterDef("REG_00C0", 0xC0, 4, "?", "NI register 0xC0 (referenced in ip35prom; purpose unmeasured)"),
    RegisterDef("REG_0400", 0x400, 4, "?", "NI register 0x400 (referenced in ip35prom; purpose unmeasured)"),
    RegisterDef("REG_0420", 0x420, 4, "?", "NI register 0x420 (referenced in ip35prom; purpose unmeasured)"),
]

IP35_NI_REGISTERS = [
    RegisterDef("UNIT_SELECT", 0x20, 4, "R", "NI unit-select read (unit = value | 0x10)"),
    RegisterDef("DOORBELL", 0x190010, 4, "RW", "NI doorbell (writable + sticky)"),
    RegisterDef("CELL_8018", 0x8018, 4, "RW", "NI cell 0x8018 (memory-presence reply)"),
    RegisterDef("CELL_8058", 0x8058, 4, "RW", "NI cell 0x8058"),
] + IP35_NI_EXTRA_REGISTERS

IP35_ELSC_REGISTERS = [
    RegisterDef("CH0_STATUS", 0xC000, 4, "R", "ELSC channel 0 status (PROM reads 0x01E0C000)"),
    RegisterDef("CH0_1", 0xC020, 4, "R", "ELSC channel 0 register (0x01E0C020)"),
    RegisterDef("CH0_2", 0xC038, 4, "R", "ELSC channel 0 register (0x01E0C038)"),
    RegisterDef("OPBLOCK", 0xE10000, 4, "RW", "ELSC op block (0x01E10000 + (ch<<33))"),
]


# ---------------------------------------------------------------------------
# IP27 (SN0) Hub register widget — SN0/SN1 IO-space (64-bit) form.
# addrs.h:143 HUB_REGISTER_WIDGET=1, addrs.h:83 SWIN_SIZE_BITS=24 => the hub
# register window is IO_BASE|(1<<24) = 0x9200000001000000. Registers keep their
# header absolute offsets (hubmd.h/hubio.h/hubni.h) relative to that window.
# Sourced only: only registers the headers name appear here; anything unnamed
# (e.g. widget+0x20) stays unannotated rather than guessed.
# ---------------------------------------------------------------------------
IP27_HUB_REGISTERS = [
    # hubpi.h PI block (PI_BASE 0x000000): the offsets the PROM actually touches
    # (0x0/0x20/0x28/0x50/0x58/0x90/0x98) each named from their header line.
    RegisterDef("PI_CPU_PROTECT", 0x000000, 4, "RW", "hubpi.h:30 PI_CPU_PROTECT"),
    RegisterDef("PI_CPU_NUM", 0x000020, 4, "R", "hubpi.h:34 PI_CPU_NUM (CPU number ID)"),
    RegisterDef("PI_CALIAS_SIZE", 0x000028, 4, "R", "hubpi.h:35 PI_CALIAS_SIZE"),
    RegisterDef("PI_CPU_ENABLE_A", 0x000050, 4, "RW", "hubpi.h:61 PI_CPU_ENABLE_A"),
    RegisterDef("PI_CPU_ENABLE_B", 0x000058, 4, "RW", "hubpi.h:62 PI_CPU_ENABLE_B"),
    RegisterDef("PI_INT_PEND_MOD", 0x000090, 4, "W", "hubpi.h:72 PI_INT_PEND_MOD (write to set pending ints)"),
    RegisterDef("PI_INT_PEND0", 0x000098, 4, "R", "hubpi.h:73 PI_INT_PEND0 (read pending ints)"),
    RegisterDef("MD_MEMORY_CONFIG", 0x200018, 4, "RW", "hubmd.h:43 MD_MEMORY_CONFIG"),
    RegisterDef("MD_BASE_PERF", 0x210000, 4, "RW", "hubmd.h:63 MD_PERF_SEL (perf monitor)"),
    RegisterDef("MD_REFRESH_CONTROL", 0x200020, 4, "RW", "hubmd.h:44 MD_REFRESH_CONTROL"),
    RegisterDef("MD_DIR_ERROR", 0x200050, 4, "RW", "hubmd.h:50 MD_DIR_ERROR"),
    RegisterDef("MD_MEM_DIMM_INIT", 0x200090, 4, "RW", "hubmd.h:58 MD_MEM_DIMM_INIT"),
    RegisterDef("MD_MLAN_CTL", 0x2000a8, 4, "RW", "hubmd.h:61 MD_MLAN_CTL"),
    RegisterDef("MD_UREG0_0", 0x220000, 4, "RW", "hubmd.h:71 MD_UREG0_0 (uController/UART 0)"),
    RegisterDef("MD_UREG0_1", 0x220008, 4, "RW", "hubmd.h:72 MD_UREG0_1"),
    RegisterDef("MD_UREG0_2", 0x220010, 4, "RW", "hubmd.h:73 MD_UREG0_2"),
    RegisterDef("MD_UREG0_3", 0x220018, 4, "RW", "hubmd.h:74 MD_UREG0_3"),
    RegisterDef("IIO_WID", 0x400000, 4, "R", "hubio.h:86 IIO_WID (widget id)"),
    RegisterDef("IIO_WSTAT", 0x400008, 4, "R", "hubio.h:87 IIO_WSTAT"),
    RegisterDef("IIO_WCR", 0x400020, 4, "RW", "hubio.h:88 IIO_WCR"),
    RegisterDef("IIO_ILAPR", 0x400100, 4, "RW", "hubio.h:97 IIO_ILAPR"),
    RegisterDef("IIO_ILCSR", 0x400128, 4, "RW", "hubio.h:102 IIO_ILCSR (LLP control/status)"),
    RegisterDef("NI_STATUS_REV_ID", 0x600000, 4, "R", "hubni.h:27 NI_STATUS_REV_ID"),
    RegisterDef("NI_PORT_RESET", 0x600008, 4, "W", "hubni.h:28 NI_PORT_RESET"),
    RegisterDef("NI_PROTECTION", 0x600010, 4, "RW", "hubni.h:29 NI_PROTECTION"),
    RegisterDef("NI_GLOBAL_PARMS", 0x600018, 4, "RW", "hubni.h:30 NI_GLOBAL_PARMS"),
    RegisterDef("NI_IO_PROTECT", 0x600400, 4, "RW", "hubni.h:43 NI_IO_PROTECT"),
]


# ---------------------------------------------------------------------------
# Everest (Challenge, Onyx): IP19, IP21, IP25 and their IO4 board.
# Names from sys/EVEREST of IRIX 6.5.7m. "everest" is the platform of an IO4
# image, which holds code for all three CPU boards.
# (address, name, line in IP19.h, IP21.h, IP25.h, comment there)
# ---------------------------------------------------------------------------
EVEREST_BOARDS = ("ip19", "ip21", "ip25")
EVEREST_PLATFORMS = EVEREST_BOARDS + ("everest",)

EVEREST_CC_CELLS = (
    (0x18000008, "EV_SPNUM", 36, 67, 44, "Slot/Processor info"),
    (0x18000010, "EV_KZRESET", 37, 68, 45, "Reset the system"),
    (0x18000018, "BB_STARTUP_CTRL", None, 44, None, "Gcache startup control"),
    (0x18000100, "EV_SENDINT", 38, 69, 46, "Send interrupt"),
    (0x18000200, "EV_SYSCONFIG", 39, 70, 47, "System configuration"),
    (0x18000300, "EV_WGDST", 40, 71, None, "Write Gatherer dest"),
    (0x18000300, "EV_GRDST", None, None, 48, "Graphics write dest"),
    (0x18000308, "EV_WGCNTRL", 41, None, None, "Write Gather ctrl"),
    (0x18000308, "EV_GRCNTL", None, None, 49, "Graphics write ctl"),
    (0x18000310, "EV_WGA", None, 72, None, "Write Gatherer A flush"),
    (0x18000320, "EV_WGB", None, 73, None, "Write Gatherer B flush"),
    (0x18000340, "EV_WGCLEAR", 42, None, None, "Write Gather clear"),
    (0x18000400, "EV_UART_CMD", 44, 75, 51, "UART command reg"),
    (0x18000408, "EV_UART_DATA", 45, 76, 52, "UART data reg"),
    (0x18000500, "EV_SCRATCH", None, None, 53, "Everest scratch reg"),
    (0x18000800, "EV_IP0", 46, 77, 54, "Interrupts 63 - 0"),
    (0x18000808, "EV_IP1", 47, 78, 55, "Interrupts 127-64"),
    (0x18000820, "EV_HPIL", 48, 79, 56, "Highest pending int"),
    (0x18000828, "EV_CEL", 49, 80, 57, "Current exec level"),
    (0x18000830, "EV_CIPL0", 50, 81, 58, "Clear pri 0 ints"),
    (0x18000838, "EV_IGRMASK", 52, 83, 59, "Interrupt Group mask"),
    (0x18000840, "EV_ILE", 53, 84, 60, "Interrupt Lvl Enable"),
    (0x18000850, "EV_CIPL124", 51, 82, 61, "Clear pri 1,2,4 ints"),
    (0x18000900, "EV_ERTOIP", 54, 85, 62, "Error/Timeout Int"),
    (0x18000908, "EV_CERTOIP", 55, 86, 63, "Clear ERTOIP"),
    (0x18000910, "EV_ECCSB_DIS", 56, None, None, "ECC Sngl-bit err disable"),
    (0x18000910, "EV_DIAGREG", None, 87, None, "Diagnostic register"),
    (0x18000910, "EV_ECCSB", None, None, 64, "SB error register"),
    (0x18000918, "EV_ERADDR", None, None, 65, "Error Address"),
    (0x18000920, "EV_ERTAG", None, None, 66, "Error on tag RAM"),
    (0x18000928, "EV_ERSYSBUS_LO", None, None, 67, "T5 sysbus error"),
    (0x18000930, "EV_ERSYSBUS_HI", None, None, 68, ""),
    (0x18000938, "EV_DEBUG0", None, None, 70, "Debug register 0"),
    (0x18000940, "EV_DEBUG1", None, None, 71, "Debug register 0"),
    (0x18000948, "EV_DEBUG2", None, None, 72, "Debug register 0"),
    (0x18000a00, "EV_RO_COMPARE", 57, 88, 73, "Read only RTC comp"),
    (0x18020000, "EV_RTC", 59, 90, 78, "Real-time clock"),
    (0x18080000, "BB_BUSTAG_ADDR", None, 45, None, "bus tag address"),
    (0x180c0000, "BB_BUSTAG_ST", None, 46, None, "bus tag state"),
    (0x18100000, "BB_PTAG_E_ADDR", None, 47, None, "proc tag even address"),
    (0x18140000, "BB_PTAG_E_ST", None, 48, None, "proc tag even state"),
    (0x18180000, "BB_PTAG_O_ADDR", None, 49, None, "proc tag odd address"),
    (0x181c0000, "EV_BUSTAG_BASE", 60, None, None, "bus tag base"),
    (0x181c0000, "BB_PTAG_O_ST", None, 50, None, "proc tag odd state"),
    (0x181c0000, "EV_BTRAM_BASE", None, None, 74, "Bus tag ram base"),
    (0x18300000, "EV_WGINPUT_BASE", 61, None, None, "write gather input"),
    (0x18300000, "EV_WGCOUNT", 62, None, None, "write gather count"),
    (0x18300000, "EV_WGSTATUS", None, 155, None, "write gather stat"),
    (0x18400000, "BB_SET_ALLOW", None, 51, None, "Gcache set allow"),
    (0x19000000, "EV_EAROM_BASE", 63, None, None, "config EAROM"),
    (0x19000000, "EV_BE_LOC", 104, None, None, "Endian Byte"),
    (0x19000000, "EV_D_ERROR", None, 113, None, "D chip error bits"),
    (0x19000000, "EV_IP21_REV", None, 114, None, "Board revision number"),
    (0x19000100, "EV_EBUSRATE0_LOC", 80, None, None, "EBUS freq (Hz) LSB"),
    (0x19000108, "EV_EBUSRATE1_LOC", 81, None, None, "EBUS freq byte 1"),
    (0x19000110, "EV_EBUSRATE2_LOC", 82, None, None, "EBUS freq byte 2"),
    (0x19000118, "EV_EBUSRATE3_LOC", 83, None, None, "EBUS freq MSB"),
    (0x19000120, "EV_PGBRDEN_LOC", 84, None, None, "Piggyback Rd Enbl"),
    (0x19000128, "EV_CACHE_SZ_LOC", 85, None, None, "Size of s'ary cache"),
    (0x19000130, "EV_IW_TRIG_LOC", 86, None, None, "IW_TRIG value"),
    (0x19000138, "EV_RR_TRIG_LOC", 87, None, None, "RR_TRIG value"),
    (0x19000140, "EV_EPROCRATE0_LOC", 88, None, None, "CPU freq (Hz) LSB"),
    (0x19000148, "EV_EPROCRATE1_LOC", 89, None, None, "CPU freq byte 1"),
    (0x19000150, "EV_EPROCRATE2_LOC", 90, None, None, "CPU freq byte 2"),
    (0x19000158, "EV_EPROCRATE3_LOC", 91, None, None, "CPU freq MSB"),
    (0x19000160, "EV_RTCFREQ0_LOC", 92, None, None, "RTC freq (Hz) LSB"),
    (0x19000168, "EV_RTCFREQ1_LOC", 93, None, None, "RTC freq byte 2"),
    (0x19000170, "EV_RTCFREQ2_LOC", 94, None, None, "RTC freq byte 3"),
    (0x19000178, "EV_RTCFREQ3_LOC", 95, None, None, "RTC freq MSB"),
    (0x19000180, "EV_WCOUNT0_LOC", 96, None, None, "EAROM Write cnt LSB"),
    (0x19000188, "EV_WCOUNT1_LOC", 97, None, None, "EAROM Write cnt MSB"),
    (0x19000190, "EV_ECCENB_LOC", 98, None, None, "CC chip ECC enab"),
    (0x19000200, "EV_CKSUM0_LOC", 99, None, None, "EAROM cksum LSB"),
    (0x19000208, "EV_CKSUM1_LOC", 100, None, None, "EAROM cksum MSB"),
    (0x19000210, "EV_NCKSUM0_LOC", 101, None, None, "EAROM ~cksum LSB"),
    (0x19000218, "EV_NCKSUM1_LOC", 102, None, None, "EAROM ~cksum MSB"),
    (0x19002000, "EV_VOLTAGE_CTRL", None, 91, None, "Voltage margin ctrl - av."),
    (0x19004000, "EV_LED_BASE", 64, 94, 79, "LED display base"),
    (0x1a000100, "EV_SYNC_SIGNAL", 65, 157, 80, "CC sync signal"),
)


def _everest_cc_registers(platform: str) -> List[RegisterDef]:
    """The CC registers of one board; for "everest" the names of all three"""
    boards = EVEREST_BOARDS if platform == "everest" else (platform,)
    cells: Dict[int, List[Tuple[str, str]]] = {}
    for address, name, *lines, comment in EVEREST_CC_CELLS:
        where = [f"{board.upper()}.h:{line}"
                 for board, line in zip(EVEREST_BOARDS, lines)
                 if line and board in boards]
        if where:
            cells.setdefault(address, []).append(
                (name, f"{', '.join(where)} {comment}".rstrip()))
    return [RegisterDef("/".join(name for name, _ in found), address - 0x18000000,
                        8, "RW", "; ".join(text for _, text in found))
            for address, found in cells.items()]


# io4.h:246-272, by register number
IO4_CONFIG_REGISTERS = (
    "LW", "SW/REVTYPE", "ADAP", "INTRVECTOR", "GFXCOMMAND", "IODEV0", "IODEV1",
    "IBUSERROR", "IBUSERRORCLR", "EBUSERROR", "EBUSERRORCLR", "EBUSERROR1",
    "EBUSERROR2", "RESET", "ENDIAN", "ETIMEOUT", "RTIMEOUT", "INTRMASK",
    "CACHETAG0L", "CACHETAG0U", "CACHETAG1L", "CACHETAG1U", "CACHETAG2L",
    "CACHETAG2U", "CACHETAG3L", "CACHETAG3U",
)


def _everest_config_registers() -> List[RegisterDef]:
    """everest.h:269: 16 slots of 0x100 registers. What a register does
    depends on the board in the slot; the names are those of an IO4."""
    registers = []
    for slot in range(16):
        for reg in range(0x100):
            text = "EV_CONFIGADDR, everest.h:269"
            if reg < len(IO4_CONFIG_REGISTERS):
                text += f"; on an IO4 board IO4_CONF_{IO4_CONFIG_REGISTERS[reg]}"
            registers.append(RegisterDef(f"EV_CONFIG slot {slot} reg 0x{reg:02x}",
                                         slot * 0x800 + reg * 8, 8, "RW", text))
    return registers


EVEREST_EPC_REGISTERS = [
    RegisterDef("EPC_PROM", 0x0000, 0x2000, "RW", "epc.h:55 pdev 0,1 Boot Prom"),
    RegisterDef("EPC_ENETPROM", 0x2000, 0x1000, "RW", "epc.h:56 pdev 2 Ethernet ID PROM"),
    RegisterDef("EPC_NVRTC", 0x3000, 0x1000, "RW", "epc.h:57 pdev 3 Clock/Timer/NVRAM"),
    RegisterDef("EPC_DUART0", 0x4000, 0x1000, "RW", "epc.h:58 pdev 4 console kbd, mouse"),
    RegisterDef("EPC_DUART1", 0x5000, 0x1000, "RW", "epc.h:59 pdev 5 2 rs232"),
    RegisterDef("EPC_DUART2", 0x6000, 0x1000, "RW", "epc.h:60 pdev 6 1 rs232 + 1 rs422"),
    RegisterDef("EPC_PPORT", 0x7000, 0x1000, "RW", "epc.h:61 pdev 7 Parallel Port Control Reg"),
    RegisterDef("EPC_LXT_STAT/EPC_LATE_COL", 0x8000, 0x8, "RW", "epc.h:187 some LXT901 pins + SQE ctrl (r/w); epc.h:194 late collisions -- 8 bits (r)"),
    RegisterDef("EPC_TOT_COL", 0x8008, 0x8, "RW", "epc.h:190 total collisions -- 16 bits (r)"),
    RegisterDef("EPC_LXT_LOOP/EPC_EARLY_COL", 0x8010, 0x8, "RW", "epc.h:188 loopback enable -- 1 bit (w); epc.h:192 early collisions -- 16 bits (r)"),
    RegisterDef("EPC_EDLC_SELF", 0x8018, 0x8, "RW", "epc.h:189 EDLC self rcv enable -- 1 bit (w)"),
    RegisterDef("EPC_EXTINT/EPC_PPSTAT", 0x9000, 0x1000, "RW", "epc.h:62 pdev 9 External Interrupt Ctrl Reg; epc.h:63 pdev 9 Parallel Port Status Reg"),
    RegisterDef("EPC_ISTAT", 0xa100, 0x8, "RW", "epc.h:88 Interrupt status/mask register"),
    RegisterDef("EPC_IMSET", 0xa108, 0x8, "RW", "epc.h:89 Interrupt mask set register"),
    RegisterDef("EPC_IMRST", 0xa110, 0x8, "RW", "epc.h:90 Interrupt mask reset register"),
    RegisterDef("EPC_IIDDUART0", 0xa118, 0x8, "RW", "epc.h:102 DUART0 interrupt no. and dest."),
    RegisterDef("EPC_IIDDUART1", 0xa120, 0x8, "RW", "epc.h:103 DUART1 interrupt no. and dest."),
    RegisterDef("EPC_IIDENET", 0xa128, 0x8, "RW", "epc.h:104 EPC/EDLC Interrupt no. and dest."),
    RegisterDef("EPC_IIDPROFTIM", 0xa130, 0x8, "RW", "epc.h:105 PROFTIM interrupt no. and dest."),
    RegisterDef("EPC_IIDSPARE/EPC_IIDINTR4", 0xa138, 0x8, "RW", "epc.h:110 SPARE interrupt no. and dest.; epc.h:112 external interrupts no. and dest."),
    RegisterDef("EPC_IIDPPORT", 0xa140, 0x8, "RW", "epc.h:111 par port interrupt no. and dest."),
    RegisterDef("EPC_IIDERROR", 0xa150, 0x8, "RW", "epc.h:113 ERROR intr. no. and dest."),
    RegisterDef("EPC_EADDR0", 0xa200, 0x8, "RW", "epc.h:120 Ethernet address byte 0"),
    RegisterDef("EPC_EADDR1", 0xa208, 0x8, "RW", "epc.h:121 Ethernet address byte 1"),
    RegisterDef("EPC_EADDR2", 0xa210, 0x8, "RW", "epc.h:122 Ethernet address byte 2"),
    RegisterDef("EPC_EADDR3", 0xa218, 0x8, "RW", "epc.h:123 Ethernet address byte 3"),
    RegisterDef("EPC_EADDR4", 0xa220, 0x8, "RW", "epc.h:124 Ethernet address byte 4"),
    RegisterDef("EPC_EADDR5", 0xa228, 0x8, "RW", "epc.h:125 Ethernet address byte 5"),
    RegisterDef("EPC_TCMD", 0xa230, 0x8, "RW", "epc.h:126 Transmit command register"),
    RegisterDef("EPC_RCMD", 0xa238, 0x8, "RW", "epc.h:127 Receive command register"),
    RegisterDef("EPC_TBASELO", 0xa250, 0x8, "RW", "epc.h:129 Low bits of xmit buff base"),
    RegisterDef("EPC_TBASEHI", 0xa258, 0x8, "RW", "epc.h:130 High bits of xmit buff base"),
    RegisterDef("EPC_TLIMIT", 0xa260, 0x8, "RW", "epc.h:131 Xmit Buffer limit"),
    RegisterDef("EPC_TINDEX", 0xa268, 0x8, "RW", "epc.h:132 Xmit Buffer index"),
    RegisterDef("EPC_TTOP", 0xa270, 0x8, "RW", "epc.h:133 Xmit Buffer top"),
    RegisterDef("EPC_TBPTR", 0xa278, 0x8, "RW", "epc.h:134 Xmit Buffer byte pointer"),
    RegisterDef("EPC_TSTAT", 0xa280, 0x8, "RW", "epc.h:135 Transmit status"),
    RegisterDef("EPC_TITIMER", 0xa288, 0x8, "RW", "epc.h:136 Transmit interrupt timer"),
    RegisterDef("EPC_RBASELO", 0xa2a0, 0x8, "RW", "epc.h:138 Rcv Buffer base addr"),
    RegisterDef("EPC_RBASEHI", 0xa2a8, 0x8, "RW", "epc.h:139 High bits of rcv buffer base addr"),
    RegisterDef("EPC_RLIMIT", 0xa2b0, 0x8, "RW", "epc.h:140 Rcv Buffer limit"),
    RegisterDef("EPC_RINDEX", 0xa2b8, 0x8, "RW", "epc.h:141 Rcv Buffer index"),
    RegisterDef("EPC_RTOP", 0xa2c0, 0x8, "RW", "epc.h:142 Rcv Buffer top"),
    RegisterDef("EPC_RBPTR", 0xa2c8, 0x8, "RW", "epc.h:143 Rcv Buffer byte pointer"),
    RegisterDef("EPC_RSTAT", 0xa2d0, 0x8, "RW", "epc.h:144 Rcv status"),
    RegisterDef("EPC_RITIMER", 0xa2d8, 0x8, "RW", "epc.h:145 Rcv interrupt timer"),
    RegisterDef("EPC_PPBASELO", 0xa300, 0x8, "RW", "epc.h:208 Lo bits of Parallel Port Base Addr"),
    RegisterDef("EPC_PPBASEHI", 0xa308, 0x8, "RW", "epc.h:209 Hi bits of Parallel Port Base Addr"),
    RegisterDef("EPC_PPLEN", 0xa310, 0x8, "RW", "epc.h:210 PPort xmit/recv DMA byte length"),
    RegisterDef("EPC_PPCOUNT", 0xa318, 0x8, "RW", "epc.h:211 PPort xmit/recv DMA byte count"),
    RegisterDef("EPC_PPCTRL", 0xa320, 0x8, "RW", "epc.h:212 PPort control register"),
    RegisterDef("EPC_PRST", 0xa400, 0x8, "RW", "epc.h:259 P dev reset status"),
    RegisterDef("EPC_PRSTSET", 0xa408, 0x8, "RW", "epc.h:260 P dev reset set"),
    RegisterDef("EPC_PRSTCLR", 0xa410, 0x8, "RW", "epc.h:261 P dev reset clear"),
    RegisterDef("EPC_IERR", 0xa418, 0x8, "RW", "epc.h:262 IBUS error register"),
    RegisterDef("EPC_IERRC", 0xa420, 0x8, "RW", "epc.h:263 IBUS error clear"),
    RegisterDef("EPC_EINFO1", 0xa428, 0x8, "RW", "epc.h:264 Additional error information"),
    RegisterDef("EPC_EINFO2", 0xa430, 0x8, "RW", "epc.h:265 Second additional error info reg"),
]


DEVICES = {
    "HUB_IP27": DeviceDef(
        name="Hub register widget (IP27)",
        base_address=0x9200000001000000,   # IO_BASE | (HUB_REGISTER_WIDGET<<24)
        size=0x800000,
        registers=IP27_HUB_REGISTERS,
        description="IP27/SN0 Hub registers (MD/IIO/NI blocks in the hub widget)",
        platform="ip27",
    ),
    # IP35-only blocks (annotate only when platform == "ip35").
    "HSPEC_IP35": DeviceDef(
        name="HSPEC console (IP35)",
        base_address=0x30000000,
        size=0x1000,
        registers=IP35_HSPEC_CONSOLE_REGISTERS,
        description="IP35 HSPEC console/UART block (seed 0x9000000030000000)",
        platform="ip35",
    ),
    "NI_IP35": DeviceDef(
        name="Bedrock NI (IP35)",
        base_address=0x01000000,
        size=0x200000,
        registers=IP35_NI_REGISTERS,
        description="IP35 Bedrock Node Interface (doorbell, unit select, cells)",
        platform="ip35",
    ),
    "ELSC_IP35": DeviceDef(
        name="ELSC (IP35)",
        base_address=0x01E00000,
        size=0x20000,
        registers=IP35_ELSC_REGISTERS,
        description="IP35 Bedrock ELSC channel block (0x01E0C000/0x01E10000)",
        platform="ip35",
    ),
    "MC_IP35": DeviceDef(
        name="Memory Controller (IP35)",
        base_address=0x1fa00000,
        size=0x20000,
        registers=MC_REGISTERS,
        description="IP35 integrated MC (Bedrock/Hub)",
        platform="ip35",
    ),
    "MC": DeviceDef(
        name="Memory Controller",
        base_address=0xbfa00000,
        size=0x20000,
        registers=MC_REGISTERS,
        description="SGI Memory Controller (IP20/IP22/IP24/IP26/IP28)"
    ),
    "HPC3": DeviceDef(
        name="HPC3",
        base_address=0xbfb80000,
        size=0x80000,
        registers=HPC3_REGISTERS,
        description="High-Performance Peripheral Controller 3 (IP22/IP24)"
    ),
    "IOC2_IP24": DeviceDef(
        name="IOC2 (Indy)",
        base_address=0xbfbd9880,
        size=0x40,
        registers=IOC2_REGISTERS,
        description="I/O Controller 2 - INT3 (Indy/Guinness)"
    ),
    "IOC2_IP22": DeviceDef(
        name="IOC2 (Indigo2)",
        base_address=0xbfbd9000,
        size=0x40,
        registers=IOC2_REGISTERS,
        description="I/O Controller 2 - INT3 (Indigo2/Full House)"
    ),
    "REX3": DeviceDef(
        name="Newport REX3",
        base_address=0xbf0f0000,
        size=0x10000,
        registers=REX3_REGISTERS,
        description="Newport Raster Engine (GIO64 Graphics)"
    ),
    # Everest devices, at the physical address IP25 has them
    "EVEREST_CC": DeviceDef(
        name="Everest CC",
        base_address=0x18000000,
        size=0x2001000,
        registers=_everest_cc_registers("everest"),
        description="Registers of the CPU board (Challenge/Onyx IP19, IP21, IP25)",
        platform="everest",
    ),
    "EVEREST_CONFIG": DeviceDef(
        name="Everest config",
        base_address=0x18008000,
        size=0x8000,
        registers=_everest_config_registers(),
        description="Configuration registers of the boards in the 16 slots",
        platform="everest",
    ),
    "EVEREST_EPC": DeviceDef(
        name="EPC",
        base_address=0x400090000,   # SWIN_BASE(EPC_REGION, 1), io4.h:166
        size=0x10000,
        registers=EVEREST_EPC_REGISTERS,
        description="IO4 peripheral controller, small window of adapter 1",
        platform="everest",
    ),
    "EVEREST_MAPRAM": DeviceDef(
        name="IO4 map RAM",
        base_address=0x440000000,   # large window of adapter 0, io4.h:213
        size=0x10000,
        registers=[RegisterDef("IO4_MAPRAM", 0, 0x10000, "RW",
                               "io4.h:234 address mapping RAM")],
        description="IO4 address mapping RAM",
        platform="everest",
    ),
    "EVEREST_FLASH": DeviceDef(
        name="IO4 flash PROM",
        base_address=0x448000000,   # large window of adapter 1
        size=0x200000,
        registers=[
            RegisterDef("EPC_LWIN_LOPROM", 0x000000, 0x100000, "RW", "epc.h:81"),
            RegisterDef("EPC_LWIN_HIPROM", 0x100000, 0x100000, "RW", "epc.h:82"),
        ],
        description="IO4 flash PROMs, large window of adapter 1",
        platform="everest",
    ),
    # IP30 Octane devices
    "HEART": DeviceDef(
        name="Heart",
        base_address=0x0ff00000,
        size=0x100000,
        registers=HEART_REGISTERS,
        description="Heart System Controller (Octane IP30)",
        platform="ip30",
    ),
    "XBOW": DeviceDef(
        name="Xbow",
        base_address=0x10000000,
        size=0x40000,
        registers=XBOW_REGISTERS,
        description="Crossbar Switch (Octane IP30)",
        platform="ip30",
    ),
    "BRIDGE": DeviceDef(
        name="Bridge",
        base_address=0x0f000000,  # Typical widget space
        size=0x40000,
        registers=BRIDGE_REGISTERS,
        description="PCI-XIO Bridge (Octane IP30)",
        platform="ip30",
    ),
}


_EVEREST_BOARD_CC = {board: _everest_cc_registers(board) for board in EVEREST_BOARDS}


def everest_physical(addr: int, platform: str) -> int:
    """The address as IP25 has it, from any form the three boards use"""
    addr &= 0xffffffffffffffff
    if addr >> 32 in (0, 0xffffffff):
        addr &= 0xffffffff
        if addr >> 29 == 5:             # KSEG1
            addr &= 0x1fffffff
    elif addr >> 62 == 2:               # XKPHYS
        addr &= 0xffffffffff
    if platform != "ip25" and 0x418000000 <= addr < 0x41c000000:
        addr -= 0x400000000             # CC_ADDR, IP21.h:39
    if platform in ("ip19", "everest") and 0x10000000 <= addr < 0x18000000:
        addr += 0x3f0000000             # SWINDOW_BASE of IP19, io4.h:154
    return addr


def _annotate_everest(addr: int, platform: str) -> Optional[Tuple[str, str, str]]:
    addr = everest_physical(addr, platform)
    devices = [device for device in DEVICES.values()
               if device.platform == "everest"
               and 0 <= addr - device.base_address < device.size]
    if not devices:
        return None
    device = min(devices, key=lambda d: d.size)
    registers = device.registers
    if device is DEVICES.get("EVEREST_CC"):
        registers = _EVEREST_BOARD_CC.get(platform, registers)
    for reg in registers:
        if 0 <= addr - device.base_address - reg.offset < reg.size:
            return (device.name, reg.name, reg.description)
    return None


def annotate_address(
    addr: int, platform: Optional[str] = None
) -> Optional[Tuple[str, str, str]]:
    """
    Annotate a hardware address with device and register information.

    ``platform`` selects platform-specific blocks: a device tagged for a
    specific platform is only considered when that platform is requested, so an
    IP35 PROM is annotated with the IP35 map rather than the IP22/IP24 default.
    The Octane's names are given for "ip30", and without a platform: callers
    that do not know the platform rely on that.

    Returns:
        Tuple of (device_name, register_name, description) or None if unknown.
    """
    own = platform or "ip30"
    if platform in EVEREST_PLATFORMS:
        found = _annotate_everest(addr, platform)
        if found:
            return found
        own = None      # only the shared devices are left

    # Sort devices by size (smaller first) to check more specific regions first
    # This ensures IOC2 is checked before HPC3 since IOC2 is within HPC3's range
    sorted_devices = sorted(
        (kv for kv in DEVICES.items()
         if kv[1].platform in (None, own)),
        key=lambda x: x[1].size,
    )

    for device_id, device in sorted_devices:
        if device.base_address <= addr < device.base_address + device.size:
            offset = addr - device.base_address

            # Find matching register
            for reg in device.registers:
                if reg.offset <= offset < reg.offset + max(reg.size, 4):
                    return (device.name, reg.name, reg.description)

            # No specific register, but within device range
            return (device.name, f"+0x{offset:x}", f"Unknown register at offset 0x{offset:x}")

    # Check for known address ranges
    # GIO64 Graphics slot
    if 0xbf000000 <= addr < 0xbf400000:
        offset = addr - 0xbf000000
        return ("GIO64_GFX", f"+0x{offset:x}", "GIO64 Graphics slot")

    # GIO64 Expansion slot 0
    if 0xbf400000 <= addr < 0xbf600000:
        offset = addr - 0xbf400000
        return ("GIO64_EXP0", f"+0x{offset:x}", "GIO64 Expansion slot 0")

    # GIO64 Expansion slot 1
    if 0xbf600000 <= addr < 0xbfa00000:
        offset = addr - 0xbf600000
        return ("GIO64_EXP1", f"+0x{offset:x}", "GIO64 Expansion slot 1")

    # PROM area
    if 0xbfc00000 <= addr < 0xc0000000:
        offset = addr - 0xbfc00000
        return ("PROM", f"+0x{offset:x}", "Boot PROM")

    # Low memory (RAM alias)
    if 0xa0000000 <= addr < 0xa0080000:
        return ("RAM_LOW", f"+0x{addr - 0xa0000000:x}", "Low RAM (first 512KB)")

    # Main memory
    if 0xa8000000 <= addr < 0xb0000000:
        return ("RAM_MAIN", f"+0x{addr - 0xa8000000:x}", "Main RAM")

    if platform not in (None, "ip30"):
        return None

    # =============================================================================
    # IP30 Octane address ranges (Heart/Xbow architecture)
    # =============================================================================

    # Heart ASIC (Octane system controller)
    # Physical addresses in node space
    if 0x0ff00000 <= addr < 0x10000000:
        offset = addr - 0x0ff00000
        for reg in HEART_REGISTERS:
            if reg.offset <= offset < reg.offset + max(reg.size, 8):
                return ("Heart", reg.name, reg.description)
        return ("Heart", f"+0x{offset:x}", "Heart register")

    # Xbow widget space (crossbar)
    if 0x10000000 <= addr < 0x20000000:
        widget = (addr >> 24) & 0xf
        widget_offset = addr & 0xffffff
        for reg in XBOW_REGISTERS:
            if reg.offset <= widget_offset < reg.offset + max(reg.size, 4):
                return ("Xbow", f"W{widget:x}_{reg.name}", reg.description)
        return ("Xbow", f"Widget{widget:x}+0x{widget_offset:x}", f"XIO Widget {widget}")

    # XIO widget address space (general)
    # Widgets 8-F are at 0x9NNNNNNN or 0x1NNNNNNN where N is widget number
    if 0x90000000 <= addr < 0xa0000000:
        widget = (addr >> 24) & 0xf
        widget_offset = addr & 0xffffff
        return ("XIO", f"Widget{widget:x}+0x{widget_offset:x}", f"XIO Widget {widget} (cached)")

    # Bridge (PCI-XIO bridge) commonly at widget address
    if 0x0f000000 <= addr < 0x0ff00000:
        offset = addr - 0x0f000000
        for reg in BRIDGE_REGISTERS:
            if reg.offset <= offset < reg.offset + max(reg.size, 4):
                return ("Bridge", reg.name, reg.description)
        return ("Bridge", f"+0x{offset:x}", "PCI-XIO Bridge register")

    return None


def format_annotation(addr: int, platform: Optional[str] = None) -> str:
    """Format an address annotation as a string (platform-aware)."""
    result = annotate_address(addr, platform)
    if result:
        device, reg, desc = result
        return f"{device}.{reg} ; {desc}"
    return ""


def get_device_info(device_id: str) -> Optional[DeviceDef]:
    """Get device definition by ID."""
    return DEVICES.get(device_id)


def list_devices() -> List[str]:
    """List all known device IDs."""
    return list(DEVICES.keys())


def get_lui_annotation(imm: int, platform: Optional[str] = None) -> Optional[str]:
    """
    Annotate a LUI immediate value if it corresponds to a known device.

    Args:
        imm: The 16-bit immediate value from LUI instruction
        platform: As in annotate_address

    Returns:
        Annotation string or None
    """
    upper_addr = imm << 16

    # Check known base addresses (IP22/IP24 - GIO architecture)
    if upper_addr == 0xbfa00000:
        return "MC base"
    elif upper_addr == 0xbfb80000:
        return "HPC3 base"
    elif upper_addr == 0xbfbd0000:
        return "IOC2 area"
    elif upper_addr == 0xbf0f0000:
        return "REX3 base"
    elif upper_addr == 0xbf000000:
        return "GIO64 GFX"
    elif upper_addr == 0xbf400000:
        return "GIO64 EXP0"
    elif upper_addr == 0xbf600000:
        return "GIO64 EXP1"
    elif upper_addr == 0xbfc00000:
        return "PROM base"
    elif upper_addr == 0xa0000000:
        return "KSEG1 base"
    elif upper_addr == 0x80000000:
        return "KSEG0 base"

    elif platform not in (None, "ip30"):
        return None

    # IP30 Octane addresses (Heart/Xbow architecture)
    elif upper_addr == 0x0ff00000:
        return "Heart base"
    elif upper_addr == 0x10000000:
        return "Xbow base"
    elif upper_addr == 0x0f000000:
        return "Bridge base"
    elif 0x90000000 <= upper_addr < 0xa0000000:
        widget = (upper_addr >> 24) & 0xf
        return f"XIO Widget {widget:x} (cached)"
    elif 0x10000000 <= upper_addr < 0x20000000:
        widget = (upper_addr >> 24) & 0xf
        return f"XIO Widget {widget:x} (uncached)"

    return None
