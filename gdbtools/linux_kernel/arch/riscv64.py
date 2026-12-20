"""riscv64: the kernel half.  See gdbtools.common.arch.riscv64 for the rest."""

import os
import json
import struct
import gdb
import re

from ...common.runtime import *
from ..physmem import *
from ...common.arch.riscv64 import Riscv64Common
from .base import KernelArch


# Trap causes, transcribed from arch/riscv/include/asm/csr.h (EXC_* when scause's
# interrupt bit is clear, IRQ_* when it is set).  The two lists share numbers and
# mean different things, which is why the reading is given the whole register:
# naming cause 5 "load access fault" during a timer interrupt would be a confident
# lie.  A code no header names prints as its number alone.
_RV_EXC = {
    0: "instruction address misaligned",
    1: "instruction access fault",
    2: "illegal instruction",
    3: "breakpoint",
    4: "load address misaligned",
    5: "load access fault",
    6: "store address misaligned",
    7: "store access fault",
    8: "ecall from U",
    9: "ecall from HS",
    10: "ecall from VS",
    12: "instruction page fault",
    13: "load page fault",
    15: "store page fault",
    18: "software check",
    20: "instruction guest page fault",
    21: "load guest page fault",
    22: "virtual instruction",
    23: "store guest page fault",
}
_RV_IRQ = {
    1: "S software",
    2: "VS software",
    3: "M software",
    5: "S timer",
    6: "VS timer",
    7: "M timer",
    9: "S external",
    10: "VS external",
    11: "M external",
    12: "S guest external",
    13: "PMU overflow",
}


def _rv_cause(code, whole):
    """Name a trap cause, picking the list the interrupt bit selects.

    A wholly zero scause/mcause says nothing.  Unlike arm64, whose EC 0 is named
    "unknown reason" by the architecture, riscv cause 0 is a real code -- instruction
    address misaligned -- so decoding a register that no trap has written yet would
    announce that exception at every stop of a clean boot.  Stay silent there; a real
    misaligned-fetch trap leaves sepc and stval set alongside it."""
    if whole is None or whole == 0:
        return ""
    return (_RV_IRQ if (whole >> 63) & 1 else _RV_EXC).get(code, "")


_ELF64_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
_ELF64_PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
_ELF_LOAD_SEGMENT = 1
_ELF_EXTENDED_PROGRAM_COUNT = 0xFFFF
_ELF64_LITTLE_ENDIAN = b"\x7fELF\x02\x01\x01"
_ELF_TYPE_EXECUTABLE = 2
_ELF_TYPE_SHARED = 3
_ELF_MACHINE_RISCV = 243


class Riscv64(Riscv64Common, KernelArch):
    entry_symbol = "_start"
    entry_break_kind = "sw"  # entry executes in place; sw bp is reliable
    entry_magic = (0x05435352, 0x38)  # RISCV_IMAGE_MAGIC2 "RSC\x05" at _start+0x38
    dtb_pointer_reg = "a1"  # SBI leaves the DTB PA in a1 at _start
    return_reg = "ra"  # x1; head calls via jal, so ra = ret addr

    def _read_elf_header(self, elf):
        data = elf.read(_ELF64_HEADER.size)
        if len(data) != _ELF64_HEADER.size:
            return None
        header = _ELF64_HEADER.unpack(data)
        ident, kind, machine, version, entry = header[:5]
        if (
            ident.startswith(_ELF64_LITTLE_ENDIAN)
            and kind in (_ELF_TYPE_EXECUTABLE, _ELF_TYPE_SHARED)
            and machine == _ELF_MACHINE_RISCV
            and version == 1
            and self._is_va(entry)
        ):
            return header
        return None

    def elf_image_base(self, path):
        """Read the link address of Linux's ENTRY(_start) without a DWARF lookup."""
        if not path:
            return None
        try:
            with open(path, "rb") as elf:
                header = self._read_elf_header(elf)
        except OSError:
            return None
        return header[4] if header else None

    def elf_image_contains(self, path, addr):
        """Check a link address against the loadable RISC-V kernel segments."""
        if not path:
            return None
        try:
            with open(path, "rb") as elf:
                header = self._read_elf_header(elf)
                if header is None:
                    return None
                offset, size, count = header[5], header[9], header[10]
                length = size * count
                if (
                    offset < _ELF64_HEADER.size
                    or size != _ELF64_PROGRAM_HEADER.size
                    or count in (0, _ELF_EXTENDED_PROGRAM_COUNT)
                    or offset + length > os.fstat(elf.fileno()).st_size
                ):
                    return None
                elf.seek(offset)
                table = elf.read(length)
        except OSError:
            return None
        if len(table) != length:
            return None
        segments = [
            (va, va + length)
            for kind, _, _, va, _, _, length, _ in _ELF64_PROGRAM_HEADER.iter_unpack(table)
            if kind == _ELF_LOAD_SEGMENT and self._is_va(va) and 0 < length <= MASK + 1 - va
        ]
        if not segments:
            return None
        return any(lo <= addr < hi for lo, hi in segments)

    def _is_va(self, addr):
        # Kernel high half for ANY satp mode (Sv39 >=0xFFFFFFC0.., Sv48 >=0xFFFF8000..,
        # Sv57 >=0xFF000000..).  All sit at/above -2^56; guest physical is far below,
        # so this single threshold classifies every mode without catching a phys addr.
        return addr >= 0xFF00000000000000

    def detect_kaslr_slide(self, sess):
        # riscv64: the global `struct kernel_mapping kernel_map` (.data) holds
        #   kernel_map.virt_addr = runtimeVA(_start)      (arch/riscv/mm/init.c)
        # so slide = virt_addr - linkVA(_start).  Read virt_addr's VALUE at its
        # INVARIANT physical address (kernel_map is .data: PA = linkVA + offset),
        # via `monitor xp` -- non-circular.  The field offset comes from DWARF,
        # because it is NOT a constant: kernel versions disagree.
        #   6.12            asm-offsets.s:  ->KERNEL_MAP_VIRT_ADDR 8
        #   6.18, mainline  asm-offsets.s:  ->KERNEL_MAP_VIRT_ADDR 0
        # The old `fallback = 8` was therefore right for 6.12 and silently wrong
        # for 6.18 and mainline -- it would read `size` instead of `virt_addr` and
        # return a slide that is plausible and false.  With no DWARF the offset can be
        # injected; with neither, the answer is that it is unknown.
        km = symval("kernel_map")
        link_start = sess.link_entry_va()  # robust image-base link VA (ET_DYN/PIE-safe)
        if km is None or link_start is None or sess.offset is None:
            return None
        foff = evi("(unsigned long long)&((struct kernel_mapping*)0)->virt_addr")
        if foff is None:
            foff = config.get("RISCV_KERNEL_MAP_VIRT_OFF")
            if foff is None:
                LOG.add(
                    "riscv kaslr: struct kernel_mapping has no DWARF here and "
                    "GDBTOOLS_RISCV_KERNEL_MAP_VIRT_OFF is unset"
                )
                print(
                    "[%s] cannot locate kernel_map.virt_addr: this vmlinux carries no "
                    "DWARF for struct kernel_mapping, and the field offset is not a "
                    "constant across versions (8 on 6.12, 0 on mainline).\n"
                    "      Build with CONFIG_DEBUG_INFO, set "
                    "GDBTOOLS_RISCV_KERNEL_MAP_VIRT_OFF to the value in this build's\n"
                    "      arch/riscv/kernel/asm-offsets.s (KERNEL_MAP_VIRT_ADDR), or "
                    "give the slide directly with `kearly kaslr <hex>`." % NAME
                )
                return None
            print("[%s] riscv kaslr: using injected kernel_map.virt_addr offset %d" % (NAME, foff))
        link_km = (km - sess.kaslr_slide) & MASK
        va = read_phys_u64((link_km + sess.offset + foff) & MASK)
        if va is None or not self._is_va(va):
            return None
        return (va - link_start) & MASK

    def find_mmu_enable(self, sess):
        """`csrw satp, rsN` inside relocate_enable_mmu -- writing satp.MODE is what
        turns translation on.  Encoding is csrrw x0, satp(0x180), rs1 =
        0x18001073 | (rs1 << 15), so a masked compare finds it regardless of which
        register the compiler picked.  The FIRST match is the trampoline switch --
        the instruction after which the next fetch traps to stvec."""
        if sess.offset is None:
            return None
        CSRW_SATP, RS1 = 0x18001073, 0xFFF07FFF
        rem = symval("relocate_enable_mmu")
        if rem is None:
            return None
        link = sess._link_va(rem)
        if link is None:
            return None
        base = (link + sess.offset) & MASK
        for k in range(48):
            w = read_phys_u32((base + 4 * k) & MASK)
            if w is None:
                break
            if (w & RS1) == CSRW_SATP:
                return {
                    "pa": (base + 4 * k) & MASK,
                    "link": (link + 4 * k) & MASK,
                    "desc": "relocate_enable_mmu+0x%x: csrw satp  (next fetch traps to stvec)" % (4 * k),
                }
        return None

    def find_crossing(self, sess):
        # riscv's crossing is trap-mediated (csrw satp loads trampoline_pg_dir, which
        # maps only the high VA, trapping to stvec=virt(1f)) -- awkward to anchor on
        # directly.  But head.S does `call setup_vm` (head.S:311) BEFORE `call
        # relocate_enable_mmu` (head.S:315), and setup_vm writes kernel_map.virt_addr
        # to its FINAL value (mm/init.c:1129).  So at relocate_enable_mmu's entry the
        # primary is still MMU-off (physical) yet the slide is already readable via
        # detect_kaslr_slide (kernel_map.virt_addr).  Break there; let detect read it.
        if sess.offset is None:
            return None
        rem = symval("relocate_enable_mmu")
        if rem is None:
            return None
        link_rem = sess._link_va(rem)
        if link_rem is None:
            return None
        return {
            "pa": (link_rem + sess.offset) & MASK,
            "reg": None,
            "stepi": False,
            "target_link": None,
            "land": "relocate_enable_mmu",
            "detect_fallback": True,
            "desc": "relocate_enable_mmu entry (post setup_vm, MMU-off)",
        }

    # This kernel's own top-level tables across the setup_vm / relocate window.
    pt_root_symbols = ("swapper_pg_dir", "trampoline_pg_dir", "early_pg_dir")

    def _translation_probe(self):
        # satp.MODE (bits 63:60) is both the enable bit and the shape selector:
        # 0 is Bare, meaning no translation at all.  Unlike arm64 and x86 there is
        # no separate enable flag to fall out of step with the base register, so
        # the gate and the root come from the same read.
        #
        # Read through the shared chain rather than evi() alone: a stub that hides
        # satp from the register set but answers `monitor info registers` would
        # otherwise leave the gate unknown while pt_base() reads the value fine.
        satp, src = self.read_ctrl("satp")
        if satp is None:
            return ("unknown", "none", None, "satp did not answer (no gdb register, no QEMU monitor)")
        mode = (satp >> 60) & 0xF
        if mode == 0:
            return ("off", src, "Bare", "satp=0x%x -> MODE=0 (Bare: no address translation)" % satp)
        info = self._SATP_MODE.get(mode)
        if info is None:
            return ("unknown", src, None, "satp=0x%x -> MODE=%d, which is not a mode this build decodes" % (satp, mode))
        return ("on", src, info[0], "satp=0x%x -> MODE=%d (%s)" % (satp, mode, info[0]))

    def auto_calibrate(self, sess):
        # A physical pc does not say where the image starts; refuse (see base).
        pc = reg("pc")
        if pc is None or not self._is_va(pc):
            return None
        # Attached post-MMU (pc is a VA): kernel_map.va_kernel_pa_offset = VA - PA
        # for the kernel image, so PA-VA = -that.  Read at the LINK address: right
        # for an unslid kernel; under KASLR that address is normally unmapped.
        for sym in ("kernel_map.va_kernel_pa_offset", "va_kernel_pa_offset"):
            v = evi(sym)
            if v:
                return (-v) & MASK
        return None

    def sysreg(self, name):
        v = evi("$" + name)
        if v is not None:
            return v
        return monitor_reg(name)

    ctx_sysregs = ("satp", "sstatus", "stvec", "sepc", "scause", "stval", "sie", "sip", "sscratch")
    ctx_inline_sysregs = ("satp", "sstatus", "stvec", "sepc")

    def context_summary(self, sess):
        s = evi("$satp")
        mode = (s >> 60) & 0xF if s is not None else None
        mmu = "?" if s is None else (("on(mode=%d)" % mode) if mode else "off")
        return "MMU=%s  satp=%s sstatus=%s stvec=%s sepc=%s" % (
            mmu,
            _h(s),
            _h(evi("$sstatus")),
            _h(evi("$stvec")),
            _h(evi("$sepc")),
        )

    # stvec (trap vector), sepc (exception PC), sscratch (kernel ptr), stval
    # (faulting addr) hold addresses -> telescope.  satp is NOT an address (top
    # nibble is MODE) -> decode and surface the page-table base it encodes.
    addr_sysregs = frozenset(("stvec", "sepc", "sscratch", "stval"))

    def decode_sysreg(self, name, value):
        n = name.lower()
        if n == "satp":
            mode = (value >> 60) & 0xF
            modes = {0: "Bare(off)", 8: "Sv39", 9: "Sv48", 10: "Sv57", 11: "Sv64"}
            ppn = value & ((1 << 44) - 1)
            return "MODE=%d (%s)  PPN=0x%x  (PT@0x%x)" % (mode, modes.get(mode, "?"), ppn, ppn << 12)
        if n == "sstatus":
            spp = (value >> 8) & 1
            return "SIE=%d SPIE=%d  SPP=%d (%s)  SUM=%d MXR=%d" % (
                (value >> 1) & 1,
                (value >> 5) & 1,
                spp,
                "S" if spp else "U",
                (value >> 18) & 1,
                (value >> 19) & 1,
            )
        return None

    # --- page-table walk (Sv39 / Sv48 / Sv57, 4KB pages, 9-bit stride) ----
    pagewalk_supported = True
    _SATP_MODE = {8: ("Sv39", 3, 30), 9: ("Sv48", 4, 39), 10: ("Sv57", 5, 48)}

    def pt_config_probe(self):
        """Shape from satp.MODE, with no table root needed.  On riscv the mode
        field carries both facts, so this succeeds exactly when translation is
        on -- there is no separate enable bit that could disagree."""
        satp, _ = self.read_ctrl("satp")
        if satp is None:
            self._ptcfg = {}
            return False
        info = self._SATP_MODE.get((satp >> 60) & 0xF)
        if info is None:
            self._ptcfg = {}
            return False
        name, nlevels, top_shift = info
        self._ptcfg = {"name": name, "nlevels": nlevels, "top_shift": top_shift, "probed": True}
        return True

    def pt_base_raw(self, va):
        """satp's PPN as it reads right now.  On riscv MODE==0 already means
        "no translation", so a raw read here is only ever informational."""
        satp, _ = self.read_ctrl("satp")
        if satp is None:
            return None
        ppn = satp & ((1 << 44) - 1)
        return None if ppn == 0 else ("satp PPN 0x%x" % ppn, ppn << 12)

    def pt_base(self, va):
        ts = self.translation_state()
        if not ts or ts.get("state") != "on":
            return None
        satp, _ = self.read_ctrl("satp")
        if satp is None or not self.pt_config_probe():
            return None
        ppn = satp & ((1 << 44) - 1)
        return ("satp %s (PPN 0x%x)" % (self._ptcfg["name"], ppn), ppn << 12)

    def pt_levels(self):
        c = getattr(self, "_ptcfg", None) or {"nlevels": 3}
        n = c["nlevels"]
        return ["L%d" % (n - 1 - i) for i in range(n)]

    def pt_index(self, va, level):
        c = self._ptcfg
        shift = c["top_shift"] - level * 9
        return ((va >> shift) & 0x1FF, shift)

    def pt_decode(self, pte, level, shift, nlevels):
        if not (pte & 1):  # V=0
            return ("invalid", None, None, "")
        r, w, x = (pte >> 1) & 1, (pte >> 2) & 1, (pte >> 3) & 1
        u, g, a, d = (pte >> 4) & 1, (pte >> 5) & 1, (pte >> 6) & 1, (pte >> 7) & 1
        ppn = (pte >> 10) & ((1 << 44) - 1)
        phys = ppn << 12
        if not (r or x):  # pointer PTE -> next table
            return ("table", phys, None, "")
        perm = "".join(c if b else "-" for c, b in (("R", r), ("W", w), ("X", x)))
        attrs = "%s %s%s%s%s" % (perm, "U" if u else "S", " G" if g else "", " A" if a else "", " D" if d else "")
        leaf_base = phys & ~((1 << shift) - 1)
        return (("page" if level == nlevels - 1 else "block"), None, leaf_base, attrs)

    def pt_config_desc(self):
        c = getattr(self, "_ptcfg", None)
        if not c:
            return "paging shape not probed (satp unread)"
        return "%s, %d-level, 4KB pages" % (c["name"], c["nlevels"])

    # --- mmview support (single satp root; VA sign-extended per satp MODE) ---
    def pt_make_va(self, low, prefix):
        c = getattr(self, "_ptcfg", {}) or {}
        signbit = c.get("top_shift", 30) + 8  # Sv39->38, Sv48->47, Sv57->56
        if low & (1 << signbit):
            low |= (~((1 << (signbit + 1)) - 1)) & MASK
        return low & MASK

    def pt_dump_roots(self):
        rep = symval("_start_kernel") or symval("_start") or symval("_stext") or 0
        return [("kernel  satp", rep, 0)]

    def kernel_va_floor(self):
        c = getattr(self, "_ptcfg", {}) or {}
        vb = c.get("top_shift", 30) + 9  # Sv39->39, Sv48->48, Sv57->57
        return (~((1 << (vb - 1)) - 1)) & MASK

    va_landmarks = (
        ("_start", "image entry (_start)"),
        ("_start_kernel", "S-mode kernel entry"),
        ("_stext", ".text start"),
        ("_etext", ".text end"),
        ("__init_begin", "__init start"),
        ("__init_end", "__init end (freed)"),
        ("_end", "kernel image end"),
        ("swapper_pg_dir", "kernel PGD (satp)"),
        ("trampoline_pg_dir", "trampoline PGD"),
        ("init_task", "init task_struct"),
    )

    # --- system registers the early-boot asm touches, and their bit fields ----
    #
    # Names come from the csr* operands in arch/riscv/kernel/head.S and entry.S of
    # both trees under test, resolved through the CSR_* aliases in asm/csr.h: Linux
    # builds S-mode by default, so CSR_STATUS is sstatus and CSR_TVEC is stvec, but
    # CONFIG_RISCV_M_MODE makes the same source name the m* registers, so both
    # halves are listed and whichever the target answers for is what shows.  Bit
    # positions and cause codes are transcribed from asm/csr.h.
    entry_sysregs = (
        "satp",
        "sstatus",
        "stvec",
        "sepc",
        "scause",
        "stval",
        "sscratch",
        "sie",
        "sip",
        "scounteren",
        "senvcfg",
        "mstatus",
        "mtvec",
        "mepc",
        "mcause",
        "mtval",
        "mscratch",
        "mie",
        "mip",
        "medeleg",
        "mideleg",
        "mhartid",
        "misa",
        "priv",
        "pmpcfg0",
        "pmpaddr0",
    )
    # riscv has no separate flags register: the condition state lives in the
    # instruction stream, and the mask bits are fields of sstatus/mstatus, which are
    # already listed above.
    flags_reg = None

    _RV_XLEN = {1: "32-bit", 2: "64-bit", 3: "128-bit"}
    _RV_TVEC_MODE = {0: "direct", 1: "vectored"}
    _RV_EXTRA = (("MODE", 1, 0, _RV_TVEC_MODE),)

    _SSTATUS = (
        ("SIE", 1, 1, {0: "S interrupts masked", 1: "S interrupts enabled"}),
        ("SPIE", 5, 5, None),
        ("UBE", 6, 6, None),
        ("SPP", 8, 8, {0: "trap came from U", 1: "trap came from S"}),
        ("VS", 10, 9, {0: "off", 1: "initial", 2: "clean", 3: "dirty"}),
        ("FS", 14, 13, {0: "off", 1: "initial", 2: "clean", 3: "dirty"}),
        ("XS", 16, 15, {0: "off", 1: "initial", 2: "clean", 3: "dirty"}),
        ("SUM", 18, 18, {0: "S cannot touch U pages", 1: "S may touch U pages"}),
        ("UXL", 33, 32, _RV_XLEN),
        ("SD", 63, 63, None),
    )
    _MSTATUS = _SSTATUS + (
        ("MIE", 3, 3, {0: "M interrupts masked", 1: "M interrupts enabled"}),
        ("MPIE", 7, 7, None),
        ("MPP", 12, 11, {0: "U", 1: "S", 3: "M"}),
    )

    sysreg_fields = {
        # SATP_MODE_SHIFT is 60 on rv64 and SATP_ASID_SHIFT is 44 (asm/csr.h).  PPN
        # is bits[43:0] and is a page number, not an address, so it is left to the
        # value rather than printed as a field that looks like one.
        "satp": (
            ("ASID", 59, 44, None),
            ("MODE", 63, 60, {0: "bare (no translation)", 8: "Sv39", 9: "Sv48", 10: "Sv57"}),
        ),
        "sstatus": _SSTATUS,
        "mstatus": _MSTATUS,
        "stvec": _RV_EXTRA,
        "mtvec": _RV_EXTRA,
        "scause": (
            ("CODE", 62, 0, lambda v, whole: _rv_cause(v, whole)),
            ("INTERRUPT", 63, 63, {0: "exception", 1: "interrupt"}),
        ),
        "mcause": (
            ("CODE", 62, 0, lambda v, whole: _rv_cause(v, whole)),
            ("INTERRUPT", 63, 63, {0: "exception", 1: "interrupt"}),
        ),
        "sie": (("SSIE", 1, 1, None), ("STIE", 5, 5, None), ("SEIE", 9, 9, None)),
        "sip": (("SSIP", 1, 1, None), ("STIP", 5, 5, None), ("SEIP", 9, 9, None)),
        "mie": (
            ("SSIE", 1, 1, None),
            ("MSIE", 3, 3, None),
            ("STIE", 5, 5, None),
            ("MTIE", 7, 7, None),
            ("SEIE", 9, 9, None),
            ("MEIE", 11, 11, None),
        ),
        "mip": (
            ("SSIP", 1, 1, None),
            ("MSIP", 3, 3, None),
            ("STIP", 5, 5, None),
            ("MTIP", 7, 7, None),
            ("SEIP", 9, 9, None),
            ("MEIP", 11, 11, None),
        ),
        "scounteren": (("CY", 0, 0, None), ("TM", 1, 1, None), ("IR", 2, 2, None)),
        "misa": (("MXL", 63, 62, _RV_XLEN),),
        "priv": (("PRIV", 1, 0, {0: "U-mode", 1: "S-mode", 3: "M-mode"}),),
    }

    census = (
        ("satp", "W", "translation", "enable/switch Sv39/48/57 paging (root PPN + MODE)"),
        ("stvec", "W", "trap-setup", "early trap vector (post-satp landing, spin, handle_exception)"),
        ("sepc", "RW", "trap-setup", "trap PC (saved on entry, written on return)"),
        ("scause", "R", "trap-setup", "trap cause (irq vs exception dispatch)"),
        ("stval", "R", "trap-setup", "trap value / faulting address"),
        ("sstatus", "RW", "status-control", "clear FS/VS to trap FPU/Vector; SUM/SIE on trap"),
        ("fcsr", "W", "status-control", "zero FP control/status after clearing f0-f31"),
        ("vcsr", "RW", "status-control", "reset vector control/status"),
        ("sie", "W", "interrupt", "mask all interrupts on boot entry"),
        ("sip", "W", "interrupt", "clear all pending interrupts on boot entry"),
        ("sscratch", "RW", "misc", "kernel/user tp save slot (0 = in-kernel marker)"),
        ("misa", "R", "feature-id", "probe F/D (FPU) and V (Vector) ISA bits [M-mode]"),
        ("mhartid", "R", "feature-id", "this hart's ID (M-mode, no SBI) [M-mode]"),
        ("pmpaddr0", "W", "misc", "PMP entry-0 address = all memory (NAPOT) [M-mode]"),
        ("pmpcfg0", "W", "misc", "PMP entry-0 config = RWX NAPOT [M-mode]"),
    )
