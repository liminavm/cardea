// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The CPU: exception level, the generic timer's counter, and the identity-mapped MMU.
//!
//! The firmware runs at EL1, or at EL2 when the VMM offers nested virtualisation (libkrun then
//! enters at EL2 with HCR_EL2.E2H clear, so the EL2 registers keep their non-VHE layouts). It
//! hands the OS the exception level it was entered at.

use core::arch::asm;

macro_rules! read_sysreg {
    ($reg:literal) => {{
        let v: u64;
        // SAFETY: reading a system register has no effect on memory; every register named
        // at a call site is readable at the exception level the firmware runs at.
        unsafe { core::arch::asm!(concat!("mrs {}, ", $reg), out(reg) v, options(nomem, nostack)) };
        v
    }};
}

macro_rules! write_sysreg {
    ($reg:literal, $v:expr) => {{
        let v: u64 = $v;
        // SAFETY: the call sites write the timer and MMU registers this module owns, with the
        // values the architecture defines for them; none of them moves memory Rust holds.
        unsafe { core::arch::asm!(concat!("msr ", $reg, ", {}"), in(reg) v, options(nomem, nostack)) };
    }};
}

pub(crate) use read_sysreg;

pub fn current_el() -> u64 {
    (read_sysreg!("CurrentEL") >> 2) & 3
}

pub fn at_el2() -> bool {
    current_el() == 2
}

/// The counter the firmware times with. At EL2 the virtual counter is offset by CNTVOFF_EL2,
/// which the firmware does not own, so it reads the physical one there.
pub fn counter() -> u64 {
    if at_el2() {
        read_sysreg!("cntpct_el0")
    } else {
        read_sysreg!("cntvct_el0")
    }
}

pub fn counter_frequency() -> u64 {
    read_sysreg!("cntfrq_el0")
}

pub fn micros() -> u64 {
    let f = counter_frequency().max(1);
    (counter() as u128 * 1_000_000 / f as u128) as u64
}

pub fn delay_us(us: u64) {
    let f = counter_frequency().max(1);
    let end = counter().saturating_add((us as u128 * f as u128 / 1_000_000) as u64);
    while counter() < end {
        core::hint::spin_loop();
    }
}

pub fn dsb() {
    // SAFETY: a barrier; it orders accesses and changes no state.
    unsafe { asm!("dsb sy", options(nostack)) };
}

pub fn isb() {
    // SAFETY: a barrier; it orders accesses and changes no state.
    unsafe { asm!("isb", options(nostack)) };
}

pub fn wfe() {
    // SAFETY: waits for an event; it changes no state.
    unsafe { asm!("wfe", options(nomem, nostack)) };
}

/// Sleep for up to `us` microseconds, or until an event. The VMM parks a vCPU in WFI until its
/// virtual timer's deadline (libkrun's WFx trap honours CNTV only while it is enabled and
/// unmasked); interrupts stay masked in PSTATE, so the timer wakes the CPU without being taken,
/// and is disabled again before returning.
///
/// At EL2 Hypervisor.framework never fires the EL1 virtual timer, so a WFI there could sleep
/// for good: the firmware polls instead, in short steps.
pub fn idle(us: u64) {
    if at_el2() {
        delay_us(us.min(100));
        return;
    }
    let f = counter_frequency().max(1);
    let now = read_sysreg!("cntvct_el0");
    let deadline = now + (us as u128 * f as u128 / 1_000_000) as u64;
    write_sysreg!("cntv_cval_el0", deadline);
    write_sysreg!("cntv_ctl_el0", 1);
    isb();
    // SAFETY: waits for an interrupt; with interrupts masked the timer only wakes the CPU.
    unsafe { core::arch::asm!("wfi", options(nomem, nostack)) };
    write_sysreg!("cntv_ctl_el0", 0);
    isb();
}

/// Make freshly written code visible to instruction fetch (after loading an image).
pub fn sync_icache(start: u64, len: u64) {
    let ctr = read_sysreg!("ctr_el0");
    let dline = 4u64 << ((ctr >> 16) & 0xf);
    let iline = 4u64 << (ctr & 0xf);
    let end = start + len;
    let mut a = start & !(dline - 1);
    while a < end {
        // SAFETY: cache maintenance by address over the image just written; it changes no
        // data, only where it is visible.
        unsafe { asm!("dc cvau, {}", in(reg) a, options(nostack)) };
        a += dline;
    }
    dsb();
    let mut a = start & !(iline - 1);
    while a < end {
        // SAFETY: as for `dc cvau`: it invalidates instruction-cache lines, no data.
        unsafe { asm!("ic ivau, {}", in(reg) a, options(nostack)) };
        a += iline;
    }
    dsb();
    isb();
}

/// MAIR attribute indices.
const ATTR_DEVICE: u64 = 0;
const ATTR_NORMAL: u64 = 1;
/// Attr0: Device-nGnRnE (0x00); Attr1: Normal, inner and outer write-back (0xff).
const MAIR: u64 = 0xff << 8;

const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE: u64 = 1 << 1;
const DESC_AF: u64 = 1 << 10;
const DESC_SH_INNER: u64 = 3 << 8;
const DESC_PXN: u64 = 1 << 53;
const DESC_UXN: u64 = 1 << 54;

const GIB: u64 = 1 << 30;
const MIB2: u64 = 1 << 21;

#[repr(C, align(4096))]
struct Table([u64; 512]);

/// L0 covers 512 GiB per entry; two L1 tables cover the 1 TiB of IPA libkrun lays out (RAM up to
/// 1022 GiB); the first GiB is split into 2 MiB blocks by one L2 table, because the firmware
/// image, the variable store and the ACPI window live there between MMIO devices.
static mut L0: Table = Table([0; 512]);
static mut L1: [Table; 2] = [Table([0; 512]), Table([0; 512])];
static mut L2_LOW: Table = Table([0; 512]);

/// The low region holding firmware-owned memory (flash or loaded image, variable store, ACPI
/// tables); everything else in the first GiB is MMIO.
pub const LOW_NORMAL_END: u64 = 0x0800_0000;

fn block(addr: u64, normal: bool) -> u64 {
    let attrs = if normal {
        (ATTR_NORMAL << 2) | DESC_SH_INNER
    } else {
        (ATTR_DEVICE << 2) | DESC_PXN | DESC_UXN
    };
    addr | attrs | DESC_AF | DESC_VALID
}

/// Identity-map the address space: RAM as write-back normal memory, the rest as device memory,
/// and turn the MMU and caches on. Must run before anything uses atomics or exclusive loads
/// (which need cacheable memory) and before the heap.
pub fn enable_mmu(ram_start: u64, ram_end: u64) {
    // SAFETY: runs once, single-threaded, before anything else references the tables.
    unsafe {
        let l0 = &mut *core::ptr::addr_of_mut!(L0);
        let l1 = &mut *core::ptr::addr_of_mut!(L1);
        let l2 = &mut *core::ptr::addr_of_mut!(L2_LOW);
        for (i, e) in l2.0.iter_mut().enumerate() {
            let a = i as u64 * MIB2;
            *e = block(a, a < LOW_NORMAL_END);
        }
        for (t, table) in l1.iter_mut().enumerate() {
            for (i, e) in table.0.iter_mut().enumerate() {
                let a = (t as u64 * 512 + i as u64) * GIB;
                *e = if a == 0 {
                    (l2 as *const Table as u64) | DESC_TABLE | DESC_VALID
                } else {
                    block(a, a + GIB > ram_start && a < ram_end)
                };
            }
        }
        l0.0[0] = (&l1[0] as *const Table as u64) | DESC_TABLE | DESC_VALID;
        l0.0[1] = (&l1[1] as *const Table as u64) | DESC_TABLE | DESC_VALID;
    }

    // RAM that does not start or end on a GiB boundary would be mapped past its end as normal
    // memory; that is harmless for a VM, where nothing is behind it.
    let pa_range = read_sysreg!("id_aa64mmfr0_el1") & 0xf;
    let ttbr = core::ptr::addr_of!(L0) as u64;
    // 48-bit VA, 4 KiB granule, inner-shareable write-back walks.
    let t0 = 16 | (1 << 8) | (1 << 10) | (3 << 12);
    dsb();
    if at_el2() {
        write_sysreg!("mair_el2", MAIR);
        write_sysreg!(
            "tcr_el2",
            t0 | (pa_range.min(5) << 16) | (1 << 23) | (1 << 31)
        );
        write_sysreg!("ttbr0_el2", ttbr);
        isb();
        // SAFETY: invalidates stale translations before the MMU is turned on; the identity map
        // keeps every address Rust uses where it was.
        unsafe { asm!("tlbi alle2", "dsb sy", "isb", options(nostack)) };
        let sctlr = read_sysreg!("sctlr_el2");
        // M, C, I on; A (alignment check) and WXN off.
        write_sysreg!(
            "sctlr_el2",
            (sctlr | 1 | (1 << 2) | (1 << 12)) & !((1 << 1) | (1 << 19))
        );
    } else {
        write_sysreg!("mair_el1", MAIR);
        // EPD1: no TTBR1 walks.
        write_sysreg!("tcr_el1", t0 | (1 << 23) | (pa_range.min(5) << 32));
        write_sysreg!("ttbr0_el1", ttbr);
        isb();
        // SAFETY: as for `tlbi alle2`, at EL1.
        unsafe { asm!("tlbi vmalle1", "dsb sy", "isb", options(nostack)) };
        let sctlr = read_sysreg!("sctlr_el1");
        write_sysreg!(
            "sctlr_el1",
            (sctlr | 1 | (1 << 2) | (1 << 12)) & !((1 << 1) | (1 << 19))
        );
    }
    isb();
}

/// The identity map as `cardea_mmu` sees it.
pub fn mmu() -> cardea_mmu::Mmu {
    cardea_mmu::Mmu {
        root: core::ptr::addr_of!(L0) as u64,
        regime: if at_el2() {
            cardea_mmu::Regime::El2
        } else {
            cardea_mmu::Regime::El1
        },
        normal: ATTR_NORMAL,
    }
}

/// Write `new` over the live translation entry at `entry` with the MMU off: break-before-make
/// for an entry that may map the code doing it, the stack, or the table it sits in (as edk2's
/// `ArmReplaceLiveTranslationEntry` does). The firmware is identity-mapped, so every address
/// here is the same with the MMU off; nothing between turning it off and back on touches memory
/// but the entry, and interrupts stay masked.
///
/// The entry's line is cleaned and invalidated before, so no dirty copy can overwrite the store
/// later, and invalidated after, so no clean copy filled speculatively in between hides it.
pub fn replace_live(entry: u64, new: u64) {
    if at_el2() {
        // SAFETY: `entry` is a translation table entry (`cardea_mmu` hands only those over) and
        // `new` maps the same memory; the sequence touches no other memory.
        unsafe {
            asm!(
                "mrs {daif}, daif",
                "msr daifset, #0xf",
                "dc civac, {e}",
                "dsb sy",
                "mrs {s}, sctlr_el2",
                "bic {t}, {s}, #1",
                "msr sctlr_el2, {t}",
                "isb",
                "str {n}, [{e}]",
                "dmb sy",
                "dc ivac, {e}",
                "dsb sy",
                "tlbi alle2is",
                "dsb ish",
                "msr sctlr_el2, {s}",
                "isb",
                "msr daif, {daif}",
                e = in(reg) entry,
                n = in(reg) new,
                s = out(reg) _,
                t = out(reg) _,
                daif = out(reg) _,
                options(nostack),
            )
        };
    } else {
        // SAFETY: as above, at EL1.
        unsafe {
            asm!(
                "mrs {daif}, daif",
                "msr daifset, #0xf",
                "dc civac, {e}",
                "dsb sy",
                "mrs {s}, sctlr_el1",
                "bic {t}, {s}, #1",
                "msr sctlr_el1, {t}",
                "isb",
                "str {n}, [{e}]",
                "dmb sy",
                "dc ivac, {e}",
                "dsb sy",
                "tlbi vmalle1is",
                "dsb ish",
                "msr sctlr_el1, {s}",
                "isb",
                "msr daif, {daif}",
                e = in(reg) entry,
                n = in(reg) new,
                s = out(reg) _,
                t = out(reg) _,
                daif = out(reg) _,
                options(nostack),
            )
        };
    }
}

/// Make changed permissions and access flags in the live tables take effect.
pub fn flush_tlb() {
    if at_el2() {
        // SAFETY: TLB maintenance; it changes no memory.
        unsafe {
            asm!(
                "dsb ishst",
                "tlbi alle2is",
                "dsb ish",
                "isb",
                options(nostack)
            )
        };
    } else {
        // SAFETY: as above, at EL1.
        unsafe {
            asm!(
                "dsb ishst",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                options(nostack)
            )
        };
    }
}

/// Hypervisor or secure monitor call with the SMCCC register convention.
/// At EL2 an HVC would be taken by the firmware itself, so the call is always an SMC there.
pub fn smccc(use_hvc: bool, fid: u32, a1: u64, a2: u64, a3: u64) -> u64 {
    let use_hvc = use_hvc && !at_el2();
    let mut x0 = fid as u64;
    // SAFETY: an SMCCC call; the hypervisor or monitor clobbers only x0-x3, which are declared,
    // and does not write memory the firmware owns (PSCI calls take no buffers).
    unsafe {
        if use_hvc {
            asm!("hvc #0", inout("x0") x0, inout("x1") a1 => _, inout("x2") a2 => _,
                 inout("x3") a3 => _, options(nostack));
        } else {
            asm!("smc #0", inout("x0") x0, inout("x1") a1 => _, inout("x2") a2 => _,
                 inout("x3") a3 => _, options(nostack));
        }
    }
    x0
}
