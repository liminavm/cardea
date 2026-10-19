// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Device register access, always as one plain load or store of the register's width.
//!
//! A volatile access lets the compiler pick the instruction. It may pick a sign-extending load
//! (`ldrsb`, `ldrsh`) when only the sign bit matters to the code after it, which a hypervisor
//! emulating the access must honour (libkrun did not); or a load or store with base-register
//! writeback (`str wzr, [x8, #0x70]!`), which reports no instruction syndrome, so no hypervisor
//! can emulate it at all. edk2's IoLib uses fixed instructions for the same reasons.
//!
//! Every address passed here is a device register the machine description names (the device
//! tree's `reg` ranges and libkrun's fixed windows), which `arch::enable_mmu` maps as Device
//! memory: a load or store there reaches the device and touches no memory Rust owns.

use core::arch::asm;

pub fn read8(addr: u64) -> u8 {
    let v: u32;
    // SAFETY: a single load from a device register (module doc); `readonly` and `nostack`
    // hold, and only `v` is written.
    unsafe {
        asm!("ldrb {v:w}, [{a}]", a = in(reg) addr, v = out(reg) v, options(nostack, readonly))
    };
    v as u8
}

pub fn read16(addr: u64) -> u16 {
    let v: u32;
    // SAFETY: a single load from a device register (module doc); `readonly` and `nostack`
    // hold, and only `v` is written.
    unsafe {
        asm!("ldrh {v:w}, [{a}]", a = in(reg) addr, v = out(reg) v, options(nostack, readonly))
    };
    v as u16
}

pub fn read32(addr: u64) -> u32 {
    let v: u32;
    // SAFETY: a single load from a device register (module doc); `readonly` and `nostack`
    // hold, and only `v` is written.
    unsafe {
        asm!("ldr {v:w}, [{a}]", a = in(reg) addr, v = out(reg) v, options(nostack, readonly))
    };
    v
}

pub fn write8(addr: u64, v: u8) {
    // SAFETY: a single store to a device register (module doc); no Rust memory is touched.
    unsafe { asm!("strb {v:w}, [{a}]", a = in(reg) addr, v = in(reg) v as u32, options(nostack)) };
}

pub fn write32(addr: u64, v: u32) {
    // SAFETY: a single store to a device register (module doc); no Rust memory is touched.
    unsafe { asm!("str {v:w}, [{a}]", a = in(reg) addr, v = in(reg) v, options(nostack)) };
}
