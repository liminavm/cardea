// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! Reporting an exception taken by the firmware or by an image running under it.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::{at_el2, read_sysreg};
use crate::println;
use crate::virtio::gpu;
use cardea_gfx::Notice;

/// The report has started on what reads the firmware's state: the image's name, the display.
static DESCRIBED: AtomicBool = AtomicBool::new(false);

const KINDS: [&str; 4] = ["synchronous", "IRQ", "FIQ", "SError"];
const ORIGINS: [&str; 4] = [
    "current EL, SP0",
    "current EL",
    "lower EL, AArch64",
    "lower EL, AArch32",
];

#[unsafe(no_mangle)]
extern "C" fn cardea_exception(kind: u64, regs: *const u64) -> ! {
    let (esr, elr, far, spsr) = if at_el2() {
        (
            read_sysreg!("esr_el2"),
            read_sysreg!("elr_el2"),
            read_sysreg!("far_el2"),
            read_sysreg!("spsr_el2"),
        )
    } else {
        (
            read_sysreg!("esr_el1"),
            read_sysreg!("elr_el1"),
            read_sysreg!("far_el1"),
            read_sysreg!("spsr_el1"),
        )
    };
    let k = kind as usize;
    println!(
        "cardea: {} exception from {}: ESR {esr:#x} (EC {:#x}) ELR {elr:#x} FAR {far:#x} SPSR {spsr:#x}",
        KINDS[k % 4],
        ORIGINS[(k / 4) % 4],
        esr >> 26
    );
    // SAFETY: the vector saved x0..x30 and the interrupted SP in a 32-entry frame.
    let regs = unsafe { core::slice::from_raw_parts(regs, 32) };
    for (i, pair) in regs[..30].chunks(2).enumerate() {
        println!(
            "  x{:<2} {:#018x}  x{:<2} {:#018x}",
            i * 2,
            pair[0],
            i * 2 + 1,
            pair[1]
        );
    }
    println!("  x30 {:#018x}  sp  {:#018x}", regs[30], regs[31]);
    // Last, and once: the image may have scribbled on what this reads, and fault again.
    if !DESCRIBED.swap(true, Ordering::Relaxed) {
        crate::efi::image::describe_address(elr);
        show(elr);
    }
    crate::halt()
}

/// Say on the display that the boot stopped, and whose code stopped it: the report above is on
/// the serial line, which the person at the screen does not see.
fn show(elr: u64) {
    let (start, end) = crate::image_range();
    let mut n = Notice::new();
    n.line(format_args!("This machine could not start."));
    n.line(format_args!(""));
    if (start..end).contains(&elr) {
        n.line(format_args!("The firmware crashed."));
    } else {
        n.line(format_args!("The boot loader crashed."));
    }
    crate::efi::image::with_running_file(|file| {
        n.line(format_args!("It was started from {file}"));
    });
    n.line(format_args!(""));
    n.line(format_args!("It stopped at address {elr:#x}."));
    n.line(format_args!("The serial console has the full report."));
    gpu::show_notice(&n);
}
