// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The reset vector: copy the image from its load address to RAM, and its initialized data from
//! there to where it runs, set up a stack, enable the FP/SIMD unit and the exception vectors, and
//! enter Rust with the device tree address the VMM left in x0.
//!
//! Nothing here may use an absolute address before the copy: the code runs at the load address
//! (0) while it was linked to run at `RAM_BASE`. Literal-pool loads (`ldr xN, =sym`) are fine: the
//! pool is read PC-relative and holds link-time values.

use core::arch::global_asm;

global_asm!(
    r#"
    .section .text.boot, "ax"
    .global _start
_start:
    mov     x19, x0

    adr     x1, _start
    ldr     x2, =__image_start
    cmp     x1, x2
    b.eq    2f
    ldr     x3, =__image_end
1:  ldp     x4, x5, [x1], #16
    stp     x4, x5, [x2], #16
    cmp     x2, x3
    b.lo    1b
    dsb     sy
    ic      iallu
    dsb     sy
    isb
2:  ldr     x4, =3f
    br      x4

3:  ldr     x1, =__data_load
    ldr     x2, =__data_start
    ldr     x3, =__data_end
30: cmp     x2, x3
    b.hs    31f
    ldp     x4, x5, [x1], #16
    stp     x4, x5, [x2], #16
    b       30b

31: ldr     x1, =__bss_start
    ldr     x2, =__bss_end
4:  cmp     x1, x2
    b.hs    5f
    stp     xzr, xzr, [x1], #16
    b       4b

5:  ldr     x1, =__stack_top
    mov     sp, x1

    mrs     x1, CurrentEL
    lsr     x1, x1, #2
    ldr     x2, =exception_vectors
    cmp     x1, #2
    b.eq    6f
    msr     vbar_el1, x2
    mrs     x3, cpacr_el1
    orr     x3, x3, #(3 << 20)
    msr     cpacr_el1, x3
    b       7f
6:  msr     vbar_el2, x2
    mrs     x3, cptr_el2
    bic     x3, x3, #(1 << 10)
    msr     cptr_el2, x3
7:  isb

    mov     x0, x19
    bl      cardea_main
8:  wfi
    b       8b
"#
);

// Every exception is fatal before the OS runs: the firmware never takes interrupts, and a
// synchronous exception is a bug in it or in the image it ran. The vector saves the register
// file and hands it to `cardea_exception`.
global_asm!(
    r#"
    .macro VECTOR kind
    .balign 0x80
    sub     sp, sp, #(34 * 8)
    stp     x0, x1, [sp, #0]
    mov     x0, #\kind
    b       exception_common
    .endm

    .section .text
    .balign 0x800
    .global exception_vectors
exception_vectors:
    VECTOR 0
    VECTOR 1
    VECTOR 2
    VECTOR 3
    VECTOR 4
    VECTOR 5
    VECTOR 6
    VECTOR 7
    VECTOR 8
    VECTOR 9
    VECTOR 10
    VECTOR 11
    VECTOR 12
    VECTOR 13
    VECTOR 14
    VECTOR 15

exception_common:
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    add     x1, sp, #(34 * 8)
    stp     x30, x1, [sp, #240]
    mov     x1, sp
    bl      cardea_exception
9:  wfi
    b       9b
"#
);
