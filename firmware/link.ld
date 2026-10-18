/*
 * SPDX-License-Identifier: MIT
 * Copyright © 2026 Gustavo Noronha Silva
 *
 * The image is loaded at address 0 (where a VMM puts a firmware: libkrun's FIRMWARE_START, QEMU
 * virt's flash) and copies itself to RAM_BASE before running Rust code, so every section's load
 * address is its offset in the file and its run address is RAM_BASE + offset.
 *
 * RAM_BASE sits 2 MiB into RAM: the first 2 MiB hold the device tree and the SMBIOS tables the
 * VMM wrote there.
 */

ENTRY(_start)

RAM_BASE = 0x40200000;

SECTIONS
{
    . = RAM_BASE;
    __image_start = .;

    .text : AT(ADDR(.text) - RAM_BASE) {
        KEEP(*(.text.boot))
        *(.text .text.*)
    }

    /* Runtime code and data each start on a 64 KiB runtime granule (UEFI 2.10 §2.3.6.1). */
    . = ALIGN(65536);
    __text_end = .;

    .rodata : AT(ADDR(.rodata) - RAM_BASE) {
        *(.rodata .rodata.*)
    }

    .data : AT(ADDR(.data) - RAM_BASE) {
        *(.data .data.*)
        *(.got .got.*)
    }

    . = ALIGN(16);
    __image_end = .;

    .bss (NOLOAD) : {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    . = ALIGN(4096);
    __stack_bottom = .;
    . += 0x40000;
    __stack_top = .;
    . = ALIGN(65536);
    __firmware_end = .;

    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame_hdr)
    }
}
