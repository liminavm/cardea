/*
 * SPDX-License-Identifier: MIT
 * Copyright © 2026 Gustavo Noronha Silva
 *
 * The image is loaded at address 0 (where a VMM puts a firmware: libkrun's FIRMWARE_START, QEMU
 * virt's flash) and copies itself to RAM_BASE before running Rust code, so every section's load
 * address is its offset in the file and its run address is RAM_BASE + offset. The exception is
 * .data, which runs from a copy outside the image: the image in RAM is the file, byte for byte,
 * for as long as the firmware runs, and that is what is measured into PCR 0.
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

    . = ALIGN(16);
    __data_load = .;
    __image_end = __data_load + SIZEOF(.data);

    /* The copy starts a page of its own, so nothing that writes it writes the image's last page. */
    . = ALIGN(__image_end, 4096);

    .data : AT(__data_load - RAM_BASE) {
        __data_start = .;
        *(.data .data.*)
        *(.got .got.*)
        . = ALIGN(16);
        __data_end = .;
    }
    ASSERT(__data_start >= __image_end, "the firmware would write to the image it measures")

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
