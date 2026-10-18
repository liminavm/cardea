// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
