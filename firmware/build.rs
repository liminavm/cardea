// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-arg-bins=-T{dir}/link.ld");
    println!("cargo:rerun-if-changed=link.ld");

    // The boot logo is the builder's choice: CARDEA_LOGO names a BMP to embed, and without it
    // the firmware shows none.
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("logo.bmp");
    println!("cargo:rerun-if-env-changed=CARDEA_LOGO");
    let logo = match std::env::var("CARDEA_LOGO") {
        Ok(path) if !path.is_empty() => {
            println!("cargo:rerun-if-changed={path}");
            std::fs::read(&path).unwrap_or_else(|e| panic!("CARDEA_LOGO={path}: {e}"))
        }
        _ => Vec::new(),
    };
    std::fs::write(out, logo).unwrap();
}
