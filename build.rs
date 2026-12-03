/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    // Strip unused dynamic libraries (such as unreferenced libiconv pulled in by libc on macOS)
    // so binaries built inside Devbox/Nix do not retain absolute /nix/store/*.dylib references.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-link-arg-bins=-Wl,-dead_strip_dylibs");
    }
}
