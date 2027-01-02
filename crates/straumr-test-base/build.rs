//! Unit tests of downstream crates also need the program. Cargo's
//! CARGO_BIN_EXE is confined to integration tests of the owning package.
// path: Share the child compiler options with the program fixture tests.
#[path = "src/program/flags.rs"]
mod flags;

use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=src/program");
    // Cargo checks the bin target itself under Clippy, including when it
    // builds std from source. A separate rustc would lack that sysroot
    // and would need a target linker. Invalidate this decision before tests.
    println!("cargo::rustc-check-cfg=cfg(linked_test_child)");
    println!("cargo::rerun-if-env-changed=CLIPPY_ARGS");
    if env::var_os("CLIPPY_ARGS").is_some() {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut compiler = vec![env::var_os("RUSTC").unwrap()];
    for name in ["RUSTC_WORKSPACE_WRAPPER", "RUSTC_WRAPPER"] {
        if let Some(wrapper) = env::var_os(name).filter(|s| !s.is_empty()) {
            compiler.insert(0, wrapper);
        }
    }
    let mut command = Command::new(&compiler[0]);
    command
        .args(&compiler[1..])
        .args(["--edition=2024", "--target"])
        .arg(env::var_os("TARGET").unwrap());
    if let Some(linker) = env::var_os("RUSTC_LINKER") {
        let mut flag = std::ffi::OsString::from("linker=");
        flag.push(linker);
        command.arg("-C").arg(flag);
    }
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap();
    let status = command
        .args(flags::child_flags(&flags))
        .args([
            "--crate-name",
            "straumr_child",
            "src/program/peer.rs",
            "--out-dir",
        ])
        .arg(out)
        .status()
        .unwrap();
    assert!(status.success(), "building test child: {status}");
    println!("cargo::rustc-cfg=linked_test_child");
}
