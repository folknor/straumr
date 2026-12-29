//! Keep the compiler and target of the test build available to CPU tests.
//! No environment settings are exported to the rest of the workspace.
use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let rustc = env::var("RUSTC").expect("the compiler path must be Unicode");
    let version = Command::new(&rustc)
        .arg("-vV")
        .output()
        .unwrap_or_else(|e| panic!("querying {rustc:?}: {e}"));
    assert!(version.status.success(), "{rustc:?} -vV: {version:?}");
    fs::write(out.join("compiler"), rustc).unwrap();
    fs::write(out.join("identity"), version.stdout).unwrap();
    for name in ["TARGET", "CARGO_CFG_TARGET_FEATURE"] {
        fs::write(out.join(name), env::var(name).unwrap()).unwrap();
    }
}
