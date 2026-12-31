//! A machine with known trusted roots.
use crate::child;
use std::{env, path::Path, process::Command};

pub const TEST_ROOT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../straumr-tls/testdata/ed25519_refusal_root.pem"
);

/// Windows and macOS have their own trust, which nobody replaces for a test.
const OWN_TRUST: bool = cfg!(any(windows, target_os = "macos"));

pub fn bundle(command: &mut Command, file: &Path) {
    command
        .env("SSL_CERT_FILE", file)
        .env("SSL_CERT_DIR", env::join_paths(["", ""]).unwrap());
}

fn configured(file: &Path) -> bool {
    env::var_os("SSL_CERT_FILE").as_deref() == Some(file.as_os_str())
        && env::var_os("SSL_CERT_DIR") == Some(env::join_paths(["", ""]).unwrap())
}

/// Select file trust even on systems with a separate platform verifier.
pub fn with_bundle(test: &str, file: &Path, check: impl FnOnce()) {
    if child::enter(test, "bundle") {
        assert!(configured(file), "unexpected trust settings for {test}");
        check();
        child::complete(test, "bundle");
    } else {
        let mut command = child::command(test, "bundle");
        bundle(&mut command, file);
        child::run(&mut command, test, "bundle");
    }
}

/// Run with a known bundle unless the platform chooses trust itself.
pub fn on_test_machine(name: &str, test: impl FnOnce()) {
    if OWN_TRUST {
        test();
    } else {
        with_bundle(name, TEST_ROOT.as_ref(), test);
    }
}

/// Keep the TLS dependency in the calling test and check the machine at use.
#[macro_export]
macro_rules! test_trust {
    ($roots:expr) => {{
        assert!($crate::is_test_machine());
        ::straumr_pki::SystemTrust::with_extra_roots($roots).unwrap()
    }};
}

pub fn is_test_machine() -> bool {
    OWN_TRUST || configured(TEST_ROOT.as_ref())
}

#[test]
fn a_test_machine_has_the_test_root_alone() {
    on_test_machine("machine::a_test_machine_has_the_test_root_alone", || {
        assert!(is_test_machine());
        if !OWN_TRUST {
            assert!(Path::new(TEST_ROOT).is_file());
            let dirs = env::var_os("SSL_CERT_DIR").unwrap();
            assert_eq!(env::split_paths(&dirs).count(), 2);
            assert!(env::split_paths(&dirs).all(|dir| dir.as_os_str().is_empty()));
        }
    });
}
