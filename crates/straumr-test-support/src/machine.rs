//! A machine with known trusted roots.
use std::{env, path::Path};
use straumr_test_base::pem::TEST_ROOT;
use straumr_test_wait::child;

/// Windows and macOS have their own trust, which nobody replaces for a test.
const OWN_TRUST: bool = cfg!(any(windows, target_os = "macos"));

pub fn bundle(command: &mut child::Invocation<'_>, file: &Path) {
    command.env("SSL_CERT_FILE", file);
    command.env("SSL_CERT_DIR", env::join_paths(["", ""]).unwrap());
}

fn configured(file: &Path) -> bool {
    env::var_os("SSL_CERT_FILE").as_deref() == Some(file.as_os_str())
        && env::var_os("SSL_CERT_DIR") == Some(env::join_paths(["", ""]).unwrap())
}

/// Select file trust even on systems with a separate platform verifier.
pub fn with_bundle(test: &str, file: &Path, check: impl FnOnce()) {
    let case = child::Case::new(test, "bundle");
    if let Some(entered) = case.enter() {
        assert!(configured(file), "unexpected trust settings for {test}");
        check();
        entered.complete();
    } else {
        let mut command = case.command();
        bundle(&mut command, file);
        command.run();
    }
}

/// Proof that the test runs with the fixture bundle, or the platform's own
/// trust on Windows and macOS. A custom bundle cannot produce this proof.
pub struct TestMachine(());

impl TestMachine {
    pub fn check(&self) {
        assert!(OWN_TRUST || configured(TEST_ROOT.as_ref()));
    }
}

/// The borrow ends with the test, even on systems with platform trust.
pub fn on_test_machine(name: &str, test: impl FnOnce(&TestMachine)) {
    let run = || test(&TestMachine(()));
    if OWN_TRUST {
        run();
    } else {
        with_bundle(name, TEST_ROOT.as_ref(), run);
    }
}

#[test]
fn a_test_machine_has_the_test_root_alone() {
    on_test_machine(
        "machine::a_test_machine_has_the_test_root_alone",
        |machine| {
            machine.check();
            if !OWN_TRUST {
                assert!(Path::new(TEST_ROOT).is_file());
                let dirs = env::var_os("SSL_CERT_DIR").unwrap();
                assert_eq!(env::split_paths(&dirs).count(), 2);
                assert!(env::split_paths(&dirs).all(|dir| dir.as_os_str().is_empty()));
            }
        },
    );
}
