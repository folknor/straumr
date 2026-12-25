//! A machine with known trusted roots.

use std::process::Command;

const MACHINE: &str = "STRAUMR_TEST_MACHINE";
/// Windows and macOS have their own trust, which nobody replaces for a test.
const OWN_TRUST: bool = cfg!(any(windows, target_os = "macos"));

/// Runs a test on a machine whose only installed root is one that nobody signs with here, so
/// that it needs no bundle. On Windows and macOS it just runs. Elsewhere it runs again in a
/// process of its own, since the environment is where a machine's roots are named.
///
/// `test` has to be a closure in the test function itself: the name of the test is taken from
/// that of its type.
pub fn on_test_machine<F: FnOnce()>(test: F) {
    let path = std::any::type_name::<F>();
    let name = path
        .strip_suffix("::{{closure}}")
        .and_then(|path| path.split_once("::"))
        .map_or(path, |(_, name)| name);
    if OWN_TRUST || std::env::var_os(MACHINE).is_some_and(|running| running == name) {
        return test();
    }
    let root = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../straumr-tls/testdata/ed25519_refusal_root.pem"
    );
    let run = Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(MACHINE, name)
        .env("SSL_CERT_FILE", root)
        // A list that names no directory.
        .env("SSL_CERT_DIR", ":")
        .output()
        .unwrap();
    let [out, err] = [&run.stdout, &run.stderr].map(|text| String::from_utf8_lossy(text));
    // A name that no test has is a success too.
    let ran = out.contains("test result: ok. 1 passed; 0 failed; 0 ignored;");
    assert!(run.status.success() && ran, "{name}: {out}{err}");
}

/// Whether the roots here are known, or the system decides itself.
pub fn is_test_machine() -> bool {
    OWN_TRUST || std::env::var_os(MACHINE).is_some()
}

#[test]
fn a_test_machine_has_the_test_root_alone() {
    on_test_machine(|| {
        assert!(is_test_machine());
        if !OWN_TRUST {
            let root = std::env::var_os("SSL_CERT_FILE").unwrap();
            assert!(std::path::Path::new(&root).is_file());
            assert_eq!(std::env::var_os("SSL_CERT_DIR").unwrap(), ":");
        }
    });
}

/// A closure further in gives a name that no test has, which must not pass for success.
#[test]
fn a_test_that_did_not_run_there_fails_here() {
    if !OWN_TRUST {
        let nested = || on_test_machine(|| {});
        assert!(std::panic::catch_unwind(nested).is_err());
    }
}
