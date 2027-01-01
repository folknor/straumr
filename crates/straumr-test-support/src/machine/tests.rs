use super::*;

#[test]
fn a_test_machine_has_the_test_root_alone() {
    on_test_machine(
        "machine::tests::a_test_machine_has_the_test_root_alone",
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
