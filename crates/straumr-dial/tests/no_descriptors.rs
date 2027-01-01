//! How the resolver and the root loader report an exhausted descriptor table.
//!
//! The limit holds for the whole process, so the test runs in a child.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
use futures_lite::future::block_on;
use straumr_dial::socket::{DialContext, DialError, DialOptions, DialWaitObserver};
use straumr_test_base::limits::without_descriptors;

// glibc says that there is no such name, which would mark a proxy as down.
straumr_test_wait::isolated_test!(
    a_host_without_descriptors_does_not_say_that_a_name_is_missing,
    exercise
);

fn exercise() {
    let context = DialContext::new(DialOptions::default());
    let found = without_descriptors(|| {
        block_on(context.resolve("name.invalid", 80, &DialWaitObserver::default()))
    });
    match DialError::from(found.unwrap_err()) {
        error @ DialError::Local(_) => {
            let code = rustix::io::Errno::MFILE.raw_os_error();
            assert_eq!(error.raw_os_error(), Some(code), "{error:?}");
        }
        other => panic!("{other:?}"),
    }
}

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
straumr_test_wait::isolated_test!(a_root_file_needs_a_descriptor_too, roots);

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
fn roots() {
    use straumr_dial::tls::{TlsSetupError, TlsSetupFault};
    use straumr_pki::{
        InstalledRootsReason, LoadStop, RootCertStore, RootPlan, RootSetting, RootSourceIndex,
    };
    let file = std::env::current_exe().unwrap();
    let dir = file.parent().unwrap().to_path_buf();
    for (plan, setting) in [
        (
            RootPlan::with_overrides(Some(&file), Some(&[])).unwrap(),
            RootSetting::File,
        ),
        (
            RootPlan::with_overrides(None, Some(&[dir]))
                .unwrap()
                .without_bundle(),
            RootSetting::Dirs,
        ),
    ] {
        let error = without_descriptors(|| plan.load(&mut RootCertStore::new())).unwrap_err();
        assert!(
            matches!(error.reason(), InstalledRootsReason::Stopped(LoadStop::Exhausted {
        named: Some((got, RootSourceIndex(0))), ..
    }) if *got == setting)
        );
        assert_eq!(
            error.shortage().unwrap().raw_os_error(),
            Some(rustix::io::Errno::MFILE.raw_os_error())
        );
        let error = TlsSetupError::Roots(error.into());
        assert_eq!(error.fault(), TlsSetupFault::Local);
        assert_eq!(
            straumr_dial::ConnectError::setup(error).kind(),
            straumr_dial::ErrorKind::Local(straumr_dial::LocalKind::Tls)
        );
    }
    let missing = RootPlan::with_overrides(Some(&file.join("missing")), Some(&[])).unwrap();
    let error = missing.load(&mut RootCertStore::new()).unwrap_err();
    assert_eq!(
        TlsSetupError::Roots(error.into()).fault(),
        TlsSetupFault::Policy
    );
}
