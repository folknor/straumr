//! The process may open nothing more, so the resolver of the system cannot ask about a name.
//!
//! The limit holds for the whole process, so this file has only the one test.
#![cfg(all(target_os = "linux", target_env = "gnu", feature = "blocking"))]
use futures_lite::future::block_on;
use straumr_http::socket::{DialContext, DialError, DialOptions, DialWaitObserver};
use straumr_test_support::limits::without_descriptors;

/// glibc says that there is no such name, which would mark a proxy as down.
#[test]
fn a_host_without_descriptors_does_not_say_that_a_name_is_missing() {
    straumr_test_support::child::isolated(
        "a_host_without_descriptors_does_not_say_that_a_name_is_missing",
        exercise,
    );
}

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
