//! The process may open nothing more, so the resolver of the system cannot ask about a name.
//!
//! The limit holds for the whole process, so this file has only the one test.
#![cfg(all(target_os = "linux", target_env = "gnu", feature = "blocking"))]
use futures_lite::future::block_on;
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use straumr_http::socket::{DialContext, DialError, DialOptions, DialWaitObserver};

/// glibc says that there is no such name, which would mark a proxy as down.
#[test]
fn a_host_without_descriptors_does_not_say_that_a_name_is_missing() {
    let context = DialContext::new(DialOptions::default());
    let before = getrlimit(Resource::Nofile);
    let none = Rlimit {
        current: Some(3),
        maximum: before.maximum,
    };
    setrlimit(Resource::Nofile, none).unwrap();
    let found = block_on(context.resolve("name.invalid", 80, &DialWaitObserver::default()));
    setrlimit(Resource::Nofile, before).unwrap();
    match found.unwrap_err() {
        DialError::Local(error) => {
            let code = rustix::io::Errno::MFILE.raw_os_error();
            assert_eq!(error.raw_os_error(), Some(code), "{error:?}");
        }
        other => panic!("{other:?}"),
    }
}
