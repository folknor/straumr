//! The allocator observes every thread, so run the check in a child process.
#![cfg(all(feature = "web", any(target_arch = "x86_64", target_arch = "aarch64")))]

use straumr_server::{
    Method,
    web::{Request, headers},
};
use straumr_test_support::freed::{Freed, search};

#[global_allocator]
static ALLOCATOR: Freed = Freed;

straumr_test_support::isolated_test!(decoded_logins_are_wiped_on_success_and_failure, exercise);

fn exercise() {
    let user = b"account-781923";
    let password = b"password-493812";
    let login = [user.as_slice(), b":", password].concat();
    for (suffix, extra, valid) in [
        (b"".as_slice(), "", true),
        (b"\xff", "", false),
        (b"\n", "", false),
        (b"", "=", false),
    ] {
        let token = straumr_base::base64::encode(&[login.as_slice(), suffix].concat());
        let request = Request::build(Method::GET, "/")
            .header("host", "localhost")
            .header("authorization", format!("Basic {token}{extra}"))
            .body("")
            .unwrap();
        let found = search(vec![user.to_vec(), password.to_vec()], || {
            let result = headers::basic(&request.head());
            if valid {
                assert!(result.unwrap().unwrap().password_matches(password));
            } else {
                assert!(result.is_err());
            }
        });
        assert_eq!(found, None);
    }
}
