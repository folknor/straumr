#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
//! What `basic` and `bearer` of a request allocate for a login is never freed with it in
//! there, as long as nobody has begun to write the request out for a connection.
//!
//! One test only: it sees every block that the whole binary frees.
use straumr_http::{BlockingClient, Config, ConnectStage, Request, http::HeaderValue};
use straumr_test_support::{
    ClosedPort,
    freed::{Freed, search},
};

#[global_allocator]
static ALLOCATOR: Freed = Freed;

const USER: &str = "Maximiliana-Featherstonehaugh";
const PASSWORD: &str = "correct-horse-battery-staple-9731";
const TOKEN: &str = "access-token-5512-abcdef";
/// `USER:PASSWORD` in Base64, as another program wrote it.
const LOGIN: &str =
    "TWF4aW1pbGlhbmEtRmVhdGhlcnN0b25laGF1Z2g6Y29ycmVjdC1ob3JzZS1iYXR0ZXJ5LXN0YXBsZS05NzMx";

fn value(request: &Request) -> &HeaderValue {
    let value = &request.headers["authorization"];
    assert!(value.is_sensitive());
    value
}

#[test]
fn a_login_that_was_not_sent_is_never_freed_unwiped() {
    assert!(
        std::panic::catch_unwind(|| search(vec![], || {
            search(vec![], || ());
        }))
        .is_err()
    );
    assert!(std::panic::catch_unwind(|| search(vec![], || panic!("worker"))).is_err());
    assert_eq!(search(vec![], || ()), None);

    straumr_test_support::child::isolated(
        "a_login_that_was_not_sent_is_never_freed_unwiped",
        exercise,
    );
}

fn exercise() {
    let closed = ClosedPort::new();
    let url = format!("http://{}/", closed.address());
    let get = || Request::get(&url).unwrap();
    let markers = || {
        [
            USER,
            PASSWORD,
            TOKEN,
            &LOGIN[..24],
            &LOGIN[LOGIN.len() - 24..],
        ]
        .map(|text| text.as_bytes().to_vec())
        .to_vec()
    };

    let request = get().basic(USER, PASSWORD).unwrap();
    assert_eq!(value(&request), &format!("Basic {LOGIN}"));
    let request = get().bearer(TOKEN).unwrap();
    assert_eq!(value(&request), &format!("Bearer {TOKEN}"));
    // What takes a copy without wiping it is found.
    let plain = || drop(get().header("authorization", TOKEN).unwrap());
    assert_eq!(search(markers(), plain), Some(2));

    let client = BlockingClient::try_new(Config::default()).unwrap();
    let work = || {
        // One replaces the other, and a clone outlives the request.
        let request = get().basic(USER, PASSWORD).unwrap().bearer(TOKEN).unwrap();
        let clone = value(&request).clone();
        drop(request);
        drop(clone);
        // Values that no field can have.
        assert!(
            get()
                .bearer(concat!("access-token-5512-abcdef", "\n"))
                .is_err()
        );
        assert!(
            get()
                .basic(USER, concat!("correct-horse-battery-staple-9731", "\n"))
                .is_err()
        );
        for request in [get().basic(USER, PASSWORD), get().bearer(TOKEN)] {
            let error = client.send(request.unwrap()).err().unwrap();
            assert_eq!(error.connect_stage(), Some(ConnectStage::Dial), "{error:?}");
        }
    };
    let found = search(markers(), work);
    assert_eq!(found, None, "freed with the marker of this number");
}
