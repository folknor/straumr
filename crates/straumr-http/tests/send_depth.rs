//! Whoever spawns a request has the compiler see that its future is `Send`, down to the last type
//! in it, and that gives up at 128 types within each other. What an application wraps
//! around a request counts too. So this crate is built with a limit that is a good deal lower: if
//! it no longer compiles, a type of the client has got more within it, and a trait object in
//! the right place is the remedy, not a higher limit here.
#![recursion_limit = "96"]
#![cfg(feature = "tokio")]

use straumr_http::{Client, Request, Result};

/// As deep as an application may well have it.
async fn one(client: Client, request: Request) -> Result<Vec<u8>> {
    client.send(request).await?.bytes().await
}
async fn two(client: Client, request: Request) -> Result<Vec<u8>> {
    one(client, request).await
}

#[test]
fn a_request_can_be_spawned() {
    fn spawned<F: Future + Send + 'static>(_: F) {}
    let client = Client::try_tokio(straumr_http::Config::default()).unwrap();
    spawned(two(client, Request::get("http://a.test/").unwrap()));
}
