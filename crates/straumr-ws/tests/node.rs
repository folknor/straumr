//! Exercise both echo drivers with Node's built-in WebSocket client.

use std::{
    net::{TcpListener, TcpStream},
    process::Child,
    time::{Duration, Instant},
};

use straumr_test_support::{Peer, accept_until, require_peer};

const LIMIT: Duration = Duration::from_secs(20);

fn client() -> (Child, TcpStream) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut child = require_peer("node")
        .args(["--input-type=module", "-e", include_str!("node.mjs")])
        .arg(listener.local_addr().unwrap().port().to_string())
        .spawn()
        .unwrap();
    let stream = accept_until(&listener, Instant::now() + LIMIT).unwrap_or_else(|error| {
        let ended = (child.kill(), child.wait());
        panic!("Node WebSocket client failed to connect: {error}, {ended:?}");
    });
    (child, stream)
}

#[test]
fn blocking_echo() {
    let (mut child, stream) = client();
    let mut ws = straumr_ws::blocking::accept(Peer::new(stream, LIMIT).into_timed()).unwrap();
    loop {
        match ws.read() {
            Ok(message) if message.is_data() => ws.send(&message).unwrap(),
            Ok(_) => {}
            Err(straumr_ws::Error::Closed) => break,
            Err(error) => panic!("{error:?}"),
        }
    }
    // The client's close event waits for the end of the TCP connection.
    drop(ws);
    assert!(child.wait().unwrap().success());
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_echo() {
    let (mut child, stream) = client();
    stream.set_nonblocking(true).unwrap();
    let stream = tokio::net::TcpStream::from_std(stream).unwrap();
    tokio::time::timeout(LIMIT, async {
        let mut ws = straumr_ws::tokio::accept(stream).await.unwrap();
        while let Some(message) = ws.recv().await {
            let message = message.unwrap();
            if message.is_data() {
                ws.send(message).await.unwrap();
            }
        }
        ws.finish().await.unwrap();
    })
    .await
    .unwrap();
    assert!(child.wait().unwrap().success());
}
