//! Exercise both echo drivers with Node's built-in WebSocket client.

use std::{
    net::{TcpListener, TcpStream},
    process::Child,
    time::Instant,
};

use straumr_test_host::{Peer, accept_until};
#[cfg(feature = "tokio")]
use straumr_test_support::woken_within;
use straumr_test_support::{patience, test_peer};

fn client() -> Option<(Child, TcpStream)> {
    let node = test_peer(straumr_test_support::HostTool::Node)?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut child = node
        .command()
        .args(["--input-type=module", "-e", include_str!("node.mjs")])
        .arg(listener.local_addr().unwrap().port().to_string())
        .spawn()
        .unwrap();
    let stream = accept_until(&listener, Instant::now() + patience()).unwrap_or_else(|error| {
        let ended = (child.kill(), child.wait());
        panic!("Node WebSocket client failed to connect: {error}, {ended:?}");
    });
    Some((child, stream))
}

#[test]
fn blocking_echo() {
    let Some((mut child, stream)) = client() else {
        return;
    };
    let mut ws = straumr_ws::blocking::accept(Peer::new(stream, patience()).into_timed()).unwrap();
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
    let Some((mut child, stream)) = client() else {
        return;
    };
    stream.set_nonblocking(true).unwrap();
    let stream = tokio::net::TcpStream::from_std(stream).unwrap();
    woken_within(patience(), async {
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
