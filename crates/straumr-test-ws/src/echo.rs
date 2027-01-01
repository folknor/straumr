//! The same echo servers face the wire tests and the live Node client.
use std::net::TcpStream;
use straumr_test_host::Peer;
use straumr_test_wait::{patience, woken_within};

pub fn blocking(stream: TcpStream) {
    let mut ws = straumr_ws::blocking::accept(Peer::new(stream, patience()).into_timed()).unwrap();
    loop {
        match ws.read() {
            Ok(message) if message.is_data() => ws.send(&message).unwrap(),
            Ok(_) => {}
            Err(straumr_ws::Error::Closed) => break,
            Err(error) => panic!("{error:?}"),
        }
    }
}

pub fn on_tokio(stream: TcpStream) {
    crate::dial::runtime().block_on(serve(stream));
}

async fn serve(stream: TcpStream) {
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
}
