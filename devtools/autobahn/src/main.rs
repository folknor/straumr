//! The peer that the Autobahn TestSuite's cases test, in either role and with
//! either driver. `devtools/autobahn/run.py`, in the
//! repository, is the other side.
//!
//! ```sh
//! autobahn server blocking 9001     # echoes; then: run.py CASES server 127.0.0.1 9001
//! autobahn client tokio 9002        # after: run.py CASES client 9002
//! ```

use std::{
    error::Error,
    net::{TcpListener, TcpStream},
    thread,
};

use straumr_ws::{
    AcceptPolicy, ClientHandshake, ConnectionOptions, Limits, Message, blocking, tokio as ws,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// The 9.x cases send up to 16 MiB and expect it back, not a limit.
fn limits() -> Limits {
    Limits::new()
        .try_with_max_frame(64 << 20)
        .unwrap()
        .with_max_message(64 << 20)
        .with_max_output(64 << 20)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [role, driver, port] = &args[..] else {
        return Err("usage: autobahn server|client blocking|tokio PORT".into());
    };
    let port: u16 = port.parse()?;
    let runtime = tokio::runtime::Runtime::new()?;
    match (role.as_str(), driver.as_str()) {
        ("server", "blocking") => blocking_server(port),
        ("server", "tokio") => runtime.block_on(tokio_server(port)),
        ("client", "blocking") => blocking_client(port),
        ("client", "tokio") => runtime.block_on(tokio_client(port)),
        _ => Err("usage: autobahn server|client blocking|tokio PORT".into()),
    }
}

fn blocking_echo<S: straumr_host::stream::BoundedIo>(mut ws: blocking::WebSocket<S>) {
    while let Ok(message) = ws.read() {
        if message.is_data() && ws.send(&message).is_err() {
            break;
        }
    }
}

#[expect(
    clippy::print_stdout,
    reason = "announce the listening port to the test driver"
)]
fn blocking_server(port: u16) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    println!("listening {}", listener.local_addr()?.port());
    std::io::Write::flush(&mut std::io::stdout())?;
    let policy =
        AcceptPolicy::new().with_connection(ConnectionOptions::new().with_limits(limits()));
    for stream in listener.incoming() {
        let stream = stream?;
        // Only for speed. macOS refuses it if the client has gone already.
        #[expect(clippy::disallowed_methods, reason = "a refusal is no failure")]
        drop(stream.set_nodelay(true));
        let policy = policy.clone();
        let _ = thread::spawn(move || {
            let Ok(stream) = blocking::TimedSocket::new(stream) else {
                return;
            };
            if let Ok((ws, _)) = blocking::accept_with(stream, &policy) {
                blocking_echo(ws);
            }
        });
    }
    Ok(())
}

async fn tokio_echo(mut ws: ws::WebSocket<tokio::net::TcpStream>) {
    while let Some(Ok(message)) = ws.recv().await {
        if message.is_data() && ws.send(message).await.is_err() {
            break;
        }
    }
    drop(ws.finish().await);
}

#[expect(
    clippy::print_stdout,
    reason = "announce the listening port to the test driver"
)]
async fn tokio_server(port: u16) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    println!("listening {}", listener.local_addr()?.port());
    std::io::Write::flush(&mut std::io::stdout())?;
    let policy =
        AcceptPolicy::new().with_connection(ConnectionOptions::new().with_limits(limits()));
    loop {
        let (stream, _) = listener.accept().await?;
        // Only for speed. macOS refuses it if the client has gone already.
        #[expect(clippy::disallowed_methods, reason = "a refusal is no failure")]
        drop(stream.set_nodelay(true));
        let policy = policy.clone();
        drop(tokio::spawn(async move {
            if let Ok((ws, _)) = ws::accept_with(stream, &policy).await {
                tokio_echo(ws).await;
            }
        }));
    }
}

fn count(message: &Message) -> Result<usize> {
    Ok(message.as_text().ok_or("no count")?.parse()?)
}

fn blocking_client(port: u16) -> Result<()> {
    let host = format!("127.0.0.1:{port}");
    let open = |path: &str| -> Result<blocking::WebSocket<blocking::TimedSocket>> {
        let stream = TcpStream::connect(&host)?;
        #[expect(clippy::disallowed_methods, reason = "the run ends without its server")]
        stream.set_nodelay(true)?;
        let stream = blocking::TimedSocket::new(stream)?;
        let handshake = ClientHandshake::template()
            .with_connection(ConnectionOptions::new().with_limits(limits()));
        Ok(blocking::connect_with(
            stream,
            straumr_ws::Destination::new(&host, path).unwrap(),
            &handshake,
        )?
        .0)
    };
    let cases = count(&open("/count")?.read()?)?;
    for n in 0..cases {
        blocking_echo(open(&format!("/case?n={n}"))?);
    }
    blocking_echo(open("/done")?);
    Ok(())
}

async fn tokio_client(port: u16) -> Result<()> {
    let host = format!("127.0.0.1:{port}");
    let open = async |path: &str| -> Result<ws::WebSocket<tokio::net::TcpStream>> {
        let stream = tokio::net::TcpStream::connect(&host).await?;
        #[expect(clippy::disallowed_methods, reason = "the run ends without its server")]
        stream.set_nodelay(true)?;
        let handshake = ClientHandshake::template()
            .with_connection(ConnectionOptions::new().with_limits(limits()));
        Ok(ws::connect_with(
            stream,
            straumr_ws::Destination::new(&host, path).unwrap(),
            &handshake,
        )
        .await?
        .0)
    };
    let cases = count(&open("/count").await?.recv().await.ok_or("closed")??)?;
    for n in 0..cases {
        tokio_echo(open(&format!("/case?n={n}")).await?).await;
    }
    tokio_echo(open("/done").await?).await;
    Ok(())
}
