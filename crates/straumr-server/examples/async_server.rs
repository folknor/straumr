#[path = "support/upgrade.rs"]
mod upgrade;

use std::{future::pending, io};
use straumr_server::web::{App, runtime::Server};
use straumr_ws as ws;
use tokio::net::TcpListener;

const ADDRESS: &str = "127.0.0.1:8081";

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let listener = TcpListener::bind(ADDRESS).await?;
    let mut app = App::default();
    upgrade::echo_route(&mut app);
    Server::new(app)
        .tcp_with(
            listener,
            pending(),
            |socket| async { Ok(socket) },
            |up| async move {
                let state = up
                    .state
                    .downcast::<ws::Connection>()
                    .map_err(|_| io::Error::other("invalid upgrade state"))?;
                let mut socket =
                    ws::tokio::WebSocket::from_upgraded(up.stream, &up.leftover, *state);
                while let Some(message) = socket.recv().await {
                    socket
                        .send(message.map_err(io::Error::other)?)
                        .await
                        .map_err(io::Error::other)?;
                }
                Ok(())
            },
        )
        .await
}
