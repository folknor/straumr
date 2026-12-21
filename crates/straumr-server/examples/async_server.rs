use std::{future::pending, io};
use straumr_server::{
    BodyLimit,
    web::{App, Reply, runtime::Server},
};
use straumr_ws as ws;
use tokio::net::TcpListener;

const ADDRESS: &str = "127.0.0.1:8081";

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let listener = TcpListener::bind(ADDRESS).await?;
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/ws",
        BodyLimit(0),
        |req| async move {
            match ws::AcceptPolicy::new()
                .with_endpoint(ws::Endpoint::Known(ws::Transport::Plain))
                .upgrade(&req.head.view())
            {
                Ok(upgrade) => {
                    let (response, connection) = upgrade.into_parts();
                    Reply::upgrade(response, connection)
                }
                Err(refused) => refused.response().into(),
            }
        },
    );
    Server::new(app)
        .tcp_with(
            listener,
            pending(),
            |socket| async { Ok(socket) },
            |up| async move {
                let connection = ws::Upgrade::recover(up.state)?;
                let mut socket =
                    ws::tokio::WebSocket::from_upgraded(up.stream, &up.leftover, connection);
                while let Some(message) = socket.recv().await {
                    let message = message.map_err(io::Error::other)?;
                    if message.is_data() {
                        socket.send(message).await.map_err(io::Error::other)?;
                    }
                }
                Ok(())
            },
        )
        .await
}
