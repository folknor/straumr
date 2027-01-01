use std::{future::pending, io};
use straumr_server::{
    BodyLimit,
    web::{
        App, Reply, Upgraded,
        runtime::{Server, Stream},
    },
};
use straumr_ws as ws;
use tokio::net::TcpListener;

const ADDRESS: &str = "127.0.0.1:8081";

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let listener = TcpListener::bind(ADDRESS).await?;
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/ws",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            let Some(wire) = req.http1() else {
                return straumr_server::Response::new(straumr_server::FinalStatus::BAD_REQUEST)
                    .into();
            };
            match ws::AcceptPolicy::new()
                .with_endpoint(ws::Endpoint::Known(ws::Transport::Plain))
                .upgrade(&wire, req.info().connection.id)
            {
                Ok(upgrade) => {
                    let (response, connection) = upgrade.into_parts();
                    Reply::takeover_tokio(response, |up| echo(up, connection))
                }
                Err(refused) => refused.response().into(),
            }
        }),
    );
    Server::new(app).tcp(listener, pending()).await.map(drop)
}

async fn echo(up: Upgraded<Stream>, connection: ws::Connection) -> io::Result<()> {
    let mut socket = ws::tokio::WebSocket::from_upgraded(up.stream, &up.leftover, connection)
        .map_err(std::io::Error::other)?;
    while let Some(message) = socket.recv().await {
        let message = message.map_err(io::Error::other)?;
        if message.is_data() {
            socket.send(message).await.map_err(io::Error::other)?;
        }
    }
    Ok(())
}
