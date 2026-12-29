use std::{io, net::TcpListener};
use straumr_server::{
    BodyLimit, FinalStatus, Method, Response,
    web::{App, blocking::Server},
};

fn main() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:8080")?;
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), |_| async {
        Response::text(FinalStatus::OK, "hello\n")
    });
    Server::new(app).tcp(listener).serve()?;
    Ok(())
}
