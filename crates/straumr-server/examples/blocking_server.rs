use std::{io, net::TcpListener};
use straumr_server::{
    BodyLimit, EventSink, Response, WithCauses,
    blocking::Socket,
    web::{App, Config, ContextInfo, serve_connection},
};

fn main() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:8080")?;
    let mut app = App::default();
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
        Response::text(straumr_server::FinalStatus::OK, "hello\n")
    });
    for socket in listener.incoming() {
        let socket = Socket::new(socket?)?;
        if let Err(error) = serve_connection(
            socket,
            &app,
            Config::default(),
            ContextInfo::default(),
            EventSink::default(),
        ) {
            eprintln!("{}", WithCauses(&error));
        }
    }
    Ok(())
}
