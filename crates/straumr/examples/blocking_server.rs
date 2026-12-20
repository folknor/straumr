use std::{io, net::TcpListener};
use straumr::server::{
    Response,
    web::{App, Config, ContextInfo, serve_connection},
};

fn main() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:8080")?;
    let mut app = App::default();
    app.route("GET", "/", 0, |_| async {
        Response::text(200, "hello\n").into()
    });
    for socket in listener.incoming() {
        if let Err(error) =
            serve_connection(socket?, &app, Config::default(), ContextInfo::default())
        {
            eprintln!("{error}");
        }
    }
    Ok(())
}
