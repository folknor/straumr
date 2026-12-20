//! Stream a response to stdout. Pass --h2 before the URL for prior knowledge.
use straumr_http::{BlockingClient, Config, Protocol, Request};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).peekable();
    let protocol = if args.next_if(|arg| arg == "--h2").is_some() {
        Protocol::Http2
    } else {
        Protocol::Http1
    };
    let url = args
        .next()
        .ok_or("usage: straumr-fetch [--h2] http://host/path")?;
    let client = BlockingClient::new(Config {
        protocol,
        ..Config::default()
    });
    let mut response = client.send(Request::get(&url)?)?;
    eprintln!("{:?} {}", response.protocol, response.status);
    std::io::copy(&mut response, &mut std::io::stdout().lock())?;
    Ok(())
}
