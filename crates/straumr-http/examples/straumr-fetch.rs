//! Stream a response to stdout. Before the URL, --h2 offers HTTP/2 to an `https`
//! server, and --h2-prior-knowledge also speaks it to an `http` one without asking.
use straumr_http::{BlockingClient, Config, ProtocolPolicy, Request};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).peekable();
    let protocol = if args.next_if(|arg| arg == "--h2").is_some() {
        ProtocolPolicy::NegotiateHttp2OverTls
    } else if args.next_if(|arg| arg == "--h2-prior-knowledge").is_some() {
        ProtocolPolicy::Http2PriorKnowledgeOnHttp
    } else {
        ProtocolPolicy::Http1
    };
    let url = args
        .next()
        .ok_or("usage: straumr-fetch [--h2 | --h2-prior-knowledge] URL")?;
    let client = BlockingClient::try_new(Config {
        protocol,
        ..Config::default()
    })?;
    let mut response = client.send(Request::get(&url)?)?;
    eprintln!("{:?} {}", response.protocol, response.status);
    std::io::copy(&mut response, &mut std::io::stdout().lock())?;
    Ok(())
}
