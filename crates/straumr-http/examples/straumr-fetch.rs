//! Stream a response to stdout. With the `h2` feature, --h2 offers HTTP/2 to an `https`
//! server, and --h2-prior-knowledge also speaks it to an `http` one without asking.
use straumr_http::{BlockingClient, Config, ProtocolPolicy, Request};
#[expect(
    clippy::print_stderr,
    reason = "show status separately from the downloaded body"
)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(feature = "h2"))]
    let protocol = ProtocolPolicy::Http1;
    let mut args = std::env::args().skip(1).peekable();
    #[cfg(feature = "h2")]
    let protocol = if args.next_if(|arg| arg == "--h2").is_some() {
        ProtocolPolicy::NegotiateHttp2OverTls
    } else if args.next_if(|arg| arg == "--h2-prior-knowledge").is_some() {
        ProtocolPolicy::Http2PriorKnowledgeOnHttp
    } else {
        ProtocolPolicy::Http1
    };
    #[cfg(feature = "h2")]
    let usage = "usage: straumr-fetch [--h2 | --h2-prior-knowledge] URL";
    #[cfg(not(feature = "h2"))]
    let usage = "usage: straumr-fetch URL";
    let url = args.next().ok_or(usage)?;
    let client = BlockingClient::try_new(Config {
        protocol,
        ..Config::default()
    })?;
    let mut response = client.send(Request::get(&url).build()?)?;
    eprintln!("{:?} {}", response.protocol, response.status);
    std::io::copy(&mut response, &mut std::io::stdout().lock())?;
    Ok(())
}
