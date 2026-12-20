#[path = "support/ureq.rs"]
mod connector;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://example.com/".into());
    let agent = connector::agent(straumr::tls::TlsConnector::default());
    print!("{}", agent.get(url).call()?.body_mut().read_to_string()?);
    Ok(())
}
