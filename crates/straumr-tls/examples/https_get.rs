use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://example.com/".into());
    let config = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(10)))
        .build();
    let agent = straumr_tls::TlsConnector::default().agent(config);
    print!("{}", agent.get(url).call()?.body_mut().read_to_string()?);
    Ok(())
}
