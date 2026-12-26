use std::time::Duration;
use straumr_tls::tls::{ClientConfig, ClientPolicy, RootCertStore, Trust};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://example.com/".into());
    let config = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(10)))
        .build();
    let tls = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::roots(RootCertStore::mozilla())?,
    );
    let agent = straumr_tls::TlsConnector::new(&tls.build()?)?.agent(config);
    print!("{}", agent.get(url).call()?.body_mut().read_to_string()?);
    Ok(())
}
