use std::time::Duration;
use straumr_tls::straumr_pki::RootCertStore;
use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust};

#[expect(clippy::print_stdout, reason = "show the downloaded body")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://example.com/".into());
    let config = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(10)));
    let tls = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::roots(RootCertStore::mozilla())?,
    );
    let agent = straumr_tls::TlsConnector::new(&tls.build()?)?
        .agent(straumr_tls::UreqRouting::Direct, config)?;
    print!("{}", agent.get(url).call()?.body_mut().read_to_string()?);
    Ok(())
}
