use std::time::Duration;
use straumr::tls::TlsConnector;
use ureq::{
    Agent,
    unversioned::{
        resolver::DefaultResolver,
        transport::{Connector, TcpConnector},
    },
};

pub fn agent(tls: TlsConnector) -> Agent {
    let config = Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(10)))
        .build();
    Agent::with_parts(
        config,
        ().chain(TcpConnector::default()).chain(tls),
        DefaultResolver::default(),
    )
}
