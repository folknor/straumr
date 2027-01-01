//! What several of the proxy workloads do alike.

use super::peer::ANSWER;
use crate::common::{Failure, Outcome};
use std::collections::BTreeMap;
use std::io::Read as _;
use std::sync::{Arc, Mutex, PoisonError};
use straumr_dial::Connector;
use straumr_http::{BlockingClient, Config, Request, StatusCode};
use straumr_proxy::{
    Dial, Dialling, Looking, Lookup, Network, Proxy, Route, SystemNetwork, WithCauses,
};

/// The network of this host, with every connection counted by the port it is
/// asked for. It changes nothing else.
#[derive(Default)]
pub struct Dials(Mutex<BTreeMap<u16, u64>>);

impl Dials {
    pub fn to(&self, port: u16) -> u64 {
        let dials = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        dials.get(&port).copied().unwrap_or_default()
    }
    pub fn all(&self) -> u64 {
        let dials = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        dials.values().sum()
    }
}

/// `Network` is a trait of another crate, and so is `Arc`.
pub struct Counted(pub Arc<Dials>);

impl Network for Counted {
    fn lookup(&self, ask: Lookup) -> Looking {
        SystemNetwork.lookup(ask)
    }
    fn connect(&self, ask: Dial) -> Dialling {
        let mut dials = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        *dials.entry(ask.port()).or_default() += 1;
        drop(dials);
        SystemNetwork.connect(ask)
    }
}

/// A route through the proxy with this URL.
pub fn through(url: &str) -> Result<Route, Failure> {
    Proxy::parse(url)
        .map(Route::Proxy)
        .map_err(|e| format!("{url}: {e}").into())
}

/// The client settings that the workloads start from. The peer compresses
/// nothing, and a decoder's setup is not what is measured.
pub fn config(connector: impl Connector + 'static) -> Config {
    Config {
        connector: straumr_base::Shared::new(Arc::new(connector)),
        decode: false,
        ..Config::default()
    }
}

pub fn client(config: Config) -> Result<BlockingClient, Failure> {
    BlockingClient::try_new(config).map_err(|e| format!("client: {e}").into())
}

/// One request, its answer checked and read to the end.
pub fn exchange(client: &BlockingClient, url: &str) -> Outcome {
    let request = Request::get(url)
        .build()
        .map_err(|e| format!("{url}: {e}"))?;
    let mut response = client
        .send(request)
        .map_err(|e| format!("{url}: {}", WithCauses(&e)))?;
    if response.status != StatusCode::OK {
        return Err(format!("{url}: the peer answered {}", response.status).into());
    }
    let mut body = [0; 16];
    let mut got = 0;
    loop {
        let n = response
            .read(&mut body[got..])
            .map_err(|e| format!("{url}: {}", WithCauses(&e)))?;
        if n == 0 {
            break;
        }
        got += n;
    }
    if &body[..got] != ANSWER {
        return Err(format!("{url}: the body is not the peer's").into());
    }
    Ok(())
}
