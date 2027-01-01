//! Script lookup and dial separately. Stream behaviour belongs to each test,
//! since TLS, parked writes and panics on close need different peers.
use std::sync::{Arc, Mutex};
use straumr_proxy::{Dial, Dialling, Found, Looking, Lookup, Network, SystemNetwork};

/// Connects by name, unless told otherwise, and keeps the hosts it was asked for.
pub(crate) struct Fake {
    dialled: Mutex<Vec<String>>,
    lookup: Box<dyn Fn(Lookup) -> Looking + Send + Sync>,
    connect: Box<dyn Fn(Dial) -> Dialling + Send + Sync>,
}
impl Fake {
    #[cfg(feature = "http-connector")]
    pub(crate) fn new(connect: impl Fn(Dial) -> Dialling + Send + Sync + 'static) -> Arc<Self> {
        Self::with(|_| Looking::local(async { Ok(Found::ByName) }), connect)
    }
    pub(crate) fn with(
        lookup: impl Fn(Lookup) -> Looking + Send + Sync + 'static,
        connect: impl Fn(Dial) -> Dialling + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            dialled: Mutex::default(),
            lookup: Box::new(lookup),
            connect: Box::new(connect),
        })
    }
    #[cfg(feature = "http-connector")]
    pub(crate) fn dialled(&self) -> Vec<String> {
        std::mem::take(&mut *self.dialled.lock().unwrap())
    }
}
impl Network for Fake {
    fn lookup(&self, ask: Lookup) -> Looking {
        (self.lookup)(ask)
    }
    fn connect(&self, ask: Dial) -> Dialling {
        let place = format!("{}:{}", ask.host(), ask.port());
        self.dialled.lock().unwrap().push(place);
        (self.connect)(ask)
    }
}

pub(crate) fn dual_stack(list: impl IntoIterator<Item = std::net::SocketAddr>) -> Arc<Fake> {
    let addresses = Found::Addresses(list.into_iter().map(|a| a.ip()).collect());
    Fake::with(
        move |ask| {
            assert_eq!(ask.host(), "dual.test");
            let answer = addresses.clone();
            Looking::local(async move { Ok(answer) })
        },
        |ask| SystemNetwork.connect(ask),
    )
}
