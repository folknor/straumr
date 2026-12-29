//! Starting connections and adopting an existing ClientHello.
use super::ConfigRng;
use crate::tls::{Error, ReferenceName, config::compile::ClientEngines, conn};
use alloc::sync::Arc;

impl ClientEngines {
    pub(super) fn tls13(
        &self,
        server_name: Option<ReferenceName>,
    ) -> Result<conn::ClientConnection, Error> {
        let config = conn::ClientConfig::new(Arc::clone(&self.common), Arc::clone(&self.plan));
        conn::ClientConnection::new(config, server_name, &mut ConfigRng::new(&self.rng))
    }

    fn tls12_config(&self) -> conn::ClientConfig12 {
        conn::ClientConfig12::new(Arc::clone(&self.common), Arc::clone(&self.plan))
    }

    pub(super) fn tls12(
        &self,
        server_name: Option<ReferenceName>,
    ) -> Result<conn::ClientConnection12, Error> {
        let config = self.tls12_config();
        conn::ClientConnection12::new(config, server_name, &mut ConfigRng::new(&self.rng))
    }

    pub(super) fn downgrade(&self, server_name: Option<ReferenceName>) -> Downgrade {
        Downgrade {
            config: self.tls12_config(),
            server_name,
            rng: ConfigRng::new(&self.rng),
        }
    }
}

/// What a version-spanning client keeps to build its TLS 1.2 engine should
/// the server pick 1.2: built when the connection is, so the downgrade needs
/// no configuration.
pub(super) struct Downgrade {
    config: conn::ClientConfig12,
    server_name: Option<ReferenceName>,
    rng: ConfigRng,
}

impl Downgrade {
    /// A TLS 1.2 client that adopts an already-sent (hybrid) ClientHello. No
    /// new ClientHello is emitted; the engine resumes at `WaitServerHello`
    /// with the original transcript.
    pub(super) fn adopt(self, hello: conn::SentHello) -> Result<conn::ClientConnection12, Error> {
        let Downgrade {
            config,
            server_name,
            mut rng,
        } = self;
        conn::ClientConnection12::adopt_sent_client_hello(config, server_name, hello, &mut rng)
    }
}
