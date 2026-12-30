//! A single-version fixture for tests that reach inside a handshake.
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
}
