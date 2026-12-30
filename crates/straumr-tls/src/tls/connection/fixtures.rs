//! A single-version fixture for tests that reach inside a handshake.
use super::ConfigRng;
use crate::tls::{Error, ReferenceName, config::compile::CompiledClient, conn};

impl CompiledClient {
    pub(super) fn tls13(
        &self,
        server_name: Option<ReferenceName>,
    ) -> Result<conn::ClientConnection, Error> {
        let config = self.clone();
        conn::ClientConnection::new(config, server_name, &mut ConfigRng::new(&self.common.rng))
    }
}
