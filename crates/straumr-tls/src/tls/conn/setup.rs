//! What a server keeps of its configuration, and for how long.
use crate::tls::{Error, InternalFault};
use alloc::sync::Arc;

/// The server needs the identity only during the handshake. Do not run
/// a caller's destructor while committing the Finished transition. The live
/// session holds the entropy source and signer until after the engine goes.
pub(super) enum ServerSetup<C> {
    Handshake(Arc<C>),
    Established {
        _clock: straumr_base::Shared<dyn crate::tls::WallClock>,
        _verifier: Option<straumr_base::Shared<dyn crate::tls::CertificateVerifier>>,
        _log: Option<straumr_base::Shared<dyn crate::tls::KeyLog>>,
    },
}
impl<C> ServerSetup<C> {
    pub(super) fn active(&self) -> Result<&Arc<C>, Error> {
        match self {
            Self::Handshake(config) => Ok(config),
            Self::Established { .. } => Err(Error::Internal(InternalFault::HandshakeState)),
        }
    }
    pub(super) fn finish(
        &mut self,
        shared: fn(&C) -> &crate::tls::opts::ServerCommon,
    ) -> Result<(), Error> {
        let common = shared(self.active()?);
        *self = Self::Established {
            _clock: common.clock.clone(),
            _verifier: common
                .client_auth
                .as_ref()
                .and_then(|auth| auth.anchored.verifier.clone()),
            _log: common.key_log.clone(),
        };
        Ok(())
    }
}
