//! The exchange of a [`LoginProvider`](super::LoginProvider) that is under way.
use super::{Exchange, LastVerdict, LoginScheme, Proof};
use crate::credentials::LoginIdentity;
use crate::error::HandshakeResult as Result;

pub(crate) struct Active {
    pub(super) scheme: LoginScheme,
    pub(super) exchange: Box<dyn Exchange>,
    pub(super) identity: LoginIdentity,
    pub(super) proof: Proof,
}
impl Active {
    pub fn configured(&self) -> bool {
        self.identity.is_configured()
    }
    pub fn disclosed(&self) -> bool {
        self.identity.disclosed(self.proof)
    }
    pub fn finish(self, token: &[u8], news: &mut LastVerdict) -> Result<()> {
        self.exchange
            .finish(token)
            .map_err(|e| news.provider(self.identity, self.proof, e))
    }
}
