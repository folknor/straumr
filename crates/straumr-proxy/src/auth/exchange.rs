//! The exchange of a [`LoginProvider`](super::LoginProvider) that is under way.
use super::{Exchange, LastVerdict, LoginScheme, Proof};
use crate::credentials::LoginIdentity;
use crate::error::HandshakeResult as Result;

pub(crate) struct Active {
    pub(super) scheme: LoginScheme,
    pub(super) exchange: straumr_base::panics::Contained<Box<dyn Exchange>>,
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
    pub fn finish(mut self, token: &[u8], news: &mut LastVerdict) -> Result<()> {
        let result = self.exchange.finish(token);
        drop(self.exchange);
        result.map_err(|e| news.provider(self.identity, self.proof, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{LoginError, LoginOutput};
    use straumr_test_wait::hostile::Payload;

    struct Broken {
        _payload: Payload,
    }
    impl Exchange for Broken {
        fn initial(&mut self) -> std::result::Result<LoginOutput, LoginError> {
            unreachable!()
        }
        fn respond(&mut self, _: &[u8]) -> std::result::Result<LoginOutput, LoginError> {
            unreachable!()
        }
        fn finish(&mut self, _: &[u8]) -> std::result::Result<(), LoginError> {
            Ok(())
        }
    }

    #[test]
    fn finishing_or_abandoning_a_login_contains_the_drop() {
        let (payload, drops) = Payload::counted();
        let active = |payload| Active {
            scheme: LoginScheme::Ntlm,
            exchange: straumr_base::panics::Contained::new(Box::new(Broken { _payload: payload })),
            identity: LoginIdentity::INDEPENDENT,
            proof: Proof::None,
        };
        drop(active(payload.another()));
        assert_eq!(drops.count(), 1);
        active(payload)
            .finish(&[], &mut LastVerdict::none())
            .unwrap();
        assert_eq!(drops.count(), 2);
    }
}
