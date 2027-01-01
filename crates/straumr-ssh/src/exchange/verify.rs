use super::*;

pub(super) struct Verified {
    proof: HostMatch,
    pub(super) send: Direction,
    pub(super) receive: Direction,
    pub(super) algorithms: Option<String>,
}

// Only this verifier can construct the proof. Neither a matching pin nor
// a valid signature alone grants the exchange access to the service.
struct HostMatch {
    host: PublicKey,
    source: Source,
    choice: offer::Choice,
    session: [u8; 32],
}
impl Reply {
    pub(super) fn verify(
        self,
        hosts: &Candidates<'_>,
        payload: &[u8],
        prior: Option<&Verified>,
    ) -> Result<Box<Verified>> {
        let (blob, peer, sig) =
            wire::decode(payload, |r| Ok((r.string()?, r.string()?, r.string()?)))?;
        let agreement = self.hybrid.finish(self.prefix, blob, peer)?;
        let host = PublicKey::parse(blob)?;
        let source = hosts
            .source(self.choice.scheme, &host)
            .map_err(Error::Trust)?;
        if prior.is_some_and(|v| v.proof.host != host) {
            return Err(Error::ChangedHost);
        }
        let session = prior.map_or(agreement.h, |v| v.proof.session);
        host.verify(self.choice.scheme, &agreement.h, sig)
            .map_err(|_| Error::Signature)?;
        Ok(Box::new(Verified {
            send: Direction::new(self.choice.send, &agreement, &session, *b"AC")?,
            receive: Direction::new(self.choice.receive, &agreement, &session, *b"BD")?,
            proof: HostMatch {
                session,
                choice: self.choice,
                source,
                host,
            },
            algorithms: None,
        }))
    }
}

impl Verified {
    pub(super) fn evidence(&self) -> Evidence<'_> {
        Evidence {
            host: &self.proof.host,
            source: self.proof.source,
            scheme: self.proof.choice.scheme,
            send: self.proof.choice.send,
            receive: self.proof.choice.receive,
            fingerprint: straumr_crypto::hash::sha256(self.proof.host.blob()),
            session: &self.proof.session,
            server_sig_algs: self.algorithms.as_deref(),
        }
    }
}
