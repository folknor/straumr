use super::*;
use crate::key_file::PrivateKey;
use straumr_crypto::hash::{Sha256, Sha384, Sha512};

/// One canonical subject and a signer bound to its permitted schemes.
pub struct Identity {
    pub(super) key: PublicKey,
    signer: Box<dyn LoginSigner>,
    schemes: Vec<Scheme>,
    pub(super) max_answer: usize,
}

impl Identity {
    pub fn local(key: PrivateKey) -> wire::Result<Self> {
        let mut w = Writer::new(limits::HOST_BLOB)?;
        let schemes: &[Scheme] = match &key {
            PrivateKey::P384(k) => {
                w.name(Scheme::P384.name())?;
                w.name("nistp384")?;
                w.string(&k.public_key().to_sec1())?;
                &[Scheme::P384]
            }
            PrivateKey::Rsa(k) => {
                w.name("ssh-rsa")?;
                w.positive(&k.exponent().minimal_be_bytes())?;
                w.positive(&k.modulus().minimal_be_bytes())?;
                &[Scheme::RsaSha512, Scheme::RsaSha256]
            }
        };
        Self::external(
            PublicKey::parse(&w.finish())?,
            schemes,
            Box::new(Local(key)),
        )
    }

    pub fn external(
        key: PublicKey,
        schemes: &[Scheme],
        signer: Box<dyn LoginSigner>,
    ) -> wire::Result<Self> {
        let (allowed, max_answer): (&[Scheme], usize) = match key.name() {
            "ssh-rsa" => {
                let size = wire::decode(key.blob(), |r| {
                    r.name()?;
                    r.positive()?;
                    Ok(r.positive()?.len())
                })?;
                (&[Scheme::RsaSha512, Scheme::RsaSha256], size)
            }
            "ecdsa-sha2-nistp384" => (&[Scheme::P384], P384_MAX),
            _ => return Err(wire::Error::Invalid),
        };
        if schemes.is_empty()
            || schemes.len() > allowed.len()
            || schemes.iter().any(|s| !allowed.contains(s))
        {
            return Err(wire::Error::Invalid);
        }
        Ok(Self {
            key,
            signer,
            schemes: schemes.to_vec(),
            max_answer,
        })
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.key
    }

    pub(super) fn select(&self, advertised: Option<&str>) -> Option<Scheme> {
        [Scheme::P384, Scheme::RsaSha512, Scheme::RsaSha256]
            .into_iter()
            .find(|scheme| {
                self.schemes.contains(scheme)
                    && advertised.map_or(*scheme != Scheme::RsaSha256, |names| {
                        names.split(',').any(|name| name == scheme.name())
                    })
            })
    }

    pub(super) fn start(&self, request: SignRequest<'_>) -> Result<SignOp> {
        straumr_base::ambient::foreign(|| self.signer.start_sign(request)).map_err(Error::Signer)
    }
}

const P384_MAX: usize = 2 * (4 + 1 + 48);
struct Local(PrivateKey);

impl LoginSigner for Local {
    fn start_sign(&self, request: SignRequest<'_>) -> std::result::Result<SignOp, SignError> {
        let msg = request.message;
        let bytes = match (&self.0, request.scheme) {
            (PrivateKey::P384(k), Scheme::P384) => {
                let sig = k.sign::<Sha384>(msg).map_err(|_| SignError::Failed)?;
                let mut w = Writer::new(P384_MAX).map_err(|_| SignError::Failed)?;
                for component in sig.components() {
                    let n = Zeroizing::new(component);
                    w.positive(&n).map_err(|_| SignError::Failed)?;
                }
                w.finish()
            }
            (PrivateKey::Rsa(k), Scheme::RsaSha512) => Zeroizing::new(
                k.sign_pkcs1v15::<Sha512>(msg)
                    .map_err(|_| SignError::Failed)?,
            ),
            (PrivateKey::Rsa(k), Scheme::RsaSha256) => Zeroizing::new(
                k.sign_pkcs1v15::<Sha256>(msg)
                    .map_err(|_| SignError::Failed)?,
            ),
            _ => return Err(SignError::Failed),
        };
        Ok(SignOp::new(std::future::ready(Ok(bytes))))
    }
}
