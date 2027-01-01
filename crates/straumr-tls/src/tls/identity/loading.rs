//! An identity from files, or made on the spot.
use super::{Identity, IdentityError, SigningKey};
use crate::tls::limits::loopback::{BACKDATE, LIFETIME};
use crate::x509::{Certificate, Error, Time, Validity};
use alloc::{string::String, vec, vec::Vec};
use std::io;
use straumr_base::{
    entropy::OsRng,
    time::{UnixSecond, WallClock},
};
use straumr_crypto::{
    der::{PemBlock, PemLabel, pem_blocks, pem_encode},
    keys::{AnyPrivateKey, PrivateKeyReadOptions},
    rng::CryptoRng,
};
use straumr_pki::{IdentityIndex, ReferenceName, issue::IssueError};

/// Why [`Identity::self_signed_loopback`] has made none.
#[derive(Debug)]
#[non_exhaustive]
pub enum SelfSignedError {
    /// The clock cannot tell the date.
    ClockUnavailable,
    /// The date is so late that a certificate of that length would end past all dates.
    ExpiryOverflow,
    /// No certificate can have the dates that come of the clock's.
    Validity(Error),
    /// One of these is neither a DNS name nor an IP address, or there are too many.
    Names(Error),
    /// No certificate was made, for want of randomness for one.
    Issue(IssueError),
    /// It is none that can be served.
    Identity(IdentityError),
}
impl SelfSignedError {
    fn without_entropy(&self) -> bool {
        matches!(self, Self::Issue(IssueError::Invalid(Error::Entropy(_))))
    }
}
impl core::fmt::Display for SelfSignedError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::ClockUnavailable => "the clock has no date for a certificate",
            Self::ExpiryOverflow => "the expiry of the certificate is out of range",
            Self::Validity(_) => "no certificate can have these dates",
            Self::Names(_) => "no certificate can have these names",
            Self::Issue(_) => "the certificate could not be made",
            Self::Identity(_) => "the certificate that was made cannot be used",
        })
    }
}
impl core::error::Error for SelfSignedError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::ClockUnavailable | Self::ExpiryOverflow => None,
            Self::Validity(cause) | Self::Names(cause) => Some(cause),
            Self::Issue(cause) => Some(cause),
            Self::Identity(cause) => Some(cause),
        }
    }
}
impl straumr_base::QuotesNobody for SelfSignedError {}

/// It is the payload, and invalid input.
impl From<IdentityError> for io::Error {
    fn from(error: IdentityError) -> Self {
        Self::new(io::ErrorKind::InvalidInput, error)
    }
}
/// It is the payload. What the caller has given is invalid input, and the rest is not.
impl From<SelfSignedError> for io::Error {
    fn from(error: SelfSignedError) -> Self {
        let kind = match error {
            SelfSignedError::Names(_) => io::ErrorKind::InvalidInput,
            _ => io::ErrorKind::Other,
        };
        Self::new(kind, error)
    }
}

impl Identity {
    /// Read every certificate in `chain`, leaf first, and one unencrypted private key in
    /// PKCS#8, SEC1 or PKCS#1 form, and check them as [`new`](Self::new) does.
    /// Multiple private key blocks are ambiguous, even in different formats.
    /// Other blocks are passed over, so both can come from one text. A certificate that is damaged
    /// or of another kind, such as OpenSSL's `TRUSTED CERTIFICATE`, is an error: the chain would
    /// lack it.
    pub fn from_pem(chain: &str, key: &str) -> Result<Self, IdentityError> {
        let certs = pem_blocks(chain)
            .filter(PemBlock::is_certificate)
            .enumerate()
            .map(|(index, block)| {
                let der = block.decode_as(PemLabel::Certificate);
                der.map_err(|cause| IdentityError::CertificatePem {
                    index: IdentityIndex(index),
                    cause,
                })
            })
            .collect::<Result<_, _>>()?;
        let key = PrivateKeyReadOptions::new().read_pem(key);
        Self::loaded(certs, key.map_err(IdentityError::PrivateKey)?.key)
    }

    /// DER certificates, leaf first, and an unencrypted PKCS#8 key.
    pub fn from_der(chain: Vec<Vec<u8>>, pkcs8: &[u8]) -> Result<Self, IdentityError> {
        let key = PrivateKeyReadOptions::new().read_der(pkcs8);
        Self::loaded(chain, key.map_err(IdentityError::PrivateKey)?.key)
    }

    fn loaded(chain: Vec<Vec<u8>>, key: AnyPrivateKey) -> Result<Self, IdentityError> {
        Self::new(
            chain,
            SigningKey::try_from(key).map_err(IdentityError::KeyKind)?,
        )
    }

    /// Generate a P-384 key and a certificate of its own for a server on this machine, for
    /// 127.0.0.1 and these DNS names and IP addresses besides. Nobody trusts it who was not
    /// given its [`certificate_pem`](Self::certificate_pem). It is valid from a day ago and for a
    /// year from now, so whoever serves it for longer has to renew it.
    pub fn self_signed_loopback(names: &[&str]) -> Result<Self, SelfSignedError> {
        Self::self_signed_loopback_with_sources(names, &crate::tls::SystemClock, &mut OsRng)
    }

    /// The same with the date and the randomness of the caller.
    pub fn self_signed_loopback_with_sources(
        names: &[&str],
        clock: &dyn WallClock,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, SelfSignedError> {
        let now = straumr_base::time::unix(clock)
            .ok_or(SelfSignedError::ClockUnavailable)?
            .second();
        let expires = now
            .checked_add(LIFETIME)
            .ok_or(SelfSignedError::ExpiryOverflow)?;
        let begins = now.checked_sub(BACKDATE).unwrap_or(UnixSecond::MIN);
        let validity = Validity::new(Time::from_unix(begins), Time::from_unix(expires))
            .map_err(SelfSignedError::Validity)?;
        let names = ReferenceName::parse_hosts(names).map_err(SelfSignedError::Names)?;
        let (cert, key) = Certificate::loopback_server_with_rng(&validity, &names, rng)
            .map_err(SelfSignedError::Issue)
            .inspect_err(|error| {
                if error.without_entropy() {
                    straumr_diagnostics::report!(
                        straumr_diagnostics::EntropyEvent::EntropyUnavailable
                    );
                }
            })?;
        Self::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key))
            .map_err(SelfSignedError::Identity)
    }

    /// The chain as PEM, for a peer to trust. Never contains the key.
    pub fn certificate_pem(&self) -> String {
        let blocks = self.chain().as_slice().iter();
        blocks
            .map(|der| pem_encode(PemLabel::Certificate, der))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::NotSigningKey;
    use alloc::format;
    use core::error::Error as _;
    use straumr_crypto::{der::PemError, keys::PrivateKeyError};
    use straumr_test_support::HandClock;

    fn made() -> (Certificate, straumr_crypto::ec::EcdsaPrivateKey) {
        let names = ReferenceName::parse_hosts(["localhost"]).unwrap();
        Certificate::loopback_server(&crate::test_dates::validity(), &names).unwrap()
    }

    #[test]
    fn a_key_file_never_selects_between_private_keys() {
        let (leaf, key) = made();
        let cert = leaf.to_pem();
        let sec1 = key.to_sec1_pem();
        let pkcs8 = key.to_pkcs8_pem();
        for key in [&sec1, &pkcs8] {
            Identity::from_pem(&cert, key).unwrap();
        }
        for keys in [[&*sec1, &*pkcs8].concat(), [&*pkcs8, &*sec1].concat()] {
            let error = Identity::from_pem(&cert, &keys).err();
            assert!(matches!(error, Some(IdentityError::PrivateKey(_))));
        }
    }

    /// Whether it cannot be read, is of a kind that does not sign or is not the leaf's.
    #[test]
    fn a_key_of_no_use_says_why() {
        let (leaf, _) = made();
        let chain = || vec![leaf.to_der().to_vec()];
        let of = |key: &[u8]| Identity::from_der(chain(), key).err().unwrap();
        let unreadable = of(b"secret");
        assert!(matches!(unreadable, IdentityError::PrivateKey(_)));
        assert!(unreadable.source().unwrap().is::<PrivateKeyError>());
        assert!(!format!("{unreadable} {unreadable:?}").contains("secret"));
        let agrees = straumr_crypto::ec::X25519PrivateKey::try_generate(&mut OsRng).unwrap();
        let agrees = of(&AnyPrivateKey::X25519(agrees).to_pkcs8_der());
        assert_eq!(agrees, IdentityError::KeyKind(NotSigningKey));
        assert!(agrees.source().unwrap().is::<NotSigningKey>());
        let (_, other) = made();
        assert_eq!(of(&other.to_pkcs8_der()), IdentityError::KeyMismatch);
    }

    /// The certificate that is at fault is named, and none is left out in silence.
    #[test]
    fn a_chain_has_every_certificate_of_its_text() {
        let ((leaf, key), (other, _)) = (made(), made());
        let (leaf, other, key) = (leaf.to_pem(), other.to_pem(), key.to_pkcs8_pem());
        // Joined without a line end, and with the key in the same text.
        let text = format!("{}{other}{}", leaf.trim_end(), &*key);
        let identity = Identity::from_pem(&text, &text).unwrap();
        assert_eq!(identity.certificate_pem(), format!("{leaf}{other}"));

        let begin = "-----BEGIN CERTIFICATE-----";
        let found = Some(PemLabel::TrustedCertificate);
        for (bad, cause) in [
            (
                other.replace(" CERT", " TRUSTED CERT"),
                PemError::OtherLabel { found },
            ),
            (
                other.replace(begin, &format!("# {begin}")),
                PemError::Boundary,
            ),
            (other.replace(begin, &begin[1..]), PemError::Boundary),
            (
                other.replace("-----END", "-----EMD"),
                PemError::Unterminated,
            ),
            (other.replace("MI", "!!"), PemError::Base64),
        ] {
            for (chain, index) in [(format!("{leaf}{bad}"), 1), (format!("{bad}\n{leaf}"), 0)] {
                let index = IdentityIndex(index);
                let error = Identity::from_pem(&chain, &key).err().unwrap();
                assert_eq!(error, IdentityError::CertificatePem { index, cause });
                assert_eq!(error.source().unwrap().downcast_ref(), Some(&cause));
            }
        }
    }

    #[test]
    fn what_was_loaded_is_an_io_error_as_well() {
        let error = io::Error::from(Identity::from_pem("", "secret").err().unwrap());
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.get_ref().unwrap().is::<IdentityError>());
        let error = Identity::self_signed_loopback(&["not a name"]);
        let error = io::Error::from(error.err().unwrap());
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let error = error.get_ref().unwrap().downcast_ref::<SelfSignedError>();
        assert!(matches!(error, Some(SelfSignedError::Names(_))));
    }

    #[test]
    fn a_generated_identity_has_the_dates_of_its_clock() {
        let now = UnixSecond::new(1_800_000_000);
        let clock = HandClock::dated(now);
        let of = |clock: &HandClock| {
            Identity::self_signed_loopback_with_sources(&["localhost", "::1"], clock, &mut OsRng)
        };
        let identity = of(&clock).unwrap();
        let validity = identity.validity();
        let begins = validity.not_before().unix_second();
        assert_eq!(Some(begins), now.checked_sub(BACKDATE));
        let ends = validity.not_after().unix_second();
        assert_eq!(Some(ends), now.checked_add(LIFETIME));
        assert!(matches!(
            of(&HandClock::undated()),
            Err(SelfSignedError::ClockUnavailable)
        ));
    }

    #[test]
    fn a_source_without_randomness_makes_no_identity() {
        use straumr_base::entropy::{EntropyError, EntropySource};
        #[derive(Debug)]
        struct Dry;
        impl EntropySource for Dry {
            fn try_fill(&self, _: &mut [u8]) -> Result<(), EntropyError> {
                Err(EntropyError::Unavailable)
            }
        }
        let mut dry: &dyn EntropySource = &Dry;
        let error =
            Identity::self_signed_loopback_with_sources(&[], &crate::tls::SystemClock, &mut dry);
        let error = error.err().unwrap();
        assert!(error.without_entropy(), "{error:?}");
        assert_eq!(io::Error::from(error).kind(), io::ErrorKind::Other);
    }
}
