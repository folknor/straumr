//! Application-facing certificate and signing helpers.
use super::{
    CertSigner, Certificate, DistinguishedName, Error, GeneralName, KeyUsageBits, Validity,
    extension, oid,
};
use crate::{
    ec::{BoxedEcdsaPrivateKey, CurveId},
    rng::{CryptoRng, OsRng, RngCore},
    rsa::BoxedRsaPrivateKey,
};
use alloc::{vec, vec::Vec};

impl Certificate {
    #[cfg(test)]
    /// SAN-bearing server fixture. The CN alone is never a TLS identity.
    pub(crate) fn rsa_server_cert(
        key: &crate::rsa::RsaPrivateKey<32>,
        name: &crate::x509::DistinguishedName,
        validity: &crate::x509::Validity,
        host: &str,
    ) -> crate::x509::Certificate {
        crate::x509::Certificate::issue_with_sans(
            key,
            name,
            name,
            &key.public_key(),
            validity,
            1,
            false,
            &[host],
        )
        .unwrap()
    }

    /// Create an ephemeral P-256 server identity with an IP SAN for 127.0.0.1.
    /// Additional names may be DNS names or IPv4/IPv6 addresses.
    pub fn loopback_server(
        validity: &Validity,
        extra_names: &[&str],
    ) -> Result<(Self, BoxedEcdsaPrivateKey), Error> {
        Self::loopback_server_with_rng(validity, extra_names, &mut OsRng)
    }

    /// Creates the same identity with a caller-supplied cryptographic RNG.
    pub fn loopback_server_with_rng(
        validity: &Validity,
        extra_names: &[&str],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Self, BoxedEcdsaPrivateKey), Error> {
        use crate::ident::ReferenceName;
        use core::net::IpAddr;
        if !validity.accepts(&validity.not_before) {
            return Err(Error::Expired);
        }
        let mut names = vec![GeneralName::IpV4([127, 0, 0, 1])];
        for name in extra_names {
            let san = match ReferenceName::parse(name).ok_or(Error::NameMismatch)? {
                ReferenceName::Ip(IpAddr::V4(v)) => GeneralName::IpV4(v.octets()),
                ReferenceName::Ip(IpAddr::V6(v)) => GeneralName::IpV6(v.octets()),
                ReferenceName::Dns(dns) => GeneralName::Dns(dns),
            };
            if !names.contains(&san) {
                names.push(san);
            }
        }
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, rng).map_err(Error::Entropy)?;
        let mut serial = [0; 8];
        rng.try_fill_bytes(&mut serial).map_err(Error::Entropy)?;
        let cert = Self::self_signed_with_extensions(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("127.0.0.1"),
            validity,
            u64::from_be_bytes(serial).max(1),
            &[
                extension::basic_constraints(false, None),
                extension::key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
                extension::extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
                extension::subject_alt_name(&names),
            ],
        )?;
        Ok((Self::parse_der(cert.to_der())?, key))
    }
}

/// JOSE PS256 signing with SHA-256, MGF1-SHA256 and a fresh 32-byte salt.
pub struct Ps256Signer(BoxedRsaPrivateKey);

impl Ps256Signer {
    fn checked(key: BoxedRsaPrivateKey) -> Result<Self, Error> {
        if key.modulus().bit_len() < crate::signature_registry::DEFAULT_MIN_RSA_BITS as usize {
            return Err(Error::UnsupportedAlgorithm);
        }
        Ok(Self(key))
    }
    /// Load an unencrypted PKCS#8 or PKCS#1 PEM key.
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        let key = if pem
            .trim_start()
            .starts_with("-----BEGIN RSA PRIVATE KEY-----")
        {
            BoxedRsaPrivateKey::from_pkcs1_pem(pem)?
        } else {
            BoxedRsaPrivateKey::from_pkcs8_pem(pem)?
        };
        Self::checked(key)
    }
    /// Load unencrypted PKCS#8 DER.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        Self::checked(BoxedRsaPrivateKey::from_pkcs8_der(der)?)
    }
    /// Sign the original message bytes, e.g. the ASCII JWT signing input.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_with_rng(message, &mut OsRng)
    }

    /// Signs with a caller-supplied cryptographic source for the PSS salt.
    pub fn sign_with_rng(
        &self,
        message: &[u8],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign_pss::<crate::hash::Sha256, _>(message, rng)?)
    }
}
