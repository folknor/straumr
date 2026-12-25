//! Application-facing certificate helpers.
use super::{
    CertSigner, Certificate, DistinguishedName, Error, GeneralName, KeyUsageBits, Validity,
    extension, oid,
};
use crate::mldsa::{ParameterSet, PrivateKey};
use crate::{
    ec::{BoxedEcdsaPrivateKey, CurveId},
    rng::{CryptoRng, OsRng, RngCore},
};
use alloc::{string::ToString, vec, vec::Vec};
use core::net::Ipv4Addr;

impl Certificate {
    #[cfg(test)]
    /// SAN-bearing server fixture. The CN alone is never a TLS identity.
    pub(crate) fn rsa_server_cert(
        key: &crate::rsa::BoxedRsaPrivateKey,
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

    /// Create an ephemeral P-384 server identity with an IP SAN for 127.0.0.1.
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
        let extensions = loopback_extensions(validity, extra_names)?;
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P384, rng).map_err(Error::Entropy)?;
        let cert = Self::self_signed_with_extensions(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name(&Ipv4Addr::LOCALHOST.to_string()),
            validity,
            serial(rng)?,
            &extensions,
        )?;
        Ok((Self::parse_der(cert.to_der())?, key))
    }

    /// Creates an ML-DSA loopback certificate and key with the same SANs and
    /// purpose as [`Self::loopback_server`]. Use an explicit private ML-DSA policy for TLS.
    pub fn loopback_mldsa(
        set: ParameterSet,
        validity: &Validity,
        extra_names: &[&str],
    ) -> Result<(Self, PrivateKey), Error> {
        Self::loopback_mldsa_with_rng(set, validity, extra_names, &mut OsRng)
    }

    /// Uses the supplied RNG for key generation, serial number and signing.
    pub fn loopback_mldsa_with_rng(
        set: ParameterSet,
        validity: &Validity,
        extra_names: &[&str],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Self, PrivateKey), Error> {
        let extensions = loopback_extensions(validity, extra_names)?;
        let key = PrivateKey::try_generate(set, rng).map_err(Error::Entropy)?;
        let name = DistinguishedName::common_name(&Ipv4Addr::LOCALHOST.to_string());
        let prepared = Self::prepare(
            super::SignatureAlgId::MlDsa(set),
            &name,
            &name,
            &CertSigner::MlDsa(&key).public_key(),
            validity,
            serial(rng)?,
            &extensions,
        )?;
        let signature = key.try_sign(rng, prepared.tbs()).map_err(Error::Entropy)?;
        let cert = prepared.finish(&signature);
        Ok((Self::parse_der(cert.to_der())?, key))
    }
}

fn serial(rng: &mut (impl RngCore + CryptoRng)) -> Result<u64, Error> {
    let mut serial = [0; 8];
    rng.try_fill_bytes(&mut serial).map_err(Error::Entropy)?;
    Ok(u64::from_be_bytes(serial).max(1))
}

fn loopback_extensions(
    validity: &Validity,
    extra_names: &[&str],
) -> Result<Vec<super::Extension>, Error> {
    use crate::ident::ReferenceName;
    use core::net::IpAddr;
    if !validity.accepts(&validity.not_before) {
        return Err(Error::Expired);
    }
    let mut names = vec![GeneralName::IpV4(Ipv4Addr::LOCALHOST.octets())];
    for name in extra_names {
        let san = match ReferenceName::parse(name).ok_or(Error::NameMismatch)? {
            ReferenceName::Ip(IpAddr::V4(v)) => GeneralName::IpV4(v.octets()),
            ReferenceName::Ip(IpAddr::V6(v)) => GeneralName::IpV6(v.octets()),
            ReferenceName::Dns(dns) => GeneralName::Dns(dns.into()),
        };
        if !names.contains(&san) {
            names.push(san);
        }
    }
    Ok(vec![
        extension::basic_constraints(false, None),
        extension::key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
        extension::extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
        extension::subject_alt_name(&names),
    ])
}
