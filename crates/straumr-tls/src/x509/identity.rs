//! Application-facing certificate helpers.
use super::{
    CertSigner, Certificate, DistinguishedName, Error, Fault, KeyUsageBits, Validity, extension,
    oid,
};
use alloc::{string::ToString, vec, vec::Vec};
use core::net::Ipv4Addr;
use straumr_crypto::mldsa::{ParameterSet, PrivateKey};
use straumr_crypto::{
    ec::{CurveId, EcdsaPrivateKey},
    rng::{CryptoRng, OsRng, RngCore},
};

impl Certificate {
    #[cfg(test)]
    /// SAN-bearing server fixture. The CN alone is never a TLS identity.
    pub(crate) fn rsa_server_cert(
        key: &straumr_crypto::rsa::RsaPrivateKey,
        name: &crate::x509::DistinguishedName,
        validity: &crate::x509::Validity,
        host: &str,
    ) -> crate::x509::Certificate {
        crate::x509::Certificate::issue_with_sans(
            key,
            name,
            name,
            key.public_key(),
            validity,
            1,
            crate::x509::DeclaredRole::EndEntity,
            &[host],
        )
        .unwrap()
    }

    /// Create an ephemeral P-384 server identity with an IP SAN for 127.0.0.1.
    /// Additional names may be DNS names or IPv4/IPv6 addresses.
    pub fn loopback_server(
        validity: &Validity,
        extra_names: &[&str],
    ) -> Result<(Self, EcdsaPrivateKey), Error> {
        // system source: `loopback_server_with_rng` takes another
        Self::loopback_server_with_rng(validity, extra_names, &mut OsRng)
    }

    /// Creates the same identity with a caller-supplied cryptographic RNG.
    pub fn loopback_server_with_rng(
        validity: &Validity,
        extra_names: &[&str],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Self, EcdsaPrivateKey), Error> {
        let (name, extensions) = loopback_profile(validity, extra_names)?;
        let key = EcdsaPrivateKey::try_generate(CurveId::P384, rng).map_err(Error::Entropy)?;
        let signer = CertSigner::Ecdsa(&key);
        let cert = Self::prepare(
            signer.algorithm(),
            &name,
            &name,
            &signer.public_key(),
            validity,
            serial(rng)?,
            &extensions,
        )?
        .sign_with_rng(&signer, rng)?;
        Ok((cert, key))
    }

    /// Creates an ML-DSA loopback certificate and key with the same SANs and
    /// purpose as [`Self::loopback_server`]. Use an explicit private ML-DSA policy for TLS.
    pub fn loopback_mldsa(
        set: ParameterSet,
        validity: &Validity,
        extra_names: &[&str],
    ) -> Result<(Self, PrivateKey), Error> {
        // system source: `loopback_mldsa_with_rng` takes another
        Self::loopback_mldsa_with_rng(set, validity, extra_names, &mut OsRng)
    }

    /// Uses the supplied RNG for key generation, serial number and signing.
    pub fn loopback_mldsa_with_rng(
        set: ParameterSet,
        validity: &Validity,
        extra_names: &[&str],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Self, PrivateKey), Error> {
        let (name, extensions) = loopback_profile(validity, extra_names)?;
        let key = PrivateKey::try_generate(set, rng).map_err(Error::Entropy)?;
        let signer = CertSigner::MlDsa(&key);
        let prepared = Self::prepare(
            signer.algorithm(),
            &name,
            &name,
            &signer.public_key(),
            validity,
            serial(rng)?,
            &extensions,
        )?;
        Ok((prepared.sign_with_rng(&signer, rng)?, key))
    }
}

fn serial(rng: &mut (impl RngCore + CryptoRng)) -> Result<u64, Error> {
    let mut serial = [0; 8];
    rng.try_fill_bytes(&mut serial).map_err(Error::Entropy)?;
    Ok(u64::from_be_bytes(serial).max(1))
}

fn loopback_profile(
    validity: &Validity,
    extra_names: &[&str],
) -> Result<(DistinguishedName, Vec<super::Extension>), Error> {
    // Before anything is drawn for it. It is refused on issuing in any case.
    if !validity.is_ordered() {
        return Err(Error::Malformed(Fault::ValidityOrder));
    }
    let address = Ipv4Addr::LOCALHOST.to_string();
    let hosts = core::iter::once(address.as_str()).chain(extra_names.iter().copied());
    let names = super::cert::names_from_strings(hosts, crate::x509::HostInput::Concrete)?;
    Ok((
        DistinguishedName::common_name(&address),
        vec![
            extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
            extension::key_usage(KeyUsageBits::DIGITAL_SIGNATURE)?,
            extension::extended_key_usage(&[oid::ID_KP_SERVER_AUTH])?,
            extension::subject_alt_name(&names)?,
        ],
    ))
}
