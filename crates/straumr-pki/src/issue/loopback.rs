//! Application-facing certificate helpers.
use super::{IssueError, Issuer, Profile};
use crate::ident::ReferenceName;
use crate::x509::{
    CertSigner, Certificate, DeclaredRole, DistinguishedName, Error, Extension, GeneralName,
    KeyUsageBits, ParseLimit, Validity, extension, oid,
};
use alloc::{string::ToString, vec, vec::Vec};
use core::net::Ipv4Addr;
use straumr_base::entropy::OsRng;
use straumr_crypto::mldsa::{MlDsaPrivateKey, ParameterSet};
use straumr_crypto::{
    ec::{CurveId, EcdsaPrivateKey},
    rng::CryptoRng,
};

impl Certificate {
    /// Create an ephemeral P-384 server identity with an IP SAN for 127.0.0.1.
    /// Additional names may be DNS names or IPv4/IPv6 addresses.
    pub fn loopback_server(
        validity: &Validity,
        extra_names: &[ReferenceName],
    ) -> Result<(Self, EcdsaPrivateKey), IssueError> {
        // system source: `loopback_server_with_rng` takes another
        Self::loopback_server_with_rng(validity, extra_names, &mut OsRng)
    }

    /// Creates the same identity with a caller-supplied cryptographic RNG.
    pub fn loopback_server_with_rng(
        validity: &Validity,
        extra_names: &[ReferenceName],
        rng: &mut impl CryptoRng,
    ) -> Result<(Self, EcdsaPrivateKey), IssueError> {
        let (name, extensions) = loopback_profile(extra_names)?;
        let key = EcdsaPrivateKey::try_generate(CurveId::P384, rng).map_err(Error::from)?;
        let signer = CertSigner::Ecdsa(&key);
        let cert = Issuer::prepare_self_signed(
            &signer,
            Profile::from_extensions(
                &name,
                &signer.public_key(),
                validity,
                serial(rng)?,
                &extensions,
            ),
        )?
        .sign_with_rng(&signer, rng)?;
        Ok((cert, key))
    }

    /// Creates an ML-DSA loopback certificate and key with the same SANs and
    /// purpose as [`Self::loopback_server`]. Use an explicit private ML-DSA policy for TLS.
    pub fn loopback_mldsa(
        set: ParameterSet,
        validity: &Validity,
        extra_names: &[ReferenceName],
    ) -> Result<(Self, MlDsaPrivateKey), IssueError> {
        // system source: `loopback_mldsa_with_rng` takes another
        Self::loopback_mldsa_with_rng(set, validity, extra_names, &mut OsRng)
    }

    /// Uses the supplied RNG for key generation, serial number and signing.
    pub fn loopback_mldsa_with_rng(
        set: ParameterSet,
        validity: &Validity,
        extra_names: &[ReferenceName],
        rng: &mut impl CryptoRng,
    ) -> Result<(Self, MlDsaPrivateKey), IssueError> {
        let (name, extensions) = loopback_profile(extra_names)?;
        let key = MlDsaPrivateKey::try_generate(set, rng).map_err(Error::Entropy)?;
        let signer = CertSigner::MlDsa(&key);
        let prepared = Issuer::prepare_self_signed(
            &signer,
            Profile::from_extensions(
                &name,
                &signer.public_key(),
                validity,
                serial(rng)?,
                &extensions,
            ),
        )?;
        Ok((prepared.sign_with_rng(&signer, rng)?, key))
    }
}

fn serial(rng: &mut impl CryptoRng) -> Result<u64, Error> {
    let mut serial = [0; 8];
    rng.try_fill_bytes(&mut serial).map_err(Error::Entropy)?;
    Ok(u64::from_be_bytes(serial).max(1))
}

fn loopback_profile(
    extra_names: &[ReferenceName],
) -> Result<(DistinguishedName, Vec<Extension>), Error> {
    let address = Ipv4Addr::LOCALHOST.to_string();
    ParseLimit::Hosts.check(extra_names.len().saturating_add(1))?;
    let mut seen = std::collections::HashSet::new();
    let hosts = core::iter::once(ReferenceName::Ip(Ipv4Addr::LOCALHOST.into()))
        .chain(extra_names.iter().cloned());
    let names: Vec<_> = hosts
        .filter(|name| seen.insert(name.clone()))
        .map(GeneralName::from)
        .collect();
    Ok((
        DistinguishedName::common_name(&address),
        vec![
            extension::basic_constraints(DeclaredRole::EndEntity),
            extension::key_usage(KeyUsageBits::DIGITAL_SIGNATURE)?,
            extension::extended_key_usage(&[oid::ID_KP_SERVER_AUTH])?,
            extension::subject_alt_name(&names)?,
        ],
    ))
}
