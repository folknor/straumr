//! A deliberately partial view of certificates on OS-accepted paths.
use super::{
    KeyUsage, SerialNumber, SignatureAlgorithmIdentifier,
    extension::{Extensions, parse_key_usage},
    fault::ExtensionsField,
    oid,
};
use crate::signature_registry::{SignaturePolicy, Use};
use straumr_crypto::{
    der::{Reader, tag},
    keys::AnyPublicKey,
};
/// What decides about algorithms in a certificate below an anchor of the machine, and what a
/// response about it is checked by. The rest is not read: whether this crate would take it is no
/// question here, since the platform did. An intermediate that the peer sent has to pass the
/// strict reader besides, see `refused_path` of the platform verifiers. These parts are read as strictly as everywhere in this crate, so an RSA key without
/// its NULL parameters or a curve spelled out in full is refused.
///
/// The elements are only found here. Whoever needs one reads it, and a fault in it is nobody
/// else's: with a serial number that is odd an issuer still has its key.
pub(crate) struct Parts<'a> {
    serial: &'a [u8],
    /// As the signed part names it, and as the signature does.
    algorithms: [&'a [u8]; 2],
    /// This and the next two as encoded.
    pub(crate) issuer: super::NameRef<'a>,
    pub(crate) subject: super::NameRef<'a>,
    pub(crate) spki: &'a [u8],
    /// What comes after the key.
    rest: Reader<'a>,
}

impl<'a> Parts<'a> {
    pub(crate) fn of(cert: &'a [u8]) -> Option<Self> {
        let read = || -> Result<Self, straumr_crypto::der::Error> {
            let mut outer = Reader::new(cert).read_sequence()?;
            let found = crate::x509::cert::Located::locate(
                outer.read_sequence()?,
                |seq| {
                    if seq.peek_tag() == Some(tag::context::<0>()) {
                        seq.read_element()?.encoded();
                    }
                    Ok::<_, straumr_crypto::der::Error>(())
                },
                |r| Ok(r.read_element()?.encoded()),
                |r| Ok(r.read_element()?.encoded()),
            )?;
            Ok(Self {
                serial: found.serial,
                algorithms: [found.algorithm, outer.read_element()?.encoded()],
                issuer: found.issuer,
                subject: found.subject,
                spki: found.spki,
                rest: found.rest,
            })
        };
        read().ok()
    }

    /// Of any length, as in an OCSP response, but not negative.
    pub(crate) fn serial(&self) -> Option<SerialNumber> {
        SerialNumber::read(&mut Reader::new(self.serial)).ok()
    }

    /// The key usage, as far as it matters whether `key`, its own, may sign a response or a
    /// certificate for a responder. That is for ML-DSA, whose standard for certificates has rules
    /// for it, and for the rest the platform has seen to it. `None` if it cannot be told.
    pub(crate) fn usage(&self) -> Option<KeyUsage> {
        let mut rest = self.rest.clone();
        for unique_id in [tag::context_primitive::<1>(), tag::context_primitive::<2>()] {
            if rest.peek_tag() == Some(unique_id) {
                rest.read_element()
                    .map(straumr_crypto::der::DerElement::encoded)
                    .ok()?;
            }
        }
        let extensions = Extensions::read_last_field(ExtensionsField::Certificate, rest, 3).ok()?;
        match extensions.get(oid::KEY_USAGE) {
            Some(usage) => parse_key_usage(usage.value).ok(),
            None => Some(KeyUsage::Absent),
        }
    }

    /// The key, if it may sign certificates by `policy`.
    pub(crate) fn key(&self, policy: &SignaturePolicy) -> Option<AnyPublicKey> {
        policy.key_from_spki(Use::Chain, self.spki).ok()
    }

    pub(crate) fn algorithm(&self) -> Option<SignatureAlgorithmIdentifier<'a>> {
        let [inner, outer] = self.algorithms;
        use straumr_crypto::der::AlgorithmIdentifier;
        let outer = AlgorithmIdentifier::from_der(outer).ok()?;
        if !super::signed::Envelope::agrees(AlgorithmIdentifier::from_der(inner).ok()?, outer) {
            return None;
        }
        SignatureAlgorithmIdentifier::read(&outer).ok()
    }
}
