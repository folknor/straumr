//! Move the result of admission into immutable storage. No accessor runs a decoder.
use super::checked::Informative;
use super::*;
use crate::x509::{KeptAlgorithm, KeyIdentifier, SctList};
use alloc::sync::Arc;
use core::ops::Range;
use straumr_crypto::keys::AnyPublicKey;

pub(in crate::x509::cert) struct Decoded {
    der: Arc<Vec<u8>>,
    document: Range<usize>,
    tbs: Range<usize>,
    signature: Range<usize>,
    algorithm: KeptAlgorithm,
    serial: SerialNumber,
    names: (Name, Name),
    issuer: Range<usize>,
    subject: Range<usize>,
    spki: Range<usize>,
    bits: Range<usize>,
    key: AnyPublicKey,
    critical: Vec<(OidBuf, Processing)>,
    nocheck: bool,
    validity: Validity,
    usage: KeyUsage,
    constraints: CaConstraints,
    policies: Policies,
    counters: Option<PolicyConstraints>,
    ski: Option<Informative<KeyIdentifier>>,
    scts: Option<Informative<SctList>>,
    extensions: inspection::List,
    count: Option<core::num::NonZeroUsize>,
    dns: Vec<PresentedDns<String>>,
    ips: Vec<IpAddr>,
    emails: Vec<String>,
    uris: Vec<String>,
    directory: Vec<Name>,
    #[cfg(test)]
    forms: GeneralNameForms,
    version: Version,
}

impl CertificateRef<'_> {
    pub(crate) fn into_certificate(self, der: &Arc<Vec<u8>>, start: usize) -> Certificate {
        let f = self.fields;
        let end = start + f.der.len();
        let tbs = start + f.tbs.start..start + f.tbs.end;
        let loc = f.locations;
        let at = tbs.start;
        let spki = at + loc.spki_end - f.spki_der().as_bytes().len()..at + loc.spki_end;
        let fields = tbs.end - loc.fields_len..tbs.end;
        Certificate(Arc::new(Decoded {
            critical: f
                .critical
                .iter()
                .map(|e| (e.kind.oid().into(), e.processing))
                .collect(),
            nocheck: f.ocsp_nocheck,
            document: start..end,
            tbs,
            signature: end - f.signed.signature().len()..end,
            algorithm: f.signed.algorithm().keep(),
            names: f.decoded_names,
            issuer: at + loc.issuer..at + loc.validity,
            subject: at + loc.subject..spki.start,
            bits: spki.end - f.bits.len()..spki.end,
            spki,
            key: self.key,
            validity: f.validity,
            serial: f.serial,
            usage: f.usage,
            constraints: f.constraints,
            policies: f.policies,
            counters: f.counters,
            ski: f.ski,
            scts: f.scts,
            extensions: inspection::List::keep(fields, f.prefix, &f.extensions),
            count: f.san.count,
            dns: f.san.dns.into_iter().map(PresentedDns::owned).collect(),
            ips: f.san.ips,
            emails: f.san.emails.into_iter().map(String::from).collect(),
            uris: f.san.uris.into_iter().map(String::from).collect(),
            directory: f.san.directory,
            #[cfg(test)]
            forms: f.san.forms,
            version: f.version,
            der: Arc::clone(der),
        }))
    }
}

impl Certificate {
    /// Decode a signed certificate, without establishing trust or checking its signature.
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        Self::from_der_with_budget(der, crate::x509::ParseBudget::STANDARD)
    }
    /// Apply the input budget before decoding the signed document.
    pub fn from_der_with_budget(
        der: Vec<u8>,
        budget: crate::x509::ParseBudget,
    ) -> Result<Self, Error> {
        budget.admit(der.len(), 0)?;
        let der = Arc::new(der);
        Ok(Self::decode_checked(&der)?.into_certificate(&der, 0))
    }
    /// Decode a PEM certificate under the standard parsing limits.
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        Self::from_pem_with_budget(pem, crate::x509::ParseBudget::STANDARD)
    }
    /// Apply the supplied budget to the decoded certificate.
    pub fn from_pem_with_budget(
        pem: &str,
        budget: crate::x509::ParseBudget,
    ) -> Result<Self, Error> {
        budget.pem(pem)?;
        Self::from_der_with_budget(pem_decode(pem, PEM_LABEL)?, budget)
    }
    /// The original document, including its signature.
    pub fn to_der(&self) -> &[u8] {
        &self.0.der[self.0.document.clone()]
    }
    /// The original certificate in PEM form.
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_LABEL, self.to_der())
    }
    /// SHA-256 of the original certificate.
    pub fn fingerprint(&self) -> crate::CertSha256 {
        crate::CertSha256::of_der(self.to_der())
    }
    /// SHA-1 thumbprint for legacy identifiers. Use the SHA-256 fingerprint for trust decisions.
    pub fn sha1_thumbprint(&self) -> crate::CertSha1 {
        self.into()
    }
    /// The serial as issued. Peer admission also requires a positive value.
    pub fn serial_number(&self) -> SerialNumber {
        self.0.serial.clone()
    }
    /// The exact issuer Name TLV for linking and OCSP hashing.
    pub fn issuer_der(&self) -> NameRef<'_> {
        EncodedName(&self.0.der[self.0.issuer.clone()])
    }
    /// The exact subject Name TLV for linking.
    pub fn subject_der(&self) -> NameRef<'_> {
        EncodedName(&self.0.der[self.0.subject.clone()])
    }
    /// The decoded issuer with its original attribute order and encodings.
    pub fn issuer(&self) -> Name {
        self.0.names.0.clone()
    }
    /// The decoded subject, which may be empty when a critical SAN names the holder.
    pub fn subject(&self) -> Name {
        self.0.names.1.clone()
    }
    /// Whether the issuer and subject encodings agree. This makes no claim about the signature.
    pub fn is_self_issued(&self) -> bool {
        self.issuer_der() == self.subject_der()
    }
    /// The original SubjectPublicKeyInfo, preserving compressed point encodings.
    pub fn spki_der(&self) -> SpkiRef<'_> {
        SpkiRef::framed(&self.0.der[self.0.spki.clone()], self.0.bits.len())
    }
    pub(crate) fn subject_public_key_bits(&self) -> &[u8] {
        &self.0.der[self.0.bits.clone()]
    }
    /// Structural key, including legacy RSA sizes. Apply the relying party's key policy before use.
    pub fn decoded_key(&self) -> &AnyPublicKey {
        &self.0.key
    }
    /// Compare the certified key with a key held by the caller, independently of strength policy.
    pub fn subject_public_key_matches(&self, key: &AnyPublicKey) -> bool {
        certifies(self.decoded_key(), key)
    }
    /// The agreed signature identifier including its parameters.
    pub fn signature_algorithm(&self) -> SignatureAlgorithmIdentifier<'_> {
        self.0.algorithm.get()
    }
    /// Only the OID. The parameters can also affect verification.
    pub fn signature_algorithm_oid(&self) -> Oid<'_> {
        self.signature_algorithm().oid()
    }
    pub(crate) fn ocsp_nocheck(&self) -> bool {
        self.0.nocheck
    }
    pub(crate) fn critical(&self) -> impl Iterator<Item = (Kind<'_>, Processing)> {
        self.0
            .critical
            .iter()
            .map(|(oid, processing)| (Kind::of(oid.as_oid()), *processing))
    }
    pub(crate) fn input(&self) -> crate::x509::signed::SignatureInput<'_> {
        crate::x509::signed::SignatureInput::stored(
            self.signature_algorithm(),
            &self.0.der[self.0.tbs.clone()],
            straumr_crypto::signature::Signature(&self.0.der[self.0.signature.clone()]),
        )
    }
    /// Verify the signature alone. This checks neither the path nor algorithm policy.
    pub fn verify_signature_with(&self, issuer: &AnyPublicKey) -> Result<(), Error> {
        self.input().verify(issuer)
    }
    /// Check key and signature policy and verify the signature. The caller establishes trust.
    pub fn verify_signature_with_policy(
        &self,
        issuer: &AnyPublicKey,
        policy: &crate::signature_registry::SignaturePolicy,
    ) -> Result<(), crate::x509::Unverified> {
        self.input().evidence().verify_with_policy(issuer, policy)
    }
    /// The inclusive interval in which the certificate may be valid.
    pub fn validity(&self) -> Validity {
        self.0.validity.clone()
    }
    /// The subject key identifier if supplied by the issuer. One that cannot be read is an
    /// error here alone, since it says nothing about trust.
    pub fn subject_key_identifier(&self) -> Result<Option<KeyIdentifier>, Error> {
        self.0.ski.clone().transpose()
    }
    /// Whether a SAN extension exists, including forms this crate does not match.
    pub fn has_subject_alt_name(&self) -> bool {
        self.0.count.is_some()
    }
    /// DNS patterns as encoded, preserving case and a final root dot.
    pub fn subject_alt_names(&self) -> Vec<String> {
        self.0
            .dns
            .iter()
            .map(|n| String::from(n.borrow().encoded()))
            .collect()
    }
    /// IP addresses in SAN order.
    pub fn subject_alt_ips(&self) -> Vec<IpAddr> {
        self.0.ips.clone()
    }
    /// Mailbox entries in SAN order.
    pub fn subject_alt_emails(&self) -> Vec<String> {
        self.0.emails.clone()
    }
    /// URI entries in SAN order.
    pub fn subject_alt_uris(&self) -> Vec<String> {
        self.0.uris.clone()
    }
    /// Directory names in SAN order.
    pub fn subject_alt_directory_names(&self) -> Vec<Name> {
        self.0.directory.clone()
    }
    /// CA authorization according to the certificate version and basic constraints.
    pub fn ca_status(&self) -> CaStatus {
        self.0.constraints.status
    }
    /// Key usage including whether the extension was present.
    pub fn key_usage(&self) -> KeyUsage {
        self.0.usage
    }
    /// Purposes allowed by the extended key usage extension.
    pub fn extended_key_usages(&self) -> ExtendedKeyUsage {
        self.0.constraints.eku.clone()
    }
    /// Permitted and excluded subtrees, if specified.
    pub fn name_constraints(&self) -> Option<NameConstraints> {
        self.0.constraints.names.clone()
    }
    /// The policy identifiers in wire order, if specified.
    pub fn certificate_policies(&self) -> Option<Vec<PolicyOid>> {
        let oids = &self.0.policies.oids;
        (!oids.is_empty()).then(|| oids.clone())
    }
    /// The policy mappings in wire order, if specified.
    pub fn policy_mappings(&self) -> Option<Vec<PolicyMapping>> {
        let mappings = &self.0.policies.mappings;
        (!mappings.is_empty()).then(|| mappings.clone())
    }
    /// Policy processing counters, if specified.
    pub fn policy_constraints(&self) -> Option<PolicyConstraints> {
        self.0.counters
    }
    /// The skip count for anyPolicy, if specified.
    pub fn inhibit_any_policy(&self) -> Option<u32> {
        self.0.policies.limits.any
    }
    /// The decoded signed certificate timestamp list, if present. One that cannot be read, or
    /// that has more than [`MAX_SCTS`](crate::x509::sct::MAX_SCTS) entries, is an error here
    /// alone, since path validation does not go by it.
    pub fn embedded_scts(&self) -> Result<Option<SctList>, Error> {
        self.0.scts.clone().transpose()
    }
    /// All extensions in wire order, including unrecognized extensions.
    pub fn extensions(&self) -> Vec<Extension> {
        self.split_at_extensions()
            .1
            .iter()
            .map(Extension::from)
            .collect()
    }
    pub(crate) fn split_at_extensions(&self) -> (&[u8], IndexedExtensions<'_>) {
        self.0.extensions.get(&self.0.der)
    }
    #[cfg(test)]
    pub(crate) fn tbs_der(&self) -> &[u8] {
        &self.0.der[self.0.tbs.clone()]
    }
    /// The certificate version, numbered from one.
    pub fn version(&self) -> u8 {
        self.0.version as u8 + 1
    }
    #[cfg(test)]
    pub(crate) fn critical_extension_oids(&self) -> Vec<Oid<'_>> {
        self.split_at_extensions()
            .1
            .iter()
            .filter(|e| e.critical)
            .map(|e| e.id)
            .collect()
    }
    #[cfg(test)]
    pub(crate) fn sans(&self) -> SubjectAltNames<'_> {
        SubjectAltNames {
            count: self.0.count,
            forms: self.0.forms,
            dns: self.0.dns.iter().map(PresentedDns::borrow).collect(),
            ips: self.0.ips.clone(),
            emails: self.0.emails.iter().map(String::as_str).collect(),
            uris: self.0.uris.iter().map(String::as_str).collect(),
            directory: self.0.directory.clone(),
            unread_directory: false,
        }
    }
}
