//! A certificate that may be damaged, asked one question at a time.
//!
//! Retain offsets in immutable DER, never references into a movable owner.
//! Each question depends only on the fields it used to read. In particular
//! neither a bad TBS nor an absent signature hides the outer algorithm.
use super::frame::Frame;
use super::tbs::Tbs;
use super::{CaStatus, CertificateInspection, PEM_LABEL, Version, certifies};
use crate::x509::extension::{
    Contents, ExtendedKeyUsage, Extension, ExtensionRef, Extensions, KeyUsage, Kind,
    NameConstraints, PolicyConstraints, PolicyMapping, PolicyOid,
};
use crate::x509::fault::{NameField, TextName};
use crate::x509::general_name::{
    GeneralNameForm as Form, directory_san_name, dns_san_name, ia5_san_name, ip_san_name,
    walk_general_names,
};
use crate::x509::signed::{Envelope, KeptEnvelope};
use crate::x509::{
    EncodedName, Error, Fault, Name, NameRef, ParseBudget, SerialNumber,
    SignatureAlgorithmIdentifier, SpkiRef, Validity,
};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::ops::Range;
use std::sync::OnceLock;
use straumr_crypto::der::{Oid, OidBuf, Reader, pem_encode};

impl CertificateInspection {
    /// Wraps existing certificate DER (validating only that it is a single
    /// SEQUENCE with no trailing bytes). Rejecting trailing junk is
    /// important so `to_der()` returns the same bytes a hash of the cert
    /// would commit to - two implementations parsing the same blob agree.
    /// This checks only the envelope. [`check_well_formed`](Self::check_well_formed) reads
    /// the rest whatever algorithms it uses, and
    /// [`Certificate::from_der`](crate::x509::Certificate::from_der) looks closer still.
    pub fn from_der(der: Vec<u8>) -> Result<CertificateInspection, Error> {
        ParseBudget::STANDARD.der(der.len())?;
        Reader::only_sequence(&der)?;
        Ok(CertificateInspection::owned(der))
    }

    /// SHA-256 fingerprint over the original DER.
    pub fn fingerprint(&self) -> crate::fingerprint::CertSha256 {
        crate::fingerprint::CertSha256::of_der(self.to_der())
    }

    /// Parses a PEM `CERTIFICATE` document. The decoded body goes through the
    /// same structural check as [`CertificateInspection::from_der`]: a single SEQUENCE
    /// with no trailing bytes.
    pub fn from_pem(pem: &str) -> Result<CertificateInspection, Error> {
        Self::from_der(ParseBudget::STANDARD.pem(pem, PEM_LABEL)?)
    }

    /// The DER encoding.
    pub fn to_der(&self) -> &[u8] {
        &self.document.der
    }

    /// The PEM encoding.
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_LABEL, &self.document.der)
    }

    /// The non-negative serial number, of at most 20 octets.
    pub fn serial_number(&self) -> Result<SerialNumber, Error> {
        self.tbs()?.serial.clone()
    }

    /// Its envelope, once the two signature algorithms are found to be the same (RFC 5280
    /// §4.1.1.2). The parameters count too, so this catches a difference in either.
    /// Whoever let them differ would leave it to an attacker which of them is weak.
    pub(super) fn consistent(&self) -> Result<&Inspection, Error> {
        let inspection = self.inspection()?;
        if !self.tbs()?.consistent {
            return Err(Error::Malformed(Fault::SignatureAlgorithms));
        }
        Ok(inspection)
    }

    /// Whether its signature rests on SHA-1 or something older. It fails for one whose
    /// algorithm cannot be told, and asks for nothing else of the certificate.
    pub(crate) fn signed_with_broken_hash(&self) -> Result<bool, Error> {
        self.consistent()?.broken_hash
    }

    /// The certificate issuer.
    pub fn issuer(&self) -> Result<Name, Error> {
        self.tbs()?.issuer_name()
    }

    /// The raw DER bytes of the certificate's `issuer` field - the full
    /// `Name` TLV (`30 LL ...`). Used for byte-exact chain-building matches
    /// (RFC 5280 §7.1 requires byte equality for issuer/subject linking).
    // Consumed by the path validator (`pki`).
    pub(crate) fn issuer_der(&self) -> Result<NameRef<'_>, Error> {
        Ok(EncodedName(self.tbs()?.issuer_der()))
    }

    /// Uses the same exact Name comparison as chain building. A rollover
    /// can be self-issued without being signed by its new subject key.
    // Envelope-only certificates have no parsed frame to query.
    pub fn is_self_issued(&self) -> Result<bool, Error> {
        Ok(self.issuer_der()? == self.subject_der()?)
    }

    /// The certificate subject.
    pub fn subject(&self) -> Result<Name, Error> {
        self.tbs()?.subject_name()
    }

    /// The raw DER bytes of the certificate's `subject` field - the full
    /// `Name` TLV. Used for byte-exact chain-building matches.
    pub(crate) fn subject_der(&self) -> Result<NameRef<'_>, Error> {
        Ok(EncodedName(self.tbs()?.subject_der()))
    }

    /// The subject's public key as an algorithm-agnostic [`AnyPublicKey`]
    /// (every SPKI algorithm [`AnyPublicKey::from_spki_der`] accepts; an
    /// `id-RSASSA-PSS` key SPKI is [`AnyPublicKey::RsaPss`] with its RFC
    /// 4055 restriction preserved).
    ///
    /// [`AnyPublicKey`]: straumr_crypto::keys::AnyPublicKey
    /// [`AnyPublicKey::from_spki_der`]: straumr_crypto::keys::AnyPublicKey::from_spki_der
    /// [`AnyPublicKey::RsaPss`]: straumr_crypto::keys::AnyPublicKey::RsaPss
    pub fn subject_public_key(&self) -> Result<straumr_crypto::keys::AnyPublicKey, Error> {
        Ok(straumr_crypto::keys::AnyPublicKey::from_spki_der(
            self.spki_der()?.as_bytes(),
        )?)
    }

    /// [`subject_public_key`](Self::subject_public_key) with an RSA key of one of
    /// `sizes`, via [`AnyPublicKey::from_spki_der_with_rsa_sizes`].
    /// [`ModulusSizes::SUPPORTED`](straumr_crypto::rsa::ModulusSizes::SUPPORTED) has keys that
    /// are too small to be worth anything: pair it with a policy gate such as
    /// [`verify_signature_with_policy`](Self::verify_signature_with_policy)
    /// so the key size is still decided explicitly.
    ///
    /// [`AnyPublicKey::from_spki_der_with_rsa_sizes`]: straumr_crypto::keys::AnyPublicKey::from_spki_der_with_rsa_sizes
    pub fn subject_public_key_with_rsa_sizes(
        &self,
        sizes: straumr_crypto::rsa::ModulusSizes,
    ) -> Result<straumr_crypto::keys::AnyPublicKey, Error> {
        Ok(
            straumr_crypto::keys::AnyPublicKey::from_spki_der_with_rsa_sizes(
                self.spki_der()?.as_bytes(),
                sizes,
            )?,
        )
    }

    /// `true` when `key` is the subject public key this certificate certifies.
    ///
    /// Both sides are compared as their *canonical* `SubjectPublicKeyInfo`
    /// re-encoding ([`AnyPublicKey::to_spki_der`]), so the answer is
    /// independent of how the certificate happened to encode the key -
    /// non-canonical parameter encodings do not cause false negatives.
    /// Different algorithms (or the same algorithm on a different curve /
    /// parameter set) never match, with one deliberate exception: the two
    /// RSA forms ([`AnyPublicKey::Rsa`] and [`AnyPublicKey::RsaPss`]) are
    /// compared on the RSA key itself, so an RSA private key's public half
    /// (always the `rsaEncryption` form) matches a certificate that
    /// certifies the same modulus under an `id-RSASSA-PSS`
    /// AlgorithmIdentifier (two `RsaPss` keys have to agree on their
    /// restrictions too) - the key does belong to that certificate; the
    /// PSS restriction governs how it may be *used*, which is
    /// [`subject_public_key`](Self::subject_public_key)'s job to report.
    /// Faults in other fields, such as the names, are no matter here.
    ///
    /// This is the check behind "does this private key belong to this
    /// certificate": derive the public key from the private key and pass it
    /// here (e.g. before installing a TLS identity or signing with a CA key).
    ///
    /// [`AnyPublicKey::to_spki_der`]: straumr_crypto::keys::AnyPublicKey::to_spki_der
    /// [`AnyPublicKey::Rsa`]: straumr_crypto::keys::AnyPublicKey::Rsa
    /// [`AnyPublicKey::RsaPss`]: straumr_crypto::keys::AnyPublicKey::RsaPss
    pub fn subject_public_key_matches(
        &self,
        key: &straumr_crypto::keys::AnyPublicKey,
    ) -> Result<bool, Error> {
        // A pure comparison against a key the caller already holds, so the
        // small-RSA floor of the default parser protects nothing here.
        let certified =
            straumr_crypto::keys::AnyPublicKey::parse_spki(self.spki_der()?.as_bytes())?;
        Ok(certifies(&certified, key))
    }

    /// The DER `SubjectPublicKeyInfo` exactly as encoded in the certificate
    /// (the full tag-length-value), borrowed from the stored DER.
    ///
    /// Unlike `subject_public_key()?.to_spki_der()` - which re-encodes the SPKI
    /// from the parsed key and so can differ for a non-canonically encoded
    /// certificate - this returns the original on-the-wire bytes. Hash these
    /// directly for public-key pinning (e.g. curl/OpenSSL
    /// `--pinnedpubkey sha256//...`, which pins `SHA-256(SPKI)`).
    pub fn spki_der(&self) -> Result<SpkiRef<'_>, Error> {
        SpkiRef::from_der(self.tbs()?.spki_der()?)
    }

    /// The identifier carried by the subjectKeyIdentifier extension, if present.
    pub fn subject_key_identifier(&self) -> Result<Option<crate::x509::KeyIdentifier>, Error> {
        self.read_extension(Kind::SubjectKey)?.ski.transpose()
    }

    /// Verifies the certificate signature against `issuer`, dispatching on the
    /// certificate's `signatureAlgorithm` - OID and parameters, see
    /// [`signature_algorithm`](Self::signature_algorithm) - through
    /// [`crate::signature_registry`] (RSA PKCS#1 v1.5 and PSS, ECDSA on every
    /// supported curve).
    ///
    /// As mandated by RFC 5280 §4.1.1.2, this first confirms the outer
    /// `signatureAlgorithm` is byte-identical to the inner
    /// `TBSCertificate.signature` AlgorithmIdentifier (returning
    /// [`Fault::SignatureAlgorithms`] otherwise), closing the signature-algorithm-
    /// confusion gap where an attacker pairs a strong inner algid with a weak
    /// (attacker-controlled) outer one. An empty signature is [`Error::Malformed`] too.
    ///
    /// This checks the signature against the supplied key without applying
    /// a strength policy. Use [`Self::verify_signature_with_policy`] to
    /// restrict algorithms and key sizes.
    pub fn verify_signature_with(
        &self,
        issuer: &straumr_crypto::keys::AnyPublicKey,
    ) -> Result<(), Error> {
        self.consistent()?.envelope.signed()?.verify(issuer)
    }

    /// [`verify_signature_with`](Self::verify_signature_with) behind a
    /// [`SignaturePolicy`](crate::signature_registry::SignaturePolicy) gate -
    /// the check the TLS chain validator applies to every chain signature:
    /// the registry entry the signature dispatches to must be on the
    /// policy's whitelist, and the issuer key must pass
    /// [`SignaturePolicy::admit_key`](crate::signature_registry::SignaturePolicy::admit_key)
    /// (under [`SignaturePolicy::modern`](crate::signature_registry::SignaturePolicy::modern):
    /// RSA of 2048 to 8192 bits, EC on P-256, P-384 or P-521).
    /// A key incompatible with a known signature algorithm gives
    /// [`Unverified::Failed`](crate::x509::Unverified::Failed). For a compatible
    /// pair the policy can refuse the algorithm or key with [`Error::DisallowedAlgorithm`]
    /// or [`Error::DisallowedKey`] before verification. An empty signature, and
    /// one with another algorithm inside than outside, is [`Error::Malformed`] before that.
    ///
    /// This is how a caller outside TLS opts in to legacy keys: read the issuer key with
    /// [`SignaturePolicy::key_from_spki`](crate::signature_registry::SignaturePolicy::key_from_spki)
    /// under `SignaturePolicy::modern().with_min_rsa_bits(512)` and verify
    /// under that same policy.
    pub fn verify_signature_with_policy(
        &self,
        issuer: &straumr_crypto::keys::AnyPublicKey,
        policy: &crate::signature_registry::SignaturePolicy,
    ) -> Result<(), crate::x509::Unverified> {
        let signature = self
            .consistent()
            .map_err(crate::x509::Unverified::Unchecked)?
            .envelope
            .signed()
            .map_err(crate::x509::Unverified::Unchecked)?;
        signature.verify_with_policy(issuer, policy)
    }

    /// The OID of the certificate's outer `signatureAlgorithm` field,
    /// parameters ignored. For inspection only. Verification through the registry
    /// takes [`signature_algorithm`](Self::signature_algorithm), which
    /// carries the parameters an `id-RSASSA-PSS` signature needs.
    pub fn signature_algorithm_oid(&self) -> Result<Oid<'_>, Error> {
        Ok(self.inspection()?.envelope.algorithm_oid())
    }

    /// The certificate's outer `signatureAlgorithm` - OID plus the
    /// parameters that select the verifier (the `RSASSA-PSS-params` of an
    /// `id-RSASSA-PSS` signature, RFC 4055 §3.1). See
    /// [`SignatureAlgorithmIdentifier::from_der`] for what is rejected.
    ///
    /// [`SignatureAlgorithmIdentifier::from_der`]: crate::x509::SignatureAlgorithmIdentifier::from_der
    pub fn signature_algorithm(&self) -> Result<SignatureAlgorithmIdentifier<'_>, Error> {
        self.inspection()?.envelope.algorithm()
    }

    /// The certificate's validity period (`notBefore` / `notAfter`).
    pub fn validity(&self) -> Result<Validity, Error> {
        self.tbs()?.validity()
    }

    /// The dNSName entries of the `subjectAltName` extension, or an empty list
    /// if the certificate has no such extension.
    pub fn subject_alt_names(&self) -> Result<Vec<String>, Error> {
        self.alt_names(|form, value| {
            let dns = (form == Form::Dns).then(|| dns_san_name(value));
            Ok(dns.transpose()?.map(|n| String::from(n.encoded())))
        })
    }

    /// What `f` makes of the entries of the `subjectAltName`, without those that it has
    /// nothing for.
    fn alt_names<T>(
        &self,
        mut f: impl FnMut(Form, &[u8]) -> Result<Option<T>, Error>,
    ) -> Result<Vec<T>, Error> {
        let names = self
            .checked_extensions()?
            .get(Kind::San.oid())
            .map(|ext| {
                let value = ext.value;
                let mut names = Vec::new();
                walk_general_names(value, |entry| {
                    names.extend(f(entry.form, entry.value)?);
                    Ok(())
                })?;
                Ok::<_, Error>(names)
            })
            .transpose()?;
        Ok(names.unwrap_or_default())
    }

    /// Whether the certificate carries a `subjectAltName` extension at all -
    /// regardless of which `GeneralName` variants it holds.
    ///
    /// An IP-only SAN gives an empty [`CertificateInspection::subject_alt_names`]
    /// list but this method still returns true. TLS hostname verification
    /// requires a matching DNS or IP SAN regardless of the common name.
    pub fn has_subject_alt_name(&self) -> Result<bool, Error> {
        Ok(self.checked_extensions()?.get(Kind::San.oid()).is_some())
    }

    /// The iPAddress entries of the `subjectAltName` extension, returned as
    /// IPv4 or IPv6 addresses per
    /// RFC 5280 §4.2.1.6.
    ///
    /// IPv4-mapped-IPv6 addresses (`::ffff:0.0.0.0/96` - 16-byte entries
    /// whose first 10 bytes are zero and bytes 10..12 are `0xff 0xff`)
    /// are rejected: the host-level TCP/IP stack treats them as the
    /// embedded IPv4, but a name-constraints checker comparing 16-byte
    /// blobs would not. To avoid that scope confusion this accessor
    /// refuses to surface them at all; senders that genuinely mean to
    /// bind the IPv4 address should put it in a 4-byte iPAddress entry
    /// instead.
    pub fn subject_alt_ips(&self) -> Result<Vec<IpAddr>, Error> {
        self.alt_names(|form, value| {
            let ip = (form == Form::Ip).then(|| ip_san_name(value));
            ip.transpose()
        })
    }

    /// The rfc822Name entries of the `subjectAltName` extension (RFC 5280
    /// §4.2.1.6), verbatim, or an empty list if the certificate has no such
    /// extension. Each entry must be non-empty printable ASCII (an IA5String
    /// with no control characters) and not of spaces alone, else the certificate is
    /// `Malformed`.
    pub fn subject_alt_emails(&self) -> Result<Vec<String>, Error> {
        self.alt_names(|form, value| {
            let email = (form == Form::Email).then(|| ia5_san_name(TextName::Email, value));
            Ok(email.transpose()?.map(String::from))
        })
    }

    /// The uniformResourceIdentifier entries of the `subjectAltName`
    /// extension, verbatim, or an empty list if the certificate has no such
    /// extension. Each entry must be non-empty printable ASCII and not of spaces
    /// alone, else the certificate is `Malformed`.
    pub fn subject_alt_uris(&self) -> Result<Vec<String>, Error> {
        self.alt_names(|form, value| {
            let uri = (form == Form::Uri).then(|| ia5_san_name(TextName::Uri, value));
            Ok(uri.transpose()?.map(String::from))
        })
    }

    /// The directoryName entries of the `subjectAltName` extension, or an empty
    /// list if the certificate has no such extension. An empty name, which names
    /// nobody, is [`Error::Malformed`] (RFC 5280 §4.2.1.6).
    pub fn subject_alt_directory_names(&self) -> Result<Vec<Name>, Error> {
        self.alt_names(|form, value| {
            let name = (form == Form::Directory).then(|| directory_san_name(value));
            name.transpose()
        })
    }

    /// Classifies the certificate using its version and basicConstraints.
    /// Path length limits above [`u32::MAX`] are reported as [`u32::MAX`].
    /// Use [`Self::extensions`] for the original encoding.
    pub fn ca_status(&self) -> Result<CaStatus, Error> {
        let stated = self.read_extension(Kind::Basic)?.role;
        Ok(self.tbs()?.version.ca_status(stated))
    }

    /// Returns the parsed `nameConstraints` extension (RFC 5280 §4.2.1.10),
    /// or `None` if the certificate has none. The dNSName, iPAddress,
    /// rfc822Name, uniformResourceIdentifier and directoryName subtrees are
    /// surfaced by form; any other GeneralName form is recorded in
    /// `NameSubtrees::unsupported_forms` so the chain validator can fail
    /// closed when a subordinate certificate presents a name of that form.
    pub fn name_constraints(&self) -> Result<Option<NameConstraints>, Error> {
        Ok(self.read_extension(Kind::Names)?.names)
    }

    /// Returns the `policyIdentifier` OIDs from the `certificatePolicies`
    /// extension (RFC 5280 §4.2.1.4), in order, or `None` if the
    /// certificate has no such extension. `anyPolicy` (2.5.29.32.0) is
    /// surfaced like any other OID - the policy-tree validator interprets it.
    ///
    /// Policy qualifiers have to be framed as such and are not returned. Path validation
    /// refuses a certificate with one that RFC 5280 does not define if the extension is
    /// critical, and that is no fault here.
    ///
    /// A list of more entries than [`crate::x509::ParseLimit::CertificatePolicies`] allows is
    /// [`Error::LimitExceeded`] (it bounds RFC 5280 §6.1 policy-tree fan-out).
    pub fn certificate_policies(&self) -> Result<Option<Vec<PolicyOid>>, Error> {
        let oids = self.read_extension(Kind::Policies)?.policies.oids;
        Ok((!oids.is_empty()).then_some(oids))
    }

    /// Returns the `policyMappings` extension (RFC 5280 §4.2.1.5) as a list of
    /// `(issuerDomainPolicy, subjectDomainPolicy)` OID pairs, or `None` if
    /// absent.
    ///
    /// RFC 5280 §4.2.1.5: a CA MUST NOT map to or from `anyPolicy`; such a
    /// mapping is rejected as malformed.
    ///
    /// A list of more pairs than [`crate::x509::ParseLimit::PolicyMappings`] allows is
    /// [`Error::LimitExceeded`] (it bounds RFC 5280 §6.1 policy-tree fan-out).
    pub fn policy_mappings(&self) -> Result<Option<Vec<PolicyMapping>>, Error> {
        let mappings = self.read_extension(Kind::Mappings)?.policies.mappings;
        Ok((!mappings.is_empty()).then_some(mappings))
    }

    /// Returns the `policyConstraints` extension (RFC 5280 §4.2.1.11) as
    /// `(requireExplicitPolicy, inhibitPolicyMapping)` skip-counts, each
    /// `Option<u32>` (`None` when that field is absent). Returns `None` for the whole extension if the
    /// certificate carries no `policyConstraints` extension.
    /// Counts above [`u32::MAX`] are reported as [`u32::MAX`].
    /// Use [`Self::extensions`] for the original encoding.
    pub fn policy_constraints(&self) -> Result<Option<PolicyConstraints>, Error> {
        Ok(self.read_extension(Kind::Constraints)?.counters)
    }

    /// Returns the `inhibitAnyPolicy` skip-count (RFC 5280 §4.2.1.14), or
    /// `None` if the extension is absent.
    /// Counts above [`u32::MAX`] are reported as [`u32::MAX`].
    /// Use [`Self::extensions`] for the original encoding.
    pub fn inhibit_any_policy(&self) -> Result<Option<u32>, Error> {
        Ok(self.read_extension(Kind::InhibitAny)?.policies.limits.any)
    }

    /// Parses the embedded SCT list, including entries of unknown versions.
    pub fn embedded_scts(&self) -> Result<Option<crate::x509::SctList>, Error> {
        self.read_extension(Kind::Sct)?.scts.transpose()
    }

    /// The parts of the `TBSCertificate` that a precertificate has in common with it: the
    /// contents before the extensions, and the extensions. For [`crate::x509::sct`].
    pub(crate) fn split_at_extensions(&self) -> Result<(&[u8], IndexedExtensions<'_>), Error> {
        self.tbs()?.extensions()
    }

    /// Returns the certificate's declared key usages, if the extension is present.
    pub fn key_usage(&self) -> Result<KeyUsage, Error> {
        Ok(self.read_extension(Kind::Usage)?.usage)
    }

    /// Returns the presence and purpose OIDs of the `extKeyUsage` extension.
    pub fn extended_key_usages(&self) -> Result<ExtendedKeyUsage, Error> {
        Ok(self.read_extension(Kind::Extended)?.eku)
    }

    /// Returns every v3 extension carried by this certificate, in order,
    /// unrecognized ones included.
    pub fn extensions(&self) -> Result<Vec<Extension>, Error> {
        Ok(self
            .checked_extensions()?
            .iter()
            .map(Extension::from)
            .collect())
    }

    /// The certificate's extensions, whose own structure is in order. That says nothing about
    /// the names, the validity and the key.
    fn checked_extensions(&self) -> Result<IndexedExtensions<'_>, Error> {
        Ok(self.split_at_extensions()?.1)
    }

    /// What `read` makes of the value of the extension `id`, or `None` if there is no such
    /// extension.
    fn read_extension(&self, kind: Kind<'static>) -> Result<Contents<'_>, Error> {
        let mut out = Contents::default();
        if let Some(extension) = self.checked_extensions()?.get(kind.oid()) {
            out.extension(extension)?;
        }
        Ok(out)
    }

    /// Checks all of the certificate that can be judged whatever algorithms it
    /// uses:
    ///
    /// - The two signature AlgorithmIdentifiers are the same and name an
    ///   algorithm, and there is a signature. Parameters are not looked into.
    /// - The version, a serial number that is not negative and has a magnitude
    ///   of at most 20 octets,
    ///   and `notBefore` no later than `notAfter`.
    /// - The names can be read, the issuer is not empty, and if the subject is, there is a
    ///   critical `subjectAltName`.
    /// - The public key is framed as one, whatever its algorithm.
    /// - The framing of the extensions, none of them twice, and the dNSName
    ///   entries.
    ///
    /// [`Error::ExtensionLimit`] and [`Error::UnsupportedName`] say that this crate reads
    /// no further, because there are more extensions or another type of value in a name
    /// than it takes, and nothing about whether the certificate is sound. Entries of
    /// a `subjectAltName` in forms it does not know are no matter here.
    ///
    /// Whatever [`Certificate::from_der`](crate::x509::Certificate::from_der) accepts passes
    /// here too. That one looks closer, at the key, the parameters of the signature and the contents of the
    /// extensions that path validation goes by. So only that one refuses an authority whose
    /// empty subject has a critical `subjectAltName` in its place. Neither verifies the signature.
    pub fn check_well_formed(&self) -> Result<(), Error> {
        // Structural checks have their own refusal order and also walk DNS
        // names. An inspection result never stands in for those checks.
        *self
            .document
            .well_formed
            .get_or_init(|| self.check_structure())
    }

    fn check_structure(&self) -> Result<(), Error> {
        let (frame, _) = Frame::read(&self.document.der)?;
        if let Some(names) = frame.extensions.get(Kind::San.oid()) {
            walk_general_names(names.value, |entry| {
                if entry.form == Form::Dns {
                    entry.decode()?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

/// What was found when the certificate was first looked into.
pub(super) struct Inspection {
    envelope: KeptEnvelope,
    broken_hash: Result<bool, Error>,
    tbs: Result<Fields, Error>,
}

impl CertificateInspection {
    pub(super) fn inspection(&self) -> Result<&Inspection, Error> {
        self.document
            .inspection
            .get_or_init(|| {
                let envelope = Envelope::from_der(&self.document.der)?;
                let tbs = Tbs::read(envelope.tbs)
                    .map(|tbs| Fields::keep(&self.document.der, &tbs, envelope));
                Ok(Box::new(Inspection {
                    envelope: KeptEnvelope::of(&self.document.der, envelope),
                    broken_hash: crate::x509::sigalg::uses_broken_hash(&envelope.algorithm),
                    tbs,
                }))
            })
            .as_deref()
            .map_err(|e| *e)
    }

    fn tbs(&self) -> Result<&Fields, Error> {
        self.inspection()?.tbs.as_ref().map_err(|e| *e)
    }
}

struct Fields {
    der: alloc::sync::Arc<Vec<u8>>,
    version: Version,
    serial: Result<SerialNumber, Error>,
    consistent: bool,
    issuer: Range<usize>,
    validity: Range<usize>,
    subject: Range<usize>,
    spki: Range<usize>,
    fields: Range<usize>,
    issuer_check: OnceLock<Result<Name, Error>>,
    dates: OnceLock<Result<Validity, Error>>,
    subject_check: OnceLock<Result<Name, Error>>,
    extensions: OnceLock<Result<List, Error>>,
}

impl Fields {
    fn issuer_der(&self) -> &[u8] {
        &self.der[self.issuer.clone()]
    }
    fn subject_der(&self) -> &[u8] {
        &self.der[self.subject.clone()]
    }
    fn spki_der(&self) -> Result<&[u8], Error> {
        Ok(&self.der[self.spki.clone()])
    }

    fn keep(der: &alloc::sync::Arc<Vec<u8>>, tbs: &Tbs<'_>, outer: Envelope<'_>) -> Self {
        let tbs_range = outer.tbs_range(der.len());
        let at = tbs_range.start;
        let loc = tbs.locations();
        let spki = at + loc.spki_end - tbs.spki.len()..at + loc.spki_end;
        Self {
            der: std::sync::Arc::clone(der),
            version: tbs.version,
            serial: tbs.serial(),
            consistent: Envelope::agrees(tbs.algorithm, outer.algorithm),
            issuer: at + loc.issuer..at + loc.validity,
            validity: at + loc.validity..at + loc.subject,
            subject: at + loc.subject..spki.start,
            spki,
            fields: tbs_range.end - loc.fields_len..tbs_range.end,
            issuer_check: OnceLock::new(),
            dates: OnceLock::new(),
            subject_check: OnceLock::new(),
            extensions: OnceLock::new(),
        }
    }

    fn issuer_name(&self) -> Result<Name, Error> {
        self.issuer_check
            .get_or_init(|| Name::from_field(NameField::Issuer, self.issuer_der()))
            .clone()
    }

    fn validity(&self) -> Result<Validity, Error> {
        let der = &self.der;
        self.dates
            .get_or_init(|| Validity::decode(&mut Reader::new(&der[self.validity.clone()])))
            .clone()
    }

    fn subject_name(&self) -> Result<Name, Error> {
        self.subject_check
            .get_or_init(|| Name::from_field(NameField::Subject, self.subject_der()))
            .clone()
    }

    fn extensions<'a>(&'a self) -> Result<(&'a [u8], IndexedExtensions<'a>), Error> {
        let der = &self.der;
        let list = self
            .extensions
            .get_or_init(|| {
                let rest = Reader::new(&der[self.spki.end..self.fields.end]);
                let (prefix, extensions) =
                    Tbs::split_at_extensions(self.version, &der[self.fields.clone()], rest)?;
                Ok(List::keep(self.fields.clone(), prefix, &extensions))
            })
            .as_ref()
            .map_err(|e| *e)?;
        Ok((
            &der[list.prefix.clone()],
            IndexedExtensions {
                der,
                entries: &list.entries,
            },
        ))
    }
}

pub(super) struct List {
    prefix: Range<usize>,
    entries: Vec<Entry>,
}

struct Entry {
    id: OidBuf,
    value: Range<usize>,
    der: Range<usize>,
    critical: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct IndexedExtensions<'a> {
    der: &'a [u8],
    entries: &'a [Entry],
}

impl<'a> IndexedExtensions<'a> {
    fn at(self, entry: &'a Entry) -> ExtensionRef<'a> {
        ExtensionRef {
            id: entry.id.as_oid(),
            value: &self.der[entry.value.clone()],
            der: &self.der[entry.der.clone()],
            critical: entry.critical,
        }
    }

    pub(crate) fn iter(self) -> impl Iterator<Item = ExtensionRef<'a>> {
        self.entries.iter().map(move |entry| self.at(entry))
    }

    pub(super) fn get(self, id: Oid<'_>) -> Option<ExtensionRef<'a>> {
        self.entries
            .iter()
            .find(|entry| entry.id.as_oid() == id)
            .map(|entry| self.at(entry))
    }
}
impl List {
    pub(super) fn keep(fields: Range<usize>, prefix: &[u8], extensions: &Extensions<'_>) -> Self {
        // Each extension ends in its value, and the list is the last TBS field.
        let mut end = fields.end;
        let mut entries = Vec::new();
        for ext in extensions.iter().rev() {
            let start = end - ext.der.len();
            entries.push(Entry {
                id: ext.id.into(),
                value: end - ext.value.len()..end,
                der: start..end,
                critical: ext.critical,
            });
            end = start;
        }
        entries.reverse();
        Self {
            prefix: fields.start..fields.start + prefix.len(),
            entries,
        }
    }
    pub(super) fn get<'a>(&'a self, der: &'a [u8]) -> (&'a [u8], IndexedExtensions<'a>) {
        (
            &der[self.prefix.clone()],
            IndexedExtensions {
                der,
                entries: &self.entries,
            },
        )
    }
}
