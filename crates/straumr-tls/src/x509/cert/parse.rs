//! Certificate decoding, accessors, and signature verification.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use super::{CaStatus, Certificate};
use crate::ident::{has_empty_dns_label, looks_like_ip_literal};
use crate::x509::extension::{
    ExtendedKeyUsage, Extension, Extensions, KeyUsage, KeyUsageBits, certificate_count,
    check_mapping, parse_ca_status,
};
use crate::x509::fault::{ExtensionsField, NameField, NameRule, PartyNameField, TextName};
use crate::x509::name_constraints::{ia5_name, parse_name_constraints};
use crate::x509::signed::{Envelope, Signed};
use crate::x509::{
    EMPTY_NAME, Error, Fault, GeneralName, KeyPurpose, Name, NameConstraints, ParseLimit,
    PolicyOid, SerialNumber, SignatureAlgorithmIdentifier, Validity, check_directory_string, oid,
};
use crate::x509::{GeneralNameForm as Form, GeneralNameForms};
use straumr_crypto::der::{
    AlgorithmIdentifier, Oid, OidBuf, PemLabel, Reader, is_canonical_bit_string, pem_decode,
    pem_encode, tag,
};
use straumr_crypto::keys::SubjectPublicKeyInfo;

mod checked;
mod inspection;
use checked::Frame;
#[cfg(test)]
pub(crate) use checked::STRICT_READS;
pub(super) use checked::check_tbs_for_signing;
pub(crate) use checked::{
    CaConstraints, CertFields, ParsedCert, Policies, PolicyLimits, Processing, SubjectAltNames,
};
use inspection::IndexedExtensions;
pub(super) use inspection::Inspection;

const PEM_LABEL: PemLabel = PemLabel::Certificate;

/// The fields of a `TBSCertificate` (RFC 5280 §4.1), found in one pass. Apart from the version
/// and the algorithm they are what the encoding has there, and nobody has looked into them:
/// whoever needs one asks for it, so a certificate can be inspected as far as it is sound.
struct Tbs<'a> {
    /// The number that people use: 1, 2 or 3.
    version: u8,
    /// The body of the INTEGER.
    serial: &'a [u8],
    algorithm: AlgorithmIdentifier<'a>,
    /// This and the next three are elements with tag and length.
    issuer: &'a [u8],
    validity: &'a [u8],
    subject: &'a [u8],
    spki: &'a [u8],
    /// All the fields, without the tag and length of the SEQUENCE.
    fields: &'a [u8],
    /// What comes after the key.
    rest: Reader<'a>,
}

impl<'a> Tbs<'a> {
    fn read(der: &'a [u8]) -> Result<Self, Error> {
        let mut seq = Reader::only_sequence(der)?;
        let fields = seq.remaining();
        // `version [0] EXPLICIT Version DEFAULT v1`, so v1 (0) is never written.
        let version = if seq.peek_tag() == Some(tag::context(0)) {
            let mut version = Reader::new(seq.read_tlv(tag::context(0))?);
            let number = version.read_integer_bytes()?;
            version.finish()?;
            match number {
                [1] => 2,
                [2] => 3,
                _ => return Err(Error::Malformed(Fault::CertificateVersion)),
            }
        } else {
            1
        };
        Ok(Self {
            version,
            serial: seq.read_integer_bytes()?,
            algorithm: AlgorithmIdentifier::read(&mut seq)?,
            issuer: seq.read_element()?,
            validity: seq.read_element()?,
            subject: seq.read_element()?,
            spki: seq.read_element()?,
            fields,
            rest: seq,
        })
    }

    /// A serial number is not negative and has a magnitude of at most 20 octets.
    fn serial(&self) -> Result<SerialNumber, Error> {
        let body = straumr_crypto::der::unsigned_integer(self.serial)?;
        let magnitude = SerialNumber::without_sign_pad(body);
        if magnitude.len() > 20 {
            return Err(Error::Malformed(Fault::SerialTooLong));
        }
        Ok(SerialNumber::from_magnitude(magnitude))
    }

    fn validity(&self) -> Result<Validity, Error> {
        Name::skip(NameField::Issuer, &mut Reader::new(self.issuer))?;
        Validity::decode(&mut Reader::new(self.validity))
    }

    /// The bytes before the extensions, and the extensions.
    fn split_at_extensions(
        version: u8,
        fields: &'a [u8],
        mut rest: Reader<'a>,
    ) -> Result<(&'a [u8], Extensions<'a>), Error> {
        // issuerUniqueID [1] and subjectUniqueID [2] are IMPLICIT BIT STRINGs, each at
        // most once and in that order, and RFC 5280 §4.1.2.8 has none in v1.
        for (tag, too_old, no_bits) in [
            (
                tag::context_primitive(1),
                Fault::IssuerUniqueIdVersion,
                Fault::IssuerUniqueIdBits,
            ),
            (
                tag::context_primitive(2),
                Fault::SubjectUniqueIdVersion,
                Fault::SubjectUniqueIdBits,
            ),
        ] {
            if rest.peek_tag() == Some(tag) {
                let raw = rest.read_tlv(tag)?;
                if version == 1 {
                    return Err(Error::Malformed(too_old));
                }
                if !is_canonical_bit_string(raw) {
                    return Err(Error::Malformed(no_bits));
                }
            }
        }
        let before = &fields[..fields.len() - rest.remaining().len()];
        let extensions = Extensions::read_last_field(ExtensionsField::Certificate, rest, 3)?;
        // RFC 5280 §4.1.2.1: extensions MUST only appear in v3 certificates.
        // Reject any v1 / v2 certificate that carries an `[3] extensions`
        // block - historically a downgrade vector when a verifier was
        // lulled into reading critical extensions (basicConstraints,
        // keyUsage, ...) from a cert it then treated as pre-v3 and so
        // exempted from extension-driven policy.
        if version < 3 && !extensions.is_empty() {
            return Err(Error::Malformed(Fault::ExtensionsVersion));
        }
        Ok((before, extensions))
    }

    fn extensions(&self) -> Result<Extensions<'a>, Error> {
        Ok(Self::split_at_extensions(self.version, self.fields, self.rest.clone())?.1)
    }
}

impl Certificate {
    /// Wraps existing certificate DER (validating only that it is a single
    /// SEQUENCE with no trailing bytes). Rejecting trailing junk is
    /// important so `to_der()` returns the same bytes a hash of the cert
    /// would commit to - two implementations parsing the same blob agree.
    /// This checks only the envelope. [`check_well_formed`](Self::check_well_formed) reads
    /// the rest whatever algorithms it uses, and [`parse_der`](Self::parse_der) looks closer
    /// still.
    pub fn from_der(der: Vec<u8>) -> Result<Certificate, Error> {
        Reader::only_sequence(&der)?;
        Ok(Certificate::owned(der))
    }

    /// Reads the whole certificate before returning: what
    /// [`check_well_formed`](Self::check_well_formed) does, and besides the subject's key,
    /// the parameters of the signature algorithm and the contents of the extensions that
    /// path validation goes by. So it refuses a certificate over the algorithm of its issuer.
    ///
    /// That it can be read does not mean that this crate verifies such signatures, nor that
    /// [`subject_public_key`](Self::subject_public_key) admits an RSA key of that size.
    /// One with a critical extension that this crate does not know is read, and so is one that
    /// has something in a critical extension that it does not know, such as a policy
    /// qualifier or an `otherName`. Path validation refuses both.
    /// This does not establish trust, check dates against a clock or verify a signature.
    pub fn parse_der(der: &[u8]) -> Result<Self, Error> {
        Self::decode_checked(der)?;
        Ok(Self::owned(der.to_vec()))
    }

    /// SHA-256 fingerprint over the original DER.
    pub fn sha256_thumbprint(&self) -> [u8; 32] {
        straumr_crypto::hash::sha256(self.to_der())
    }

    /// Legacy SHA-1 identifier for JWT x5t. Use SHA-256 for trust decisions.
    pub fn sha1_thumbprint(&self) -> [u8; 20] {
        straumr_crypto::hash::sha1(self.to_der())
    }

    /// Parses a PEM `CERTIFICATE` document. The decoded body goes through the
    /// same structural check as [`Certificate::from_der`]: a single SEQUENCE
    /// with no trailing bytes.
    pub fn from_pem(pem: &str) -> Result<Certificate, Error> {
        Certificate::from_der(pem_decode(pem, PEM_LABEL)?)
    }

    /// The DER encoding.
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    /// The PEM encoding.
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_LABEL, &self.der)
    }

    /// The non-negative serial number, of at most 20 octets.
    pub fn serial_number(&self) -> Result<SerialNumber, Error> {
        self.tbs()?.serial.clone()
    }

    /// Its envelope, once the two signature algorithms are found to be the same (RFC 5280
    /// §4.1.1.2). The parameters count too, so this catches a difference in either.
    /// Whoever let them differ would leave it to an attacker which of them is weak.
    fn consistent(&self) -> Result<&Inspection, Error> {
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
        self.tbs()?.issuer_name(&self.der)
    }

    /// The raw DER bytes of the certificate's `issuer` field - the full
    /// `Name` TLV (`30 LL ...`). Used for byte-exact chain-building matches
    /// (RFC 5280 §7.1 requires byte equality for issuer/subject linking).
    // Consumed by the path validator (`tls::pki`).
    pub(crate) fn issuer_der(&self) -> Result<&[u8], Error> {
        Ok(&self.der[self.tbs()?.issuer.clone()])
    }

    /// Uses the same exact Name comparison as chain building. A rollover
    /// can be self-issued without being signed by its new subject key.
    // Envelope-only certificates have no parsed frame to query.
    pub(crate) fn is_self_issued(&self) -> Result<bool, Error> {
        Ok(self.subject_der()? == self.issuer_der()?)
    }

    /// The certificate subject.
    pub fn subject(&self) -> Result<Name, Error> {
        self.tbs()?.subject_name(&self.der)
    }

    /// The raw DER bytes of the certificate's `subject` field - the full
    /// `Name` TLV. Used for byte-exact chain-building matches.
    pub(crate) fn subject_der(&self) -> Result<&[u8], Error> {
        Ok(&self.der[self.tbs()?.subject.clone()])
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
            self.spki_der()?,
        )?)
    }

    /// [`subject_public_key`](Self::subject_public_key) with an RSA key held
    /// to `rsa`, via [`AnyPublicKey::from_spki_der_with_rsa_policy`].
    /// [`RsaPolicy::LEGACY`](straumr_crypto::rsa::RsaPolicy::LEGACY) accepts keys
    /// down to 256 bits: pair it with a policy gate such as
    /// [`verify_signature_with_policy`](Self::verify_signature_with_policy)
    /// so the key size is still decided explicitly.
    ///
    /// [`AnyPublicKey::from_spki_der_with_rsa_policy`]: straumr_crypto::keys::AnyPublicKey::from_spki_der_with_rsa_policy
    pub fn subject_public_key_with_rsa_policy(
        &self,
        rsa: &straumr_crypto::rsa::RsaPolicy,
    ) -> Result<straumr_crypto::keys::AnyPublicKey, Error> {
        Ok(
            straumr_crypto::keys::AnyPublicKey::from_spki_der_with_rsa_policy(
                self.spki_der()?,
                rsa,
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
    /// Requires readable names and validity before decoding the SPKI.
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
            self.subject_public_key_with_rsa_policy(&straumr_crypto::rsa::RsaPolicy::LEGACY)?;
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
    pub fn spki_der(&self) -> Result<&[u8], Error> {
        let tbs = self.tbs()?;
        tbs.check_names_and_validity(&self.der)?;
        Ok(&self.der[tbs.spki.clone()])
    }

    /// The raw value of the `subjectPublicKey` BIT STRING (the key bits,
    /// with the leading unused-bits octet stripped, exactly as the wire
    /// carried them). Used to compute the `issuerKeyHash` field of an OCSP
    /// `CertID` (RFC 6960 §4.1.1): the hash MUST be over the SubjectPublicKey
    /// BIT STRING's value content excluding the tag, length, and number-of-
    /// unused-bits octets.
    pub(crate) fn subject_public_key_bits(&self) -> Result<&[u8], Error> {
        Ok(SubjectPublicKeyInfo::from_der(self.spki_der()?)?.key)
    }

    /// The identifier carried by the subjectKeyIdentifier extension, if present.
    pub fn subject_key_identifier(&self) -> Result<Option<Vec<u8>>, Error> {
        self.read_extension(oid::SUBJECT_KEY_IDENTIFIER, |value| {
            let mut reader = Reader::new(value);
            let identifier = reader.read_octet_string()?;
            reader.finish()?;
            Ok(identifier.to_vec())
        })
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
        self.consistent()?
            .envelope
            .signed_within(&self.der)?
            .verify(issuer)
    }

    /// [`verify_signature_with`](Self::verify_signature_with) behind a
    /// [`SignaturePolicy`](crate::signature_registry::SignaturePolicy) gate -
    /// the check the TLS chain validator applies to every chain signature:
    /// the registry entry the signature dispatches to must be on the
    /// policy's whitelist, and the issuer key must pass
    /// [`SignaturePolicy::admit_key`](crate::signature_registry::SignaturePolicy::admit_key)
    /// (under [`SignaturePolicy::modern`](crate::signature_registry::SignaturePolicy::modern):
    /// RSA of 2048 to 8192 bits, EC of at least 256-bit order).
    /// A refused algorithm or key is [`Error::DisallowedAlgorithm`] or
    /// [`Error::DisallowedKey`], and the signature is not checked then. An empty signature, and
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
    ) -> Result<(), Error> {
        let signature = self.consistent()?.envelope.signed_within(&self.der)?;
        Ok(signature.verify_with_policy(issuer, policy)?)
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
        self.tbs()?.validity(&self.der)
    }

    /// The dNSName entries of the `subjectAltName` extension, or an empty list
    /// if the certificate has no such extension.
    pub fn subject_alt_names(&self) -> Result<Vec<String>, Error> {
        self.alt_names(|form, value| {
            let dns = (form == Form::Dns).then(|| dns_san_name(value));
            Ok(dns.transpose()?.map(String::from))
        })
    }

    /// What `f` makes of the entries of the `subjectAltName`, without those that it has
    /// nothing for.
    fn alt_names<T>(
        &self,
        mut f: impl FnMut(Form, &[u8]) -> Result<Option<T>, Error>,
    ) -> Result<Vec<T>, Error> {
        let names = self.read_extension(oid::SUBJECT_ALT_NAME, |value| {
            let mut names = Vec::new();
            walk_general_names(value, |form, entry| {
                names.extend(f(form, entry)?);
                Ok(())
            })?;
            Ok(names)
        })?;
        Ok(names.unwrap_or_default())
    }

    /// Whether the certificate carries a `subjectAltName` extension at all -
    /// regardless of which `GeneralName` variants it holds.
    ///
    /// An IP-only SAN gives an empty [`Certificate::subject_alt_names`]
    /// list but this method still returns true. TLS hostname verification
    /// requires a matching DNS or IP SAN regardless of the common name.
    pub fn has_subject_alt_name(&self) -> Result<bool, Error> {
        Ok(self
            .checked_extensions()?
            .get(oid::SUBJECT_ALT_NAME)
            .is_some())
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
            Ok(name.transpose()?.map(Name::from_checked_der))
        })
    }

    #[cfg(test)]
    /// Forms present in the subjectAltName extension.
    pub(crate) fn subject_alt_name_forms(&self) -> Result<GeneralNameForms, Error> {
        let mut forms = GeneralNameForms::default();
        self.alt_names(|form, _| {
            forms.insert(form);
            Ok(None::<()>)
        })?;
        Ok(forms)
    }

    /// Classifies the certificate using its version and basicConstraints.
    pub fn ca_status(&self) -> Result<CaStatus, Error> {
        let stated = self.read_extension(oid::BASIC_CONSTRAINTS, parse_ca_status)?;
        match stated {
            Some(status) => Ok(status),
            None => Ok(CaStatus::unstated(self.tbs()?.version)),
        }
    }

    /// Returns the parsed `nameConstraints` extension (RFC 5280 §4.2.1.10),
    /// or `None` if the certificate has none. The dNSName, iPAddress,
    /// rfc822Name, uniformResourceIdentifier and directoryName subtrees are
    /// surfaced by form; any other GeneralName form is recorded in
    /// `NameSubtrees::unsupported_forms` so the chain validator can fail
    /// closed when a subordinate certificate presents a name of that form.
    pub fn name_constraints(&self) -> Result<Option<NameConstraints>, Error> {
        self.read_extension(oid::NAME_CONSTRAINTS, parse_name_constraints)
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
    /// At most 256 `PolicyInformation` entries are accepted; a longer list is
    /// [`Error::LimitExceeded`] (it bounds RFC 5280 §6.1 policy-tree fan-out).
    pub fn certificate_policies(&self) -> Result<Option<Vec<PolicyOid>>, Error> {
        self.read_extension(oid::CERTIFICATE_POLICIES, |value| {
            Ok(parse_certificate_policies(value)?.0)
        })
    }

    /// Returns the `policyMappings` extension (RFC 5280 §4.2.1.5) as a list of
    /// `(issuerDomainPolicy, subjectDomainPolicy)` OID pairs, or `None` if
    /// absent.
    ///
    /// RFC 5280 §4.2.1.5: a CA MUST NOT map to or from `anyPolicy`; such a
    /// mapping is rejected as malformed.
    ///
    /// At most 256 pairs are accepted; a longer list is
    /// [`Error::LimitExceeded`] (it bounds RFC 5280 §6.1 policy-tree fan-out).
    #[allow(clippy::type_complexity)]
    pub fn policy_mappings(&self) -> Result<Option<Vec<(PolicyOid, PolicyOid)>>, Error> {
        self.read_extension(oid::POLICY_MAPPINGS, parse_policy_mappings)
    }

    /// Returns the `policyConstraints` extension (RFC 5280 §4.2.1.11) as
    /// `(requireExplicitPolicy, inhibitPolicyMapping)` skip-counts, each
    /// `Option<u32>` (`None` when that field is absent). Returns `None` for the whole tuple if the
    /// certificate carries no `policyConstraints` extension.
    #[allow(clippy::type_complexity)]
    pub fn policy_constraints(&self) -> Result<Option<(Option<u32>, Option<u32>)>, Error> {
        self.read_extension(oid::POLICY_CONSTRAINTS, parse_policy_constraints)
    }

    /// Returns the `inhibitAnyPolicy` skip-count (RFC 5280 §4.2.1.14), or
    /// `None` if the extension is absent.
    pub fn inhibit_any_policy(&self) -> Result<Option<u32>, Error> {
        self.read_extension(oid::INHIBIT_ANY_POLICY, parse_inhibit_any_policy)
    }

    /// Returns the raw inner DER (the `extnValue` body) of the
    /// `SignedCertificateTimestampList` extension (RFC 6962 §3.3), or `None`
    /// if the certificate carries no embedded-SCT extension. The body is the
    /// DER OCTET STRING wrapping the TLS-serialized SCT list - see
    /// [`crate::x509::sct`] for parsing.
    pub fn sct_list_extension(&self) -> Result<Option<Vec<u8>>, Error> {
        self.read_extension(oid::SCT_LIST, |value| Ok(value.to_vec()))
    }

    /// Returns the raw DER `TBSCertificate` element (tag-length-value) - the
    /// bytes the certificate signature commits to.
    #[cfg(test)]
    pub(crate) fn tbs_der(&self) -> Result<&[u8], Error> {
        Ok(self.inspection()?.envelope.tbs(&self.der))
    }

    /// The number that people use: 1, 2 or 3.
    #[cfg(test)]
    pub(crate) fn version(&self) -> Result<u8, Error> {
        Ok(self.tbs()?.version)
    }

    /// The parts of the `TBSCertificate` that a precertificate has in common with it: the
    /// contents before the extensions, and the extensions. For [`crate::x509::sct`].
    pub(crate) fn split_at_extensions(&self) -> Result<(&[u8], IndexedExtensions<'_>), Error> {
        self.tbs()?.extensions(&self.der)
    }

    /// Returns the certificate's declared key usages, if the extension is present.
    pub fn key_usage(&self) -> Result<KeyUsage, Error> {
        let usage = self.read_extension(oid::KEY_USAGE, parse_key_usage)?;
        Ok(usage.unwrap_or_default())
    }

    /// Returns the presence and purpose OIDs of the `extKeyUsage` extension.
    pub fn extended_key_usages(&self) -> Result<ExtendedKeyUsage, Error> {
        let usages = self.read_extension(oid::EXT_KEY_USAGE, parse_extended_key_usages)?;
        Ok(usages.unwrap_or_default())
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

    #[cfg(test)]
    /// Walks the certificate's extensions and returns the OIDs of every entry
    /// marked `critical = true`. Used by chain validation to enforce RFC 5280
    /// §4.2: any critical extension the verifier doesn't understand must
    /// cause the certificate to be rejected.
    pub(crate) fn critical_extension_oids(&self) -> Result<Vec<Oid<'_>>, Error> {
        let critical = self.checked_extensions()?.iter().filter(|e| e.critical);
        Ok(critical.map(|e| e.id).collect())
    }

    /// The certificate's extensions, whose own structure is in order. None of the names has
    /// a fault then either, and nor does the validity.
    fn checked_extensions(&self) -> Result<IndexedExtensions<'_>, Error> {
        Ok(self.split_at_extensions()?.1)
    }

    /// What `read` makes of the value of the extension `id`, or `None` if there is no such
    /// extension.
    fn read_extension<T>(
        &self,
        id: Oid<'_>,
        read: impl FnOnce(&[u8]) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        let found = self.checked_extensions()?.get(id);
        found.map(|extension| read(extension.value)).transpose()
    }

    /// Reads what was just assembled for its frame alone. Its `TBSCertificate` has
    /// passed [`check_tbs_for_signing`] before.
    pub(super) fn assembled(der: Vec<u8>) -> Result<Self, Error> {
        Frame::read(&der)?;
        Ok(Self::owned(der))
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
    /// [`Error::LimitExceeded`] and [`Error::UnsupportedName`] say that this crate reads
    /// no further, because there are more extensions or another type of value in a name
    /// than it takes, and nothing about whether the certificate is sound. Entries of
    /// a `subjectAltName` in forms it does not know are no matter here.
    ///
    /// Whatever [`parse_der`](Self::parse_der) accepts passes here too. That one looks
    /// closer, at the key, the parameters of the signature and the contents of the
    /// extensions that path validation goes by. So only that one refuses an authority whose
    /// empty subject has a critical `subjectAltName` in its place. Neither verifies the signature.
    pub fn check_well_formed(&self) -> Result<(), Error> {
        // Structural checks have their own refusal order and also walk DNS
        // names. An inspection result never stands in for those checks.
        *self.well_formed.get_or_init(|| self.check_structure())
    }

    fn check_structure(&self) -> Result<(), Error> {
        let (frame, _) = Frame::read(&self.der)?;
        if let Some(names) = frame.extensions.get(oid::SUBJECT_ALT_NAME) {
            walk_general_names(names.value, |form, name| {
                if form == Form::Dns {
                    dns_san_name(name)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

/// Whether a certificate for the key `certified` is one for `key`, by the rules of
/// [`Certificate::subject_public_key_matches`].
pub(crate) fn certifies(
    certified: &straumr_crypto::keys::AnyPublicKey,
    key: &straumr_crypto::keys::AnyPublicKey,
) -> bool {
    use straumr_crypto::keys::AnyPublicKey;
    match (certified, key) {
        (AnyPublicKey::Rsa(a) | AnyPublicKey::RsaPss(a, _), AnyPublicKey::Rsa(b))
        | (AnyPublicKey::Rsa(a), AnyPublicKey::RsaPss(b, _)) => {
            a.to_pkcs1_der() == b.to_pkcs1_der()
        }
        // Two restrictions are compared as well, and so is everything else.
        (AnyPublicKey::RsaPss(..), AnyPublicKey::RsaPss(..))
        | (AnyPublicKey::Ecdsa(_) | AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_), _)
        | (_, AnyPublicKey::Ecdsa(_) | AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_)) => {
            certified.to_spki_der() == key.to_spki_der()
        }
    }
}

/// The policies of `certificatePolicies`, and whether all that is with them is known here.
///
/// The RFC defines two qualifiers, which ask nothing of path validation: a pointer to a
/// practice statement and a notice to display. Another one need not be a fault of the
/// certificate, so it is only framed and noted here. `CaRole::check_critical_extensions`
/// refuses it where the extension is critical.
fn parse_certificate_policies(value: &[u8]) -> Result<(Vec<PolicyOid>, Processing), Error> {
    // id-qt-cps and id-qt-unotice.
    const QUALIFIERS: [Oid<'static>; 2] = [oid::CPS_URI, oid::USER_NOTICE];
    let mut oids = Vec::new();
    let mut processing = Processing::Understood;
    let mut seq = Reader::only_sequence(value)?;
    // RFC 5280 §4.2.1.4: `certificatePolicies ::= SEQUENCE SIZE
    // (1..MAX) OF PolicyInformation` - an empty list is malformed.
    if seq.is_empty() {
        return Err(Error::Malformed(Fault::EmptyPolicies));
    }
    // PolicyInformation ::= SEQUENCE { policyIdentifier OID,
    //   policyQualifiers SEQUENCE OF .. OPTIONAL }
    while !seq.is_empty() {
        let mut pi = seq.read_sequence()?;
        let pid = PolicyOid::from(OidBuf::from(pi.read_oid()?));
        // RFC 5280 §4.2.1.4: at most one PolicyInformation per
        // policyIdentifier. A duplicate is a parser-confusion
        // vector (two validators disagreeing on which entry wins),
        // so reject it.
        if oids.contains(&pid) {
            return Err(Error::Malformed(Fault::DuplicatePolicy));
        }
        if oids.len() >= crate::x509::limits::VERIFY_LIMITS.policy_entries {
            return Err(Error::LimitExceeded(ParseLimit::CertificatePolicies));
        }
        oids.push(pid);
        // Validate each PolicyQualifierInfo envelope even when
        // the application does not consume the qualifier value.
        if !pi.is_empty() {
            let mut qualifiers = pi.read_sequence()?;
            if qualifiers.is_empty() {
                return Err(Error::Malformed(Fault::EmptyQualifiers));
            }
            while !qualifiers.is_empty() {
                let mut qualifier = qualifiers.read_sequence()?;
                let id = qualifier.read_oid()?;
                if QUALIFIERS.contains(&id) {
                    qualifier.read_element()?;
                } else {
                    processing = Processing::Unsupported;
                    // Its type is up to the identifier, so any tag will do.
                    qualifier.read_unknown()?;
                }
                qualifier.finish()?;
            }
        }
        pi.finish()?;
    }

    Ok((oids, processing))
}

fn parse_policy_mappings(value: &[u8]) -> Result<Vec<(PolicyOid, PolicyOid)>, Error> {
    let mut pairs = Vec::new();
    let mut seq = Reader::only_sequence(value)?;
    if seq.is_empty() {
        // SEQUENCE SIZE (1..MAX): an empty mapping list is malformed.
        return Err(Error::Malformed(Fault::EmptyPolicyMappings));
    }
    while !seq.is_empty() {
        let mut m = seq.read_sequence()?;
        let issuer = m.read_oid()?;
        let subject = m.read_oid()?;
        m.finish()?;
        check_mapping(issuer, subject)?;
        if pairs.len() >= crate::x509::limits::VERIFY_LIMITS.policy_entries {
            return Err(Error::LimitExceeded(ParseLimit::PolicyMappings));
        }
        pairs.push((OidBuf::from(issuer).into(), OidBuf::from(subject).into()));
    }

    Ok(pairs)
}

fn parse_policy_constraints(value: &[u8]) -> Result<(Option<u32>, Option<u32>), Error> {
    let mut seq = Reader::only_sequence(value)?;
    // PolicyConstraints ::= SEQUENCE {
    //   requireExplicitPolicy [0] SkipCerts OPTIONAL,
    //   inhibitPolicyMapping  [1] SkipCerts OPTIONAL }
    // SkipCerts ::= INTEGER (0..MAX). The fields are IMPLICIT-
    // tagged on a primitive INTEGER, so they carry the PRIMITIVE
    // context tags 0x80 ([0]) / 0x81 ([1]) - not the constructed
    // 0xA0 / 0xA1.
    const CTX0: u8 = tag::context_primitive(0);
    const CTX1: u8 = tag::context_primitive(1);
    let require = if seq.peek_tag() == Some(CTX0) {
        Some(certificate_count(seq.read_tlv(CTX0)?)?)
    } else {
        None
    };
    let inhibit = if seq.peek_tag() == Some(CTX1) {
        Some(certificate_count(seq.read_tlv(CTX1)?)?)
    } else {
        None
    };
    seq.finish()?;
    // RFC 5280 §4.2.1.11: the extension MUST carry at least one
    // of the two fields - an empty SEQUENCE is malformed.
    if require.is_none() && inhibit.is_none() {
        return Err(Error::Malformed(Fault::EmptyPolicyConstraints));
    }

    Ok((require, inhibit))
}

fn parse_inhibit_any_policy(value: &[u8]) -> Result<u32, Error> {
    // InhibitAnyPolicy ::= SkipCerts ::= INTEGER (0..MAX).
    let mut r = Reader::new(value);
    let n = certificate_count(r.read_tlv(tag::INTEGER)?)?;
    r.finish()?;

    Ok(n)
}

pub(crate) fn parse_key_usage(value: &[u8]) -> Result<KeyUsage, Error> {
    // Parse the BIT STRING manually so we accept non-zero unused-
    // bits prefixes (the `Reader::read_bit_string` helper only
    // handles `unused_bits == 0`, which is fine for SPKI keys but
    // not for `keyUsage`).
    let mut r = Reader::new(value);
    let raw = r.read_tlv(tag::BIT_STRING)?;
    let refuse = |fault| Err(Error::Malformed(fault));
    if !straumr_crypto::der::is_canonical_bit_string(raw) {
        return refuse(Fault::KeyUsageBits);
    }
    let unused = raw[0];
    let bytes = &raw[1..];
    // DER §11.2.2 (named bit list): trailing zero bits are
    // removed, so the final content octet is never 0x00 and
    // `KeyUsage` (nine named bits) never needs more than two
    // octets. Anything longer either carries bits RFC 5280 does
    // not define or pads with zero octets a strict decoder
    // would not emit - reject both rather than silently ignore
    // the extra octets.
    if bytes.len() > 2 {
        return refuse(Fault::KeyUsageLength);
    }
    let Some(last) = bytes.last() else {
        return refuse(Fault::KeyUsageEmpty);
    };
    // Equality with the trailing-zero count also checks that all unused bits are zero.
    if last.trailing_zeros() != u32::from(unused) {
        return refuse(Fault::KeyUsagePadding);
    }
    if bytes.get(1).is_some_and(|b| *b != 0x80) {
        return refuse(Fault::KeyUsageUndefined);
    }
    let mask = u16::from_le_bytes([bytes[0], bytes.get(1).copied().unwrap_or_default()]);
    // No trailing bytes after the BIT STRING inside extnValue.
    r.finish()?;

    Ok(KeyUsage::Present(KeyUsageBits(mask)))
}

fn parse_extended_key_usages(value: &[u8]) -> Result<ExtendedKeyUsage, Error> {
    let mut out = Vec::new();
    let mut seq = Reader::only_sequence(value)?;
    // RFC 5280 §4.2.1.12: `ExtKeyUsageSyntax ::= SEQUENCE SIZE
    // (1..MAX) OF KeyPurposeId`. An empty list is malformed -
    // absence of the extension is represented separately.
    if seq.is_empty() {
        return Err(Error::Malformed(Fault::EmptyExtendedKeyUsage));
    }
    while !seq.is_empty() {
        out.push(KeyPurpose::from(OidBuf::from(seq.read_oid()?)));
    }
    Ok(ExtendedKeyUsage::Present(out))
}

/// Reads a dNSName (`[2] IA5String`, tag 0x82) entry of a `subjectAltName`.
///
/// Whether an entry has the preferred name syntax that RFC 5280 §4.2.1.6 asks of
/// the CA is not looked at. The entry must:
///
/// * be non-empty and not of spaces alone (zero-length dNSName entries are nonsense and exist only
///   to confuse downstream matchers);
/// * contain only printable ASCII (`0x20..=0x7E`) - control characters
///   (including NUL) are rejected to defeat embedded-NUL host confusion in
///   any consumer that forwards the parsed `String` across an FFI boundary
///   or into a log line that splits on `\n`;
/// * NOT be an IP literal in disguise, which a name matcher could take for the
///   address. The cheapest way to prevent that is at parse time: dNSName entries shaped like an IPv4
///   address `inet_aton` accepts ([`looks_like_ip_literal`]) or containing
///   a colon (any IPv6 form) are rejected here so they can never reach the
///   hostname matcher. IPs belong in the iPAddress (`[7]`) slot - see
///   [`Certificate::subject_alt_ips`];
/// * have no empty label ([`has_empty_dns_label`]): `a..b`, `.a`, `a..`.
pub(crate) fn dns_san_name(value: &[u8]) -> Result<&str, Error> {
    let s = ia5_san_name(TextName::Dns, value)?;
    if looks_like_ip_literal(s) {
        return Err(Error::Malformed(Fault::DnsNameIsAddress));
    }
    if has_empty_dns_label(s) {
        return Err(Error::Malformed(Fault::DnsNameLabel));
    }
    Ok(s)
}

/// Every entry of a `SubjectAltName` value in its order, each exactly as it is
/// encoded: written again they give the same bytes. An entry that
/// [`GeneralName`] cannot express is [`Error::UnsupportedName`], so that nobody
/// takes the list for all of them.
pub(in crate::x509) fn parse_general_names(der: &[u8]) -> Result<Vec<GeneralName>, Error> {
    let mut out = Vec::new();
    walk_general_names(der, |form, value| {
        out.push(match form {
            Form::Dns => GeneralName::Dns(dns_san_name(value)?.into()),
            Form::Ip => GeneralName::Ip(ip_san_name(value)?),
            Form::Email => GeneralName::Email(ia5_san_name(TextName::Email, value)?.into()),
            Form::Uri => GeneralName::Uri(ia5_san_name(TextName::Uri, value)?.into()),
            Form::Directory => {
                GeneralName::DirectoryName(Name::from_checked_der(directory_san_name(value)?))
            }
            Form::RegisteredId | Form::Other | Form::X400 | Form::EdiParty => {
                check_unread_name(form, value)?;
                return Err(Error::UnsupportedName);
            }
        });
        Ok(())
    })?;
    Ok(out)
}

/// Walks a `GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName` body
/// (the value of a `subjectAltName` extension), handing each entry's
/// form and content octets to `f`. An empty list is `Malformed`, and trailing
/// bytes after the SEQUENCE are an error of the DER.
///
/// If `f` gives [`Error::UnsupportedName`] for an entry, that comes only once the
/// framing is found in order and `f` has seen all entries, so it hides nothing
/// that `f` finds wrong with another.
fn walk_general_names<'a>(
    der: &'a [u8],
    mut f: impl FnMut(Form, &'a [u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut seq = Reader::only_sequence(der)?;
    // RFC 5280 §4.2.1.6: `GeneralNames ::= SEQUENCE SIZE (1..MAX) OF
    // GeneralName` - an empty subjectAltName is malformed.
    if seq.is_empty() {
        return Err(Error::Malformed(Fault::EmptyAltNames));
    }
    let mut unsupported = false;
    while !seq.is_empty() {
        let (t, value) = seq.read_any()?;
        let form = Form::decode(t).ok_or(Error::Malformed(Fault::AltNameForm))?;
        match f(form, value) {
            Err(Error::UnsupportedName) => unsupported = true,
            read => read?,
        }
    }
    if unsupported {
        return Err(Error::UnsupportedName);
    }
    Ok(())
}

/// Checks the structure of an entry of a form that is not read here (RFC 5280
/// §4.2.1.6 and appendix A). What the value of an `otherName` has to be depends on
/// its type and is not looked into. Of an `x400Address` only the outline is.
fn check_unread_name(form: Form, value: &[u8]) -> Result<(), Error> {
    if value.is_empty() {
        return Err(Error::Malformed(Fault::EmptyAltName(form)));
    }
    let mut r = Reader::new(value);
    match form {
        Form::RegisteredId => {
            Oid::from_body(value)?;
            return Ok(());
        }
        // SEQUENCE { type-id OID, value [0] EXPLICIT ANY }
        Form::Other => {
            r.read_oid()?;
            let mut value = Reader::new(r.read_tlv(tag::context(0))?);
            value.read_unknown()?;
            value.finish()?;
        }
        // SEQUENCE { nameAssigner [0] DirectoryString OPTIONAL,
        //            partyName    [1] DirectoryString }
        Form::EdiParty => {
            let string = |field, der| {
                let mut string = Reader::new(der);
                let (tag, text) = string.read_any()?;
                string.finish()?;
                check_directory_string(tag, text)
                    .map_err(|rule| Error::Malformed(Fault::PartyName(field, rule)))
            };
            if r.peek_tag() == Some(tag::context(0)) {
                string(PartyNameField::NameAssigner, r.read_tlv(tag::context(0))?)?;
            }
            string(PartyNameField::PartyName, r.read_tlv(tag::context(1))?)?;
        }
        // SEQUENCE { SEQUENCE, SEQUENCE SIZE (1..) OF OPTIONAL,
        //            SET SIZE (1..) OF OPTIONAL }
        Form::X400 => {
            r.read_sequence()?;
            if r.peek_tag() == Some(tag::SEQUENCE) && r.read_sequence()?.is_empty() {
                return Err(Error::Malformed(Fault::X400Attributes));
            }
            if r.peek_tag() == Some(tag::SET) {
                let mut extended = r.read_set_of()?;
                if extended.is_empty() {
                    return Err(Error::Malformed(Fault::X400Extensions));
                }
                // ExtensionAttribute ::= SEQUENCE { .. }
                while !extended.is_empty() {
                    extended.read_sequence()?;
                }
            }
        }
        Form::Dns | Form::Ip | Form::Email | Form::Uri | Form::Directory => {
            unreachable!("the caller reads this form itself: {form:?}");
        }
    }
    Ok(r.finish()?)
}

/// Validates a SAN entry carried as an IA5String (dNSName, rfc822Name,
/// uniformResourceIdentifier): printable ASCII only, see [`ia5_name`], and not
/// blank. RFC 5280 §4.2.1.6 allows no empty entry and names `" "` too. A
/// constraint may legitimately be empty (a dNSName `""` covers every host); a
/// presented name may not.
fn ia5_san_name(form: TextName, value: &[u8]) -> Result<&str, Error> {
    if value.iter().all(|&b| b == b' ') {
        return Err(Error::Malformed(Fault::AltNameBlank(form)));
    }
    ia5_name(value).ok_or(Error::Malformed(Fault::AltNameText(form)))
}

/// The `Name` TLV in a directoryName entry, `[4]` EXPLICIT. As a constraint an
/// empty name stands for every name. As an entry it names nobody, and RFC 5280
/// §4.2.1.6 allows none.
fn directory_san_name(value: &[u8]) -> Result<&[u8], Error> {
    // The framing first: a name that is not supported must not hide what comes
    // after it.
    let mut reader = Reader::new(value);
    let name = reader.read_element()?;
    reader.finish()?;
    if name == EMPTY_NAME {
        return Err(NameField::AltName.breaks(NameRule::Empty));
    }
    Name::skip(NameField::AltName, &mut Reader::new(name))?;
    Ok(name)
}

/// A mapped IPv6 SAN can match an IPv4 endpoint while escaping an
/// IPv4 constraint. Refuse it in every SAN reader, including issuance.
fn ip_san_name(value: &[u8]) -> Result<IpAddr, Error> {
    let ip = crate::x509::name_constraints::ip_address(value)
        .ok_or(Error::Malformed(Fault::AltAddressLength))?;
    if matches!(ip,IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
        return Err(Error::Malformed(Fault::MappedAltAddress));
    }
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use straumr_crypto::rsa::{Mgf1Scheme, PssSalt, PssSpec};

    use super::*;
    use crate::test_util::{rsa_test_key_a, rsa_test_key_b};
    use crate::x509::Time;
    use crate::x509::cert::build_tbs_raw;
    use crate::x509::fault::{ConstraintList, ConstraintRule, ExtensionsRule, TimeField, TimeRule};
    use crate::x509::name_constraints::{self, NameSubtrees};
    use crate::x509::{DistinguishedName, DnsSubtree, EmailSubtree, HostSubtree, IpSubtree};
    use crate::x509::{cert::CaRole, extension};
    use alloc::vec;
    use straumr_crypto::algorithm_oid;
    use straumr_crypto::der::algorithm_identifier;
    use straumr_crypto::der::encode_oid;
    use straumr_crypto::der::{encode_bit_string, encode_sequence};
    use straumr_crypto::hash::Sha256;
    use straumr_crypto::keys::{AnyPrivateKey, AnyPublicKey};
    use straumr_crypto::rsa::BoxedRsaPrivateKey;

    fn validity() -> Validity {
        Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        )
    }

    /// `subject_public_key_matches` is a canonical-SPKI comparison: the
    /// certified key matches itself and not a different key of the same
    /// algorithm.
    /// An RSA private key's public half (`rsaEncryption`) belongs to a
    /// certificate that certifies the same modulus as an `id-RSASSA-PSS`
    /// key, and vice versa; a different RSA key never matches either form.
    #[test]
    fn subject_public_key_matches_across_rsa_forms() {
        use crate::x509::{CertSigner, DistinguishedName};
        use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
        let key_a = rsa_test_key_a();
        let key_b = rsa_test_key_b();
        let name = DistinguishedName::common_name("forms.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let pss_cert = Certificate::self_signed_general(
            &CertSigner::RsaPss(&key_a, straumr_crypto::hash::HashId::Sha256),
            &name,
            &validity,
            1,
            false,
            &[],
        )
        .unwrap();
        let rsa_cert = Certificate::self_signed_general(
            &CertSigner::Rsa(&key_a),
            &name,
            &validity,
            2,
            false,
            &[],
        )
        .unwrap();
        let a_rsa = AnyPublicKey::Rsa(key_a.public_key().clone());
        let a_pss = AnyPublicKey::RsaPss(
            key_a.public_key().clone(),
            PssRestriction::for_hash(straumr_crypto::hash::HashId::Sha384),
        );
        let b_rsa = AnyPublicKey::Rsa(key_b.public_key().clone());
        for cert in [&pss_cert, &rsa_cert] {
            assert!(cert.subject_public_key_matches(&a_rsa).unwrap());
            assert!(!cert.subject_public_key_matches(&b_rsa).unwrap());
        }
        // An `rsaEncryption` certificate matches any PSS form of its key.
        assert!(rsa_cert.subject_public_key_matches(&a_pss).unwrap());
        // Two PSS forms of the same key with different restrictions are
        // compared as canonical SPKIs and differ.
        let a_pss256 = AnyPublicKey::RsaPss(
            key_a.public_key().clone(),
            PssRestriction::for_hash(straumr_crypto::hash::HashId::Sha256),
        );
        assert!(pss_cert.subject_public_key_matches(&a_pss256).unwrap());
        assert!(!pss_cert.subject_public_key_matches(&a_pss).unwrap());
    }

    #[test]
    fn subject_public_key_matches_distinguishes_keys() {
        use crate::test_util::p384_key;
        use crate::x509::CertSigner;
        use straumr_crypto::keys::AnyPublicKey;
        let key_a = p384_key(b"match-a");
        let key_b = p384_key(b"match-b");
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key_a),
            &DistinguishedName::common_name("match.example"),
            &validity(),
            1,
            false,
            &["match.example"],
        )
        .unwrap();
        assert!(
            cert.subject_public_key_matches(&AnyPublicKey::Ecdsa(key_a.public_key()))
                .unwrap()
        );
        assert!(
            !cert
                .subject_public_key_matches(&AnyPublicKey::Ecdsa(key_b.public_key()))
                .unwrap()
        );
    }

    /// `spki_der()` returns the certificate's on-the-wire
    /// SubjectPublicKeyInfo, and `SHA-256` of it equals the public-key pin that
    /// curl/OpenSSL compute (`--pinnedpubkey sha256//...`). Fixture cert + pin
    /// generated by OpenSSL 3.x.
    #[test]
    fn spki_der_matches_openssl_pin() {
        use straumr_crypto::hash::Digest;
        const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBgTCCASegAwIBAgIUaMKOLEGL7hmOfuMyATVi+TgNxSIwCgYIKoZIzj0EAwIw\n\
FjEUMBIGA1UEAwwLcGluLmV4YW1wbGUwHhcNMjYwNjA4MDk1MTMxWhcNMzYwNjA1\n\
MDk1MTMxWjAWMRQwEgYDVQQDDAtwaW4uZXhhbXBsZTBZMBMGByqGSM49AgEGCCqG\n\
SM49AwEHA0IABGhf2FQmn+VA2jfcICCeVevaiFBlw7EwWpX69NE1DRxUlva+zITd\n\
OLZSDu3v3Yro/59okcjXp++BtPhGdcGbo0ajUzBRMB0GA1UdDgQWBBQ5i0J8evfA\n\
qxirsPn/c4VFmp6HdDAfBgNVHSMEGDAWgBQ5i0J8evfAqxirsPn/c4VFmp6HdDAP\n\
BgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQCVcvEwWVzOio4YkRpj\n\
Y1NEr6FN2fy1H0zXF9zOOKr4uwIgDxEtUqWUho9z6vzcpmKVCSk8QInuvwkVR40o\n\
tvee2FY=\n\
-----END CERTIFICATE-----\n";
        // `openssl x509 -pubkey | openssl pkey -pubin -outform DER |
        //  openssl dgst -sha256` - the exact value curl pins.
        let expected_pin: [u8; 32] = [
            0x56, 0x8b, 0x4e, 0x3b, 0x17, 0x91, 0x8f, 0x83, 0x05, 0xca, 0x99, 0x7a, 0x0e, 0x77,
            0xd8, 0x67, 0xb3, 0x48, 0x52, 0x00, 0x7d, 0xf5, 0xdb, 0xf2, 0x43, 0x1c, 0x04, 0x90,
            0x1a, 0xe6, 0x22, 0x39,
        ];

        let cert = Certificate::from_pem(CERT_PEM).unwrap();
        let ski = cert.subject_key_identifier().unwrap().unwrap();
        let key = cert.subject_public_key().unwrap();
        assert_eq!(
            crate::x509::extension::subject_key_identifier(&key).unwrap(),
            crate::x509::extension::subject_key_identifier_raw(&ski)
        );
        let spki = cert.spki_der().unwrap();
        // It is a well-formed SPKI TLV (SEQUENCE) that re-parses to the key.
        assert_eq!(spki[0], 0x30, "spki_der starts with the SEQUENCE tag");
        assert!(cert.subject_public_key().is_ok());
        // The authoritative interop check: SHA-256 of the on-wire SPKI equals
        // the OpenSSL/curl public-key pin, proving byte-exact agreement.
        assert_eq!(
            Sha256::digest(spki).as_ref(),
            &expected_pin,
            "SHA-256(spki_der) must match the OpenSSL/curl public-key pin",
        );
    }

    /// `from_pem` must apply the same structural check as `from_der`: the
    /// decoded body is one SEQUENCE with nothing after it. Otherwise a PEM
    /// blob with appended junk would hash/pin differently from what a peer
    /// parsed out of it.
    #[test]
    fn from_pem_rejects_trailing_data() {
        let name = DistinguishedName::common_name("pem trailing data");
        let cert =
            Certificate::self_signed(&rsa_test_key_a(), &name, &validity(), 1, true).unwrap();
        assert_eq!(Certificate::from_pem(&cert.to_pem()).unwrap(), cert);
        let mut der = cert.to_der().to_vec();
        der.push(0x00);
        let pem = pem_encode(PEM_LABEL, &der);
        assert!(Certificate::from_pem(&pem).is_err());
        assert!(Certificate::from_der(der).is_err());
    }

    #[test]
    fn self_signed_roundtrip_and_verify() {
        let key = rsa_test_key_a();
        // A non-ASCII organization exercises UTF8String encoding.
        let name =
            DistinguishedName::common_name("straumr test CA").with_organization("Þórsmörk Lab");

        let cert = Certificate::self_signed(&key, &name, &validity(), 1, true).unwrap();

        // Structure round-trips through PEM.
        let pem = cert.to_pem();
        assert_eq!(Certificate::from_pem(&pem).unwrap(), cert);

        // Fields parse back.
        assert_eq!(cert.subject().unwrap(), name.to_name().unwrap());
        assert_eq!(cert.issuer().unwrap(), name.to_name().unwrap());
        let parsed_key = cert.subject_public_key().unwrap();
        assert!(cert.subject_public_key_matches(&rsa_any(&key)).unwrap());

        // The self-signature verifies with the embedded key.
        cert.verify_signature_with(&parsed_key).unwrap();
    }

    fn rsa_any(key: &BoxedRsaPrivateKey) -> AnyPublicKey {
        AnyPublicKey::Rsa(key.public_key().clone())
    }

    #[test]
    fn ca_signs_leaf() {
        let ca_key = rsa_test_key_a();
        let leaf_key = rsa_test_key_b();
        let ca_name = DistinguishedName::common_name("Root CA");
        let leaf_name = DistinguishedName::common_name("leaf.example");

        let leaf = Certificate::issue(
            &ca_key,
            &ca_name,
            &leaf_name,
            leaf_key.public_key(),
            &validity(),
            2,
            false,
        )
        .unwrap();

        assert_eq!(leaf.subject().unwrap(), leaf_name.to_name().unwrap());
        assert_eq!(leaf.issuer().unwrap(), ca_name.to_name().unwrap());
        // Verifies under the CA key, not under the leaf's own key.
        leaf.verify_signature_with(&rsa_any(&ca_key)).unwrap();
        assert!(leaf.verify_signature_with(&rsa_any(&leaf_key)).is_err());
    }

    #[test]
    fn tampered_cert_fails_verification() {
        let key = rsa_test_key_a();
        let cert = Certificate::self_signed(
            &key,
            &DistinguishedName::common_name("x"),
            &validity(),
            1,
            true,
        )
        .unwrap();

        let mut der = cert.to_der().to_vec();
        // Flip a byte inside the TBS.
        let idx = der.len() / 3;
        der[idx] ^= 1;
        let bad = Certificate::from_der(der).unwrap();
        assert!(bad.verify_signature_with(&rsa_any(&key)).is_err());
    }

    // A P-256 ECDSA self-signed certificate produced by OpenSSL
    // (`openssl req -x509`, ecdsa-with-SHA256).
    const OPENSSL_EC_CERT: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBjjCCATWgAwIBAgIUdDq5AMJ2buWe3Zp8FzA8x1IJ/I4wCgYIKoZIzj0EAwIw\n\
HTEbMBkGA1UEAwwScHVyZWNyeXB0byBlYyB0ZXN0MB4XDTI2MDUyNTE1NTcwMloX\n\
DTM2MDUyMjE1NTcwMlowHTEbMBkGA1UEAwwScHVyZWNyeXB0byBlYyB0ZXN0MFkw\n\
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEI/Rjb2Q5+virvsM30rQD4uAVpo5XDfzp\n\
6QEzGS5q032wAZMNKRyj79yAAFn9UwJzHjtFjQ8dexLQ+yFTHj994KNTMFEwHQYD\n\
VR0OBBYEFDkJ9uOVaokxPfzPjax49XgMM02PMB8GA1UdIwQYMBaAFDkJ9uOVaokx\n\
PfzPjax49XgMM02PMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIg\n\
RENTjAEB2yR6Dd5XY5jNxLqSJH4fJUKeGH8lMauQh7YCIGf8bBLXdk+nCnKjuiZw\n\
3sC6s2rrQa4gzDiVjwYM2ggX\n\
-----END CERTIFICATE-----\n";

    #[test]
    fn parse_and_verify_openssl_ec_cert() {
        let cert = Certificate::from_pem(OPENSSL_EC_CERT).unwrap();
        assert_eq!(
            cert.subject().unwrap(),
            // The fixture predates the rename; its signed subject is fixed.
            DistinguishedName::common_name("purecrypto ec test")
                .to_name()
                .unwrap()
        );
        let key = cert.subject_public_key().unwrap();
        assert!(matches!(key, straumr_crypto::keys::AnyPublicKey::Ecdsa(_)));
        // Self-signed: verifies under its own embedded key.
        cert.verify_signature_with(&key).unwrap();
    }

    #[test]
    fn ec_self_signed_general() {
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"ec-ca", b"n");
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("ec self-signed");

        let cert =
            Certificate::self_signed_general(&signer, &name, &validity(), 1, true, &[]).unwrap();

        assert_eq!(cert.subject().unwrap(), name.to_name().unwrap());
        assert_eq!(cert.issuer().unwrap(), name.to_name().unwrap());
        // The ecdsa-with-SHA256 self-signature verifies under the embedded key.
        let key = cert.subject_public_key().unwrap();
        assert!(matches!(key, straumr_crypto::keys::AnyPublicKey::Ecdsa(_)));
        cert.verify_signature_with(&key).unwrap();
        cert.check_well_formed().unwrap();
    }

    // RFC 5280 §4.1.1.2: the public verify entry point must reject
    // a certificate whose outer signatureAlgorithm differs from the inner
    // TBSCertificate.signature, even though the raw signature is valid over the
    // TBS. Previously the comparator existed but was only called by the TLS
    // orchestrator and tests; verify_signature_with now enforces it directly.
    #[test]
    fn verify_signature_with_rejects_inner_outer_algid_mismatch() {
        use straumr_crypto::der::{encode_bit_string, encode_integer, encode_sequence};

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("algid mismatch");
        let spki = AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der();

        // Inner algid = sha256WithRSAEncryption (what we actually sign with).
        let inner_algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&encode_integer(&1u64.to_be_bytes())); // serial
        body.extend_from_slice(&inner_algid);
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&validity().to_der().unwrap());
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&spki);
        let tbs = encode_sequence(&body);
        let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();

        // Outer algid = sha1WithRSAEncryption - a *different* OID. The
        // signature itself still validates over the TBS bytes.
        let outer_algid = algorithm_identifier(algorithm_oid::SHA1_WITH_RSA, true);
        let der = encode_sequence(&[tbs, outer_algid, encode_bit_string(&sig)].concat());
        let cert = Certificate::from_der(der).unwrap();

        // The cert embeds its own (signing) key, so verify against that.
        let pub_key = cert.subject_public_key().unwrap();

        assert!(matches!(
            cert.consistent(),
            Err(Error::Malformed(Fault::SignatureAlgorithms))
        ));
        assert!(matches!(
            cert.verify_signature_with(&pub_key),
            Err(Error::Malformed(Fault::SignatureAlgorithms))
        ));
        // This policy does not have the outer one, and that is not what is wrong.
        let modern = crate::signature_registry::SignaturePolicy::modern();
        assert_eq!(
            cert.verify_signature_with_policy(&pub_key, &modern),
            Err(Error::Malformed(Fault::SignatureAlgorithms))
        );
        assert_eq!(
            cert.check_well_formed(),
            Err(Error::Malformed(Fault::SignatureAlgorithms))
        );
    }

    /// Every field that it names is looked at, whatever the algorithms are. Each
    /// case differs from a good certificate in one field.
    #[test]
    fn well_formed_covers_every_field_for_unknown_algorithms() {
        use straumr_crypto::der::{encode_context, encode_integer, encode_null, encode_tlv};
        #[derive(Clone)]
        struct Fields {
            serial: Vec<u8>,
            algorithm: Vec<u8>,
            issuer: Vec<u8>,
            validity: Validity,
            subject: Vec<u8>,
            spki: Vec<Vec<u8>>,
            extensions: Vec<Extension>,
            signature: Vec<u8>,
        }
        fn build(f: &Fields) -> Certificate {
            let mut tbs = [
                encode_context(0, &encode_integer(&[2])),
                encode_tlv(tag::INTEGER, &f.serial),
                f.algorithm.clone(),
                f.issuer.clone(),
                f.validity.to_der().unwrap(),
                f.subject.clone(),
                encode_sequence(&f.spki.concat()),
            ]
            .concat();
            if !f.extensions.is_empty() {
                tbs.extend(extension::encode_extensions_field(&f.extensions));
            }
            let tbs = encode_sequence(&tbs);
            let der = encode_sequence(&[tbs, f.algorithm.clone(), f.signature.clone()].concat());
            Certificate::from_der(der).unwrap()
        }
        let algorithm = |parameters: &[u8]| {
            encode_sequence(
                &[
                    encode_oid(straumr_crypto::oid!(1, 2, 3, 5)),
                    parameters.to_vec(),
                ]
                .concat(),
            )
        };
        let (null, bits) = (encode_null(), encode_bit_string(&[4, 5]));
        let name = DistinguishedName::common_name("framing").to_der();
        let empty = encode_sequence(&[]);
        let base = Fields {
            serial: vec![1],
            algorithm: algorithm(&[]),
            issuer: name.clone(),
            validity: validity(),
            subject: name,
            spki: vec![algorithm(&[]), bits.clone()],
            extensions: Vec::new(),
            signature: encode_bit_string(&[1]),
        };
        // The same with algorithms that strict decoding reads.
        let rsa = AnyPublicKey::Rsa(rsa_test_key_a().public_key().clone()).to_spki_der();
        let mut rsa = Reader::new(&rsa).read_sequence().unwrap();
        let known = Fields {
            algorithm: algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true),
            spki: vec![
                rsa.read_element().unwrap().to_vec(),
                rsa.read_element().unwrap().to_vec(),
            ],
            ..base.clone()
        };
        Certificate::parse_der(build(&known).to_der()).unwrap();
        let check = |change: &dyn Fn(&mut Fields)| {
            let (mut fields, mut known) = (base.clone(), known.clone());
            change(&mut fields);
            change(&mut known);
            let checked = build(&fields).check_well_formed();
            if checked.is_err() {
                // Nothing but this change can be the reason.
                let strict = Certificate::parse_der(build(&known).to_der());
                assert_eq!(strict.err(), checked.err());
            }
            checked
        };
        let mut san = extension::subject_alt_name(&[GeneralName::Dns("a.example".into())]).unwrap();
        assert_eq!(check(&|_| {}), Ok(()));
        for parameters in [&null[..], &encode_sequence(&null)] {
            let algorithm = algorithm(parameters);
            assert_eq!(check(&|f| f.algorithm = algorithm.clone()), Ok(()));
            assert_eq!(check(&|f| f.spki[0] = algorithm.clone()), Ok(()));
        }
        // One moment of validity is one.
        assert_eq!(
            check(&|f| f.validity.not_before = f.validity.not_after),
            Ok(())
        );

        for serial in [&[][..], &[0x80], &[0, 1]] {
            let refused = check(&|f| f.serial = serial.to_vec());
            assert!(matches!(refused, Err(Error::Der(_))), "{serial:?}");
        }
        assert_eq!(
            check(&|f| f.serial = vec![1; 21]),
            Err(Error::Malformed(Fault::SerialTooLong))
        );
        // Equal in both places, and still no AlgorithmIdentifier.
        for bad in [
            empty.clone(),
            null.clone(),
            encode_sequence(&null),
            encode_sequence(&encode_tlv(tag::OID, &[0x80, 1])),
            algorithm(&[null.clone(), null.clone()].concat()),
            algorithm(&[5]),
        ] {
            assert!(check(&|f| f.algorithm = bad.clone()).is_err(), "{bad:02x?}");
            assert!(check(&|f| f.spki[0] = bad.clone()).is_err(), "{bad:02x?}");
        }
        let nothing = encode_tlv(tag::BIT_STRING, &[0]);
        assert_eq!(
            check(&|f| f.signature = nothing.clone()),
            Err(Error::Malformed(Fault::EmptySignature))
        );
        assert_eq!(
            check(&|f| f.spki[1] = nothing.clone()),
            Err(Error::Malformed(Fault::EmptyPublicKey))
        );
        let partial = encode_tlv(tag::BIT_STRING, &[1, 2]);
        assert!(check(&|f| f.signature = partial.clone()).is_err());
        assert!(check(&|f| f.spki[1] = partial.clone()).is_err());
        for spki in [
            vec![algorithm(&[])],
            vec![algorithm(&[]), null.clone()],
            vec![algorithm(&[]), bits, null.clone()],
        ] {
            assert!(check(&|f| f.spki = spki.clone()).is_err(), "{spki:02x?}");
        }
        assert_eq!(
            check(&|f| core::mem::swap(&mut f.validity.not_before, &mut f.validity.not_after)),
            Err(Error::Malformed(Fault::ValidityOrder))
        );
        assert_eq!(
            check(&|f| f.issuer = empty.clone()),
            Err(Error::Malformed(Fault::Name(
                NameField::Issuer,
                NameRule::Empty
            )))
        );
        for critical in [false, true] {
            san.critical = critical;
            let expected = if critical {
                Ok(())
            } else {
                Err(Error::Malformed(Fault::EmptySubject))
            };
            let nameless = |f: &mut Fields| {
                f.subject = empty.clone();
                f.extensions = vec![san.clone()];
            };
            assert_eq!(check(&nameless), expected);
        }
        assert_eq!(
            check(&|f| f.subject = empty.clone()),
            Err(Error::Malformed(Fault::EmptySubject))
        );
        let names = |bad: &str| {
            let names = ["a.example", bad].map(|name| GeneralName::Dns(name.into()));
            Extension {
                oid: oid::SUBJECT_ALT_NAME.into(),
                critical: false,
                value: encode_sequence(&names.map(|name| name.to_der()).concat()),
            }
        };
        assert_eq!(
            check(&|f| f.extensions = vec![names("a_b.example")]),
            Ok(())
        );
        for (bad, fault) in [
            ("", Fault::AltNameBlank(TextName::Dns)),
            ("a..example", Fault::DnsNameLabel),
            ("10.0.0.1", Fault::DnsNameIsAddress),
            ("a\nb.example", Fault::AltNameText(TextName::Dns)),
        ] {
            let expected = Err(Error::Malformed(fault));
            assert_eq!(
                check(&|f| f.extensions = vec![names(bad)]),
                expected,
                "{bad:?}"
            );
        }
        // The two refusals over what this crate reads.
        let foreign = |value: Vec<u8>| {
            let atv =
                encode_sequence(&[encode_oid(straumr_crypto::oid!(1, 2, 3, 6)), value].concat());
            encode_sequence(&encode_tlv(tag::SET, &atv))
        };
        let foreign = foreign(null);
        assert_eq!(
            check(&|f| f.subject = foreign.clone()),
            Err(Error::UnsupportedName)
        );
        assert_eq!(
            check(&|f| f.extensions = distinct_private_extensions(65)),
            Err(Error::LimitExceeded(ParseLimit::Extensions))
        );
    }

    /// A signature with parameters that this crate does not read says nothing
    /// against the certificate, unless something else is wrong with it.
    #[test]
    fn well_formed_does_not_ask_who_can_verify_it() {
        let algorithm = encode_sequence(&encode_oid(algorithm_oid::ID_RSASSA_PSS));
        let build = |validity: &Validity| {
            let key = rsa_test_key_a();
            let name = DistinguishedName::common_name("pss");
            let spki = AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der();
            let tbs = build_tbs_raw(
                1,
                &name.to_der(),
                &name.to_der(),
                validity,
                &spki,
                &algorithm,
                &[],
            )
            .unwrap();
            let der = [tbs, algorithm.clone(), encode_bit_string(&[1])].concat();
            Certificate::from_der(encode_sequence(&der)).unwrap()
        };
        let cert = build(&validity());
        assert_eq!(cert.check_well_formed(), Ok(()));
        assert_eq!(
            Certificate::parse_der(cert.to_der()),
            Err(Error::UnsupportedAlgorithm)
        );
        let Validity {
            not_before,
            not_after,
        } = validity();
        let cert = build(&Validity::new(not_after, not_before));
        assert_eq!(
            cert.check_well_formed(),
            Err(Error::Malformed(Fault::ValidityOrder))
        );
        assert_eq!(
            Certificate::parse_der(cert.to_der()),
            Err(Error::Malformed(Fault::ValidityOrder))
        );
    }

    /// Assembles `Certificate { tbs, outer_algid, sig }` around a hand-built
    /// self-issued TBS for RSA test key A whose inner `signature` field is
    /// `inner_algid`; `sign` produces the signature over the TBS bytes.
    fn assemble_rsa_cert(
        inner_algid: &[u8],
        outer_algid: &[u8],
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Certificate {
        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("pss params");
        let spki = AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der();
        let tbs = build_tbs_raw(
            1,
            &name.to_der(),
            &name.to_der(),
            &validity(),
            &spki,
            inner_algid,
            &[],
        )
        .unwrap();
        let sig = sign(&tbs);
        Certificate::from_der(encode_sequence(
            &[tbs, outer_algid.to_vec(), encode_bit_string(&sig)].concat(),
        ))
        .unwrap()
    }

    /// The `id-RSASSA-PSS` `AlgorithmIdentifier` naming `params`.
    fn pss_algid(params: straumr_crypto::keys::PssParams) -> Vec<u8> {
        let params = params.encode();
        encode_sequence(&[encode_oid(algorithm_oid::ID_RSASSA_PSS), params].concat())
    }

    /// RFC 4055 §3.1: the digest of an `id-RSASSA-PSS` certificate signature
    /// is the one its `RSASSA-PSS-params` name. A CA certified as plain
    /// `rsaEncryption` issuing with PSS-SHA-384 / SHA-512 verifies (this
    /// used to be verified as SHA-256 and fail), the dispatch entry is the
    /// one for the signature's digest and the form of the key, the PSS forms of the issuer key apply
    /// their restriction to the same parameters, and two-phase issuance
    /// writes the identical identifier.
    #[test]
    fn pss_signature_params_select_the_verifier() {
        use crate::signature_registry::SignaturePolicy;
        use crate::x509::{CertSigner, SignatureAlgId, SignatureAlgorithmIdentifier};
        use straumr_crypto::hash::{Sha384, Sha512};
        use straumr_crypto::keys::{AnyPublicKey, PssParams, PssRestriction};
        let ca_key = rsa_test_key_a();
        let leaf_key = rsa_test_key_b();
        let ca_name = DistinguishedName::common_name("pss issuer");
        let leaf_name = DistinguishedName::common_name("pss leaf");
        let leaf_pub = AnyPublicKey::Rsa(leaf_key.public_key().clone());
        let ca_rsa = AnyPublicKey::Rsa(ca_key.public_key().clone());
        let policy = SignaturePolicy::modern();
        for (hash, id, alg_id) in [
            (
                straumr_crypto::hash::HashId::Sha256,
                crate::signature_registry::AlgorithmId::PssRsaeSha256,
                SignatureAlgId::RsaPss(straumr_crypto::hash::HashId::Sha256),
            ),
            (
                straumr_crypto::hash::HashId::Sha384,
                crate::signature_registry::AlgorithmId::PssRsaeSha384,
                SignatureAlgId::RsaPss(straumr_crypto::hash::HashId::Sha384),
            ),
            (
                straumr_crypto::hash::HashId::Sha512,
                crate::signature_registry::AlgorithmId::PssRsaeSha512,
                SignatureAlgId::RsaPss(straumr_crypto::hash::HashId::Sha512),
            ),
        ] {
            let leaf = Certificate::issue_general(
                &CertSigner::RsaPss(&ca_key, hash),
                &ca_name,
                &leaf_name,
                &leaf_pub,
                &validity(),
                1,
                false,
                &["pss.example"],
            )
            .unwrap();
            let alg = leaf.signature_algorithm().unwrap();
            assert_eq!(
                alg,
                SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(hash))
            );
            assert_eq!(
                leaf.signature_algorithm_oid().unwrap(),
                algorithm_oid::ID_RSASSA_PSS
            );
            leaf.consistent().unwrap();
            leaf.verify_signature_with(&ca_rsa).unwrap();
            let algo = crate::signature_registry::resolve(&ca_rsa, &alg).unwrap();
            assert_eq!(algo, id);
            assert!(policy.permits(crate::signature_registry::Use::Chain, algo, &ca_rsa));
            // The PSS forms of the issuer key: unrestricted and pinned to
            // the signature's parameter set accept, pinned elsewhere refuses.
            leaf.verify_signature_with(&AnyPublicKey::RsaPss(
                ca_key.public_key().clone(),
                PssRestriction::Unrestricted,
            ))
            .unwrap();
            leaf.verify_signature_with(&AnyPublicKey::RsaPss(
                ca_key.public_key().clone(),
                PssRestriction::for_hash(hash),
            ))
            .unwrap();
            let other = if hash == straumr_crypto::hash::HashId::Sha256 {
                straumr_crypto::hash::HashId::Sha384
            } else {
                straumr_crypto::hash::HashId::Sha256
            };
            assert_eq!(
                leaf.verify_signature_with(&AnyPublicKey::RsaPss(
                    ca_key.public_key().clone(),
                    PssRestriction::for_hash(other),
                ))
                .err(),
                Some(Error::UnsupportedAlgorithm)
            );
            // Tampering is caught through the same path.
            let mut der = leaf.to_der().to_vec();
            let i = der.len() / 3;
            der[i] ^= 0x01;
            if let Ok(bad) = Certificate::from_der(der) {
                assert!(bad.verify_signature_with(&ca_rsa).is_err());
            }
            // Two-phase issuance: the same identifier, an external PSS
            // signature over the named digest.
            let prepared =
                Certificate::prepare(alg_id, &ca_name, &leaf_name, &leaf_pub, &validity(), 2, &[])
                    .unwrap();
            let mut rng = crate::test_util::drbg(b"cert-pss-external", b"n");
            let sig = match hash {
                straumr_crypto::hash::HashId::Sha256 => PssSpec::<Mgf1Scheme<Sha256>>::new(
                    PssSalt::Digest,
                )
                .sign(&ca_key, prepared.tbs(), &mut rng),
                straumr_crypto::hash::HashId::Sha384 => PssSpec::<Mgf1Scheme<Sha384>>::new(
                    PssSalt::Digest,
                )
                .sign(&ca_key, prepared.tbs(), &mut rng),
                straumr_crypto::hash::HashId::Sha512 => PssSpec::<Mgf1Scheme<Sha512>>::new(
                    PssSalt::Digest,
                )
                .sign(&ca_key, prepared.tbs(), &mut rng),
            }
            .unwrap();
            let external = prepared.finish(&sig).unwrap();
            assert_eq!(external.signature_algorithm().unwrap(), alg);
            external.verify_signature_with(&ca_rsa).unwrap();
        }
    }

    /// RFC 5280 §4.1.1.2 covers the parameters too: the same
    /// `id-RSASSA-PSS` OID inside and out, with the outer parameters
    /// naming the digest the signature was really made with and the inner
    /// ones another, is malformed - an outer-only verifier would accept it.
    #[test]
    fn pss_params_must_match_between_tbs_and_outer_algid() {
        use straumr_crypto::hash::Sha384;
        use straumr_crypto::keys::PssParams;
        let key = rsa_test_key_a();
        let mut rng = crate::test_util::drbg(b"cert-pss-mismatch", b"n");
        let inner = pss_algid(PssParams::for_hash(straumr_crypto::hash::HashId::Sha256));
        let outer = pss_algid(PssParams::for_hash(straumr_crypto::hash::HashId::Sha384));
        let cert = assemble_rsa_cert(&inner, &outer, |tbs| {
            PssSpec::<Mgf1Scheme<Sha384>>::new(PssSalt::Digest)
                .sign(&key, tbs, &mut rng)
                .unwrap()
        });
        let pub_key = cert.subject_public_key().unwrap();
        assert_eq!(
            cert.signature_algorithm_oid().unwrap(),
            algorithm_oid::ID_RSASSA_PSS
        );
        assert_eq!(
            cert.signature_algorithm()
                .unwrap()
                .pss_params()
                .unwrap()
                .hash,
            straumr_crypto::hash::HashId::Sha384
        );
        assert!(matches!(
            cert.consistent(),
            Err(Error::Malformed(Fault::SignatureAlgorithms))
        ));
        assert!(matches!(
            cert.verify_signature_with(&pub_key),
            Err(Error::Malformed(Fault::SignatureAlgorithms))
        ));
        // Consistent parameters: the same signature verifies.
        let cert = assemble_rsa_cert(&outer, &outer, |tbs| {
            PssSpec::<Mgf1Scheme<Sha384>>::new(PssSalt::Digest)
                .sign(&key, tbs, &mut rng)
                .unwrap()
        });
        cert.verify_signature_with(&pub_key).unwrap();
    }

    /// The signature's `saltLength` is honoured rather than assumed equal to
    /// the digest length, and RFC 4055 §3.3 bounds it from below by a
    /// PSS-restricted issuer key's own `saltLength`: a salt-20 signature
    /// verifies under an `rsaEncryption` key or a key restricted to a salt
    /// of at most 20, and is refused under one restricted to 32.
    #[test]
    fn pss_salt_shorter_than_restricted_key_salt_is_refused() {
        use straumr_crypto::keys::{AnyPublicKey, PssParams, PssRestriction};
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let mut rng = crate::test_util::drbg(b"cert-pss-salt", b"n");
        let salt = |salt_len| PssParams {
            hash: straumr_crypto::hash::HashId::Sha256,
            mgf1_hash: straumr_crypto::hash::HashId::Sha256,
            salt_len,
            trailer_field: 1,
        };
        let algid20 = pss_algid(salt(20));
        let cert = assemble_rsa_cert(&algid20, &algid20, |tbs| {
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(20))
                .sign(&key, tbs, &mut rng)
                .unwrap()
        });
        assert_eq!(
            cert.signature_algorithm().unwrap().pss_params(),
            Some(&salt(20))
        );
        cert.verify_signature_with(&AnyPublicKey::Rsa(pk.clone()))
            .unwrap();
        for restriction in [
            PssRestriction::Unrestricted,
            PssRestriction::Restricted(salt(20)),
            PssRestriction::Restricted(salt(16)),
            PssRestriction::Restricted(salt(0)),
        ] {
            cert.verify_signature_with(&AnyPublicKey::RsaPss(pk.clone(), restriction))
                .unwrap();
        }
        for restriction in [
            PssRestriction::for_hash(straumr_crypto::hash::HashId::Sha256),
            PssRestriction::Restricted(salt(21)),
        ] {
            assert_eq!(
                cert.verify_signature_with(&AnyPublicKey::RsaPss(pk.clone(), restriction))
                    .err(),
                Some(Error::UnsupportedAlgorithm)
            );
        }
        // The parameters are what is verified with: the same salt-20
        // signature labelled as salt 32 fails the RSA check (it is not
        // silently re-verified with the recovered salt).
        let algid32 = pss_algid(salt(32));
        let mislabelled = assemble_rsa_cert(&algid32, &algid32, |tbs| {
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(20))
                .sign(&key, tbs, &mut rng)
                .unwrap()
        });
        assert!(matches!(
            mislabelled.verify_signature_with(&AnyPublicKey::Rsa(pk.clone())),
            Err(Error::Rsa(_))
        ));
    }

    /// An `id-RSASSA-PSS` signature `AlgorithmIdentifier` without
    /// parameters (or with an empty SEQUENCE) means the DER defaults -
    /// SHA-1 / MGF1-SHA-1 / salt 20 - which the crate does not implement:
    /// `UnsupportedAlgorithm`, never a silent SHA-256 assumption. The bare
    /// OID accessor still works for inspection.
    #[test]
    fn pss_signature_without_params_is_unsupported() {
        let key = rsa_test_key_a();
        let mut rng = crate::test_util::drbg(b"cert-pss-noparams", b"n");
        let bare = encode_sequence(&encode_oid(algorithm_oid::ID_RSASSA_PSS));
        let empty = encode_sequence(
            &[
                encode_oid(algorithm_oid::ID_RSASSA_PSS),
                encode_sequence(&[]),
            ]
            .concat(),
        );
        for algid in [bare, empty] {
            let cert = assemble_rsa_cert(&algid, &algid, |tbs| {
                PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
                    .sign(&key, tbs, &mut rng)
                    .unwrap()
            });
            assert_eq!(
                cert.signature_algorithm_oid().unwrap(),
                algorithm_oid::ID_RSASSA_PSS
            );
            assert_eq!(
                cert.signature_algorithm().err(),
                Some(Error::UnsupportedAlgorithm)
            );
            let pub_key = cert.subject_public_key().unwrap();
            assert_eq!(
                cert.verify_signature_with(&pub_key).err(),
                Some(Error::UnsupportedAlgorithm)
            );
            // The rest of the certificate remains inspectable.
            assert_eq!(
                cert.subject().unwrap(),
                DistinguishedName::common_name("pss params")
                    .to_name()
                    .unwrap()
            );
        }
    }

    /// OpenSSL 3 fixtures (`openssl req -x509 -sha384 -sigopt
    /// rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48`): a self-signed
    /// certificate whose signature is `id-RSASSA-PSS` with SHA-384 /
    /// MGF1-SHA-384 / salt 48 over an `rsaEncryption` key, and one over an
    /// `RSA-PSS` key (`openssl genpkey -algorithm RSA-PSS -pkeyopt
    /// rsa_pss_keygen_md:sha384 ...`) whose SPKI restricts the key to the
    /// same parameters.
    #[test]
    fn openssl_pss_sha384_fixtures_verify() {
        use crate::x509::SignatureAlgorithmIdentifier;
        use straumr_crypto::keys::{AnyPublicKey, PssParams, PssRestriction};
        let want = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(
            straumr_crypto::hash::HashId::Sha384,
        ));
        let rsae =
            Certificate::from_pem(include_str!("../../../testdata/rsa_pss_sha384_openssl.pem"))
                .unwrap();
        let pss = Certificate::from_pem(include_str!(
            "../../../testdata/rsa_pss_pss_sha384_openssl.pem"
        ))
        .unwrap();
        let rsae_key = rsae.subject_public_key().unwrap();
        assert!(matches!(rsae_key, AnyPublicKey::Rsa(_)));
        let pss_key = pss.subject_public_key().unwrap();
        assert!(matches!(
            &pss_key,
            AnyPublicKey::RsaPss(_, r) if *r == PssRestriction::for_hash(straumr_crypto::hash::HashId::Sha384)
        ));
        use crate::signature_registry::AlgorithmId as Id;
        for (cert, key, id) in [
            (&rsae, &rsae_key, Id::PssRsaeSha384),
            (&pss, &pss_key, Id::PssPssSha384),
        ] {
            assert_eq!(cert.signature_algorithm().unwrap(), want);
            cert.consistent().unwrap();
            cert.verify_signature_with(key).unwrap();
            assert_eq!(crate::signature_registry::resolve(key, &want).unwrap(), id);
            let mut der = cert.to_der().to_vec();
            let i = der.len() / 2;
            der[i] ^= 0x01;
            if let Ok(bad) = Certificate::from_der(der) {
                assert!(bad.verify_signature_with(key).is_err());
            }
        }
        // The two keys differ; neither verifies the other's certificate.
        assert!(rsae.verify_signature_with(&pss_key).is_err());
        assert!(pss.verify_signature_with(&rsae_key).is_err());
    }

    #[test]
    fn validity_and_well_formed() {
        let key = rsa_test_key_a();
        let cert = Certificate::self_signed(
            &key,
            &DistinguishedName::common_name("x"),
            &validity(),
            1,
            false,
        )
        .unwrap();
        cert.check_well_formed().unwrap();
        let v = cert.validity().unwrap();
        assert_eq!(v.not_before, Time::utc(2024, 1, 1, 0, 0, 0));
        assert!(v.accepts(&Time::utc(2026, 5, 26, 0, 0, 0)));
        // No SAN extension on a plain self-signed cert.
        assert!(cert.subject_alt_names().unwrap().is_empty());
    }

    #[test]
    fn subject_alt_name_roundtrip() {
        let key = AnyPrivateKey::Rsa(rsa_test_key_a());
        let cert = Certificate::self_signed_with_sans(
            &key,
            &DistinguishedName::common_name("ignored-cn"),
            &validity(),
            1,
            false,
            &["example.com", "*.example.com", "localhost"],
        )
        .unwrap();
        cert.check_well_formed().unwrap();
        assert_eq!(
            cert.subject_alt_names().unwrap(),
            ["example.com", "*.example.com", "localhost"]
        );
    }

    /// `self_signed_with_sans` now accepts any signing [`AnyPrivateKey`], not
    /// just RSA: an ECDSA key issues a SAN certificate, while a key-agreement
    /// key (X25519) is rejected as it cannot sign.
    #[test]
    fn self_signed_with_sans_accepts_non_rsa_and_rejects_key_agreement() {
        use straumr_crypto::ec::X25519PrivateKey;
        let mut rng = crate::test_util::drbg(b"cert-sans-nonrsa", b"nonce");

        let ec = AnyPrivateKey::Ecdsa(crate::test_util::p384_key(b"sans"));
        let cert = Certificate::self_signed_with_sans(
            &ec,
            &DistinguishedName::common_name("cn"),
            &validity(),
            1,
            false,
            &["ec.example"],
        )
        .unwrap();
        cert.check_well_formed().unwrap();
        assert_eq!(cert.subject_alt_names().unwrap(), ["ec.example"]);

        let x = AnyPrivateKey::X25519(X25519PrivateKey::try_generate(&mut rng).unwrap());
        assert!(matches!(
            crate::x509::CertSigner::try_from(&x),
            Err(Error::UnsupportedAlgorithm)
        ));
        assert!(matches!(
            Certificate::self_signed_with_sans(
                &x,
                &DistinguishedName::common_name("cn"),
                &validity(),
                1,
                false,
                &[],
            ),
            Err(Error::UnsupportedAlgorithm)
        ));
    }

    // An OpenSSL-issued P-384 self-signed certificate (ecdsa-with-SHA384) -
    // covers the parse + ECDSA-P-384 verification path offline.
    const OPENSSL_P384_CERT: &str = "-----BEGIN CERTIFICATE-----\n\
MIIB0DCCAVagAwIBAgIUFfDkHLsaJs8XpNp/X26eBwaW0GwwCgYIKoZIzj0EAwMw\n\
HzEdMBsGA1UEAwwUcHVyZWNyeXB0byBwMzg0IHRlc3QwHhcNMjYwNTI1MTc0MTA2\n\
WhcNMzYwNTIyMTc0MTA2WjAfMR0wGwYDVQQDDBRwdXJlY3J5cHRvIHAzODQgdGVz\n\
dDB2MBAGByqGSM49AgEGBSuBBAAiA2IABAaRzx9xN0xEjH+XylpvGcNzgATGjcJ5\n\
EG6ZcuaFhG77H9Mt9FZkSDSgExkKfyw4Ux+FucZyuqi/R1HAhvZQbsfDESwSzKaX\n\
eta82AAFlW21rNICGPlnbgcBWHdPRW75T6NTMFEwHQYDVR0OBBYEFMcuZqhquDSL\n\
HxHY+LHcSb+Q7JhiMB8GA1UdIwQYMBaAFMcuZqhquDSLHxHY+LHcSb+Q7JhiMA8G\n\
A1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwMDaAAwZQIxANhANplvbyG3UYpPKRBw\n\
zonaqEOgq726vkmse4rPtI3e2qssKRgyBnJ7eK3aw/QtZAIwN67oHB6vv9uYce3C\n\
ychU4nzuraYi2jNpgZhSF+plk2mEygHvRKTdSsvVFUfuVRIu\n\
-----END CERTIFICATE-----\n";

    #[test]
    fn policy_and_name_builders_round_trip() {
        use crate::x509::extension::{
            certificate_policies, name_constraints, policy_constraints, policy_mappings,
        };
        let a = PolicyOid::from_static(straumr_crypto::oid!(1, 2, 3));
        let b = PolicyOid::from_static(straumr_crypto::oid!(1, 2, 4));
        let policies = certificate_policies(&[&a, &b]).unwrap();
        assert_eq!(
            parse_certificate_policies(&policies.value).unwrap(),
            (vec![a.clone(), b.clone()], Processing::Understood)
        );
        let mappings = policy_mappings(&[(&a, &b)]).unwrap();
        assert_eq!(parse_policy_mappings(&mappings.value).unwrap(), [(a, b)]);
        for fields in [
            (Some(0), None),
            (None, Some(128)),
            (Some(u32::MAX), Some(1)),
        ] {
            let limits = policy_constraints(fields.0, fields.1).unwrap();
            assert_eq!(parse_policy_constraints(&limits.value).unwrap(), fields);
        }

        let names = name_constraints(
            &[
                GeneralName::Ip([1, 2, 3, 4].into()),
                GeneralName::Dns(String::new()),
            ],
            &[GeneralName::Ip([1; 16].into())],
        )
        .unwrap();
        let read = parse_name_constraints(&names.value).unwrap();
        assert_eq!(read.permitted.dns, [DnsSubtree::Any]);
        assert_eq!(
            read.permitted.ip,
            [IpSubtree::new([1, 2, 3, 4].into(), 32).unwrap()]
        );
        assert_eq!(
            read.excluded.ip,
            [IpSubtree::new([1; 16].into(), 128).unwrap()]
        );
    }

    #[test]
    fn issue_with_extensions_round_trip() {
        use crate::x509::extension::{
            KeyUsageBits, basic_constraints, extended_key_usage, key_usage,
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"ext-test", b"n");
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("ext-cert");

        let exts = [
            basic_constraints(true, Some(0)).unwrap(),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
        ];
        let cert = Certificate::self_signed_with_extensions(&signer, &name, &validity(), 1, &exts)
            .unwrap();
        cert.check_well_formed().unwrap();

        // CA status accessor reflects what we encoded.
        let bc = cert.ca_status().unwrap();
        assert_eq!(bc, CaStatus::Ca { path_len: Some(0) });
        // key_usage accessor sees the same wire mask.
        let ku = cert.key_usage().unwrap();
        assert_eq!(
            ku,
            KeyUsage::Present(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN)
        );
        // EKU survives.
        let eku = cert.extended_key_usages().unwrap();
        assert_eq!(
            eku,
            ExtendedKeyUsage::Present(vec![KeyPurpose::SERVER_AUTH])
        );
        // extensions() lists all three.
        let all = cert.extensions().unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].oid, oid::BASIC_CONSTRAINTS);
        assert_eq!(all[1].oid, oid::KEY_USAGE);
        assert_eq!(all[2].oid, oid::EXT_KEY_USAGE);
        // Strict path decoding agrees with independent lazy reads and keeps
        // the exact signed slices, including the SPKI encoding.
        let parsed = Certificate::decode_checked(cert.to_der()).unwrap();
        let fields = parsed.fields;
        assert!(core::ptr::eq(fields.tbs, cert.tbs_der().unwrap()));
        assert!(core::ptr::eq(fields.spki, cert.spki_der().unwrap()));
        assert!(core::ptr::eq(fields.subject, cert.subject_der().unwrap()));
        assert!(core::ptr::eq(fields.issuer, cert.issuer_der().unwrap()));
        assert_eq!(fields.serial, cert.serial_number().unwrap());
        assert_eq!(fields.usage, ku);
        assert_eq!(fields.constraints.status, bc);
        assert_eq!(fields.constraints.eku, eku);
        let critical: Vec<_> = fields.critical.iter().map(|e| e.id).collect();
        assert_eq!(critical, cert.critical_extension_oids().unwrap());
        assert!(fields.self_issued);
        crate::signature_registry::verify(
            &parsed.key,
            &fields.algorithm,
            fields.tbs,
            fields.signature,
        )
        .unwrap();
        // Self-signature still verifies under the embedded key.
        let pk = cert.subject_public_key().unwrap();
        cert.verify_signature_with(&pk).unwrap();
    }

    #[test]
    fn two_phase_external_signing_matches_one_shot() {
        use crate::x509::SignatureAlgId;
        use crate::x509::extension::{KeyUsageBits, basic_constraints, key_usage};
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"two-phase", b"n");
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let subject = DistinguishedName::common_name("two-phase-ca");
        let subject_key = signer.public_key();
        let exts = [
            basic_constraints(true, None).unwrap(),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ];

        // One-shot, in-process signing.
        let one_shot = Certificate::issue_with_extensions(
            &signer,
            &subject,
            &subject,
            &subject_key,
            &validity(),
            7,
            &exts,
        )
        .unwrap();

        // Two-phase: the CA key is invoked only on the prepared TBS - the
        // builder is handed a SignatureAlgId, not a key.
        let prepared = Certificate::prepare(
            SignatureAlgId::Ecdsa(straumr_crypto::hash::HashId::Sha256),
            &subject,
            &subject,
            &subject_key,
            &validity(),
            7,
            &exts,
        )
        .unwrap();
        let sig = signer.sign(prepared.tbs()).unwrap();
        let two_phase = prepared.finish(&sig).unwrap();

        // ECDSA here is RFC 6979 deterministic → byte-identical to the one-shot.
        assert_eq!(one_shot.to_der(), two_phase.to_der());
        // The externally assembled certificate verifies under the CA key.
        two_phase.verify_signature_with(&subject_key).unwrap();
    }

    #[test]
    fn key_usage_rejects_invalid_unused_bits() {
        // BIT STRING `unused_bits` is in 0..=7 (X.690 §8.6.2.2). Forge a
        // keyUsage extension with unused = 0xFF and confirm the accessor
        // refuses it.
        use crate::x509::extension::Extension;
        use straumr_crypto::der::{encode_tlv, tag};
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"ku-bad", b"n");
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("ku-bad");

        // BIT STRING { unused=0xFF, bits=0x80 }: structurally a BIT STRING
        // (the parser reads the TLV), but `unused > 7` is illegal.
        let bad_bs = encode_tlv(tag::BIT_STRING, &[0xff, 0x80]);
        let ext = Extension {
            oid: oid::KEY_USAGE.into(),
            critical: true,
            value: bad_bs,
        };
        let cert = Certificate::self_signed_with_extensions(&signer, &name, &validity(), 1, &[ext])
            .unwrap();
        assert!(matches!(
            cert.key_usage(),
            Err(Error::Malformed(Fault::KeyUsageBits))
        ));
    }

    #[test]
    fn key_usage_rejects_nonzero_unused_trailing_bits() {
        // DER §11.2.1: the declared `unused` trailing bits of the final
        // content octet MUST be zero. A keyUsage BIT STRING with unused=1 but
        // bit 0 of the last byte set (0x81 → low bit is an "unused" bit yet
        // it's 1) is non-canonical and must be rejected - not silently masked.
        use crate::x509::extension::Extension;
        use straumr_crypto::der::{encode_tlv, tag};
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"ku-trailing", b"n");
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("ku-trailing");

        // BIT STRING { unused=1, bits=0x81 }: declares 1 unused trailing bit,
        // but that bit (the LSB) is set - illegal per DER.
        let bad_bs = encode_tlv(tag::BIT_STRING, &[0x01, 0x81]);
        let ext = Extension {
            oid: oid::KEY_USAGE.into(),
            critical: true,
            value: bad_bs,
        };
        let cert = Certificate::self_signed_with_extensions(&signer, &name, &validity(), 1, &[ext])
            .unwrap();
        assert!(matches!(
            cert.key_usage(),
            Err(Error::Malformed(Fault::KeyUsageBits))
        ));

        // A named bit list must omit all seven trailing zeros.
        let good_bs = encode_tlv(tag::BIT_STRING, &[0x07, 0x80]);
        let ext = Extension {
            oid: oid::KEY_USAGE.into(),
            critical: true,
            value: good_bs,
        };
        let cert = Certificate::self_signed_with_extensions(&signer, &name, &validity(), 1, &[ext])
            .unwrap();
        assert_eq!(
            cert.key_usage().unwrap(),
            KeyUsage::Present(KeyUsageBits::DIGITAL_SIGNATURE)
        );
    }

    #[test]
    fn parse_and_verify_openssl_p384_cert() {
        let cert = Certificate::from_pem(OPENSSL_P384_CERT).unwrap();
        cert.check_well_formed().unwrap();
        let key = cert.subject_public_key().unwrap();
        match &key {
            straumr_crypto::keys::AnyPublicKey::Ecdsa(k) => {
                assert_eq!(k.curve(), straumr_crypto::ec::CurveId::P384);
            }
            _ => panic!("expected ECDSA P-384"),
        }
        // Self-signed: the ecdsa-with-SHA384 signature verifies under its key.
        cert.verify_signature_with(&key).unwrap();
    }

    // Strict DER (X.690 §11) - no trailing bytes inside the outer
    // SEQUENCE of a Certificate. Hand-build a cert wrapper that adds a
    // stray byte between the BIT STRING (signature) and the SEQUENCE
    // close; `from_der` lets it through (outer-only check) but `parts`,
    // which is what every accessor goes through, now rejects it.
    #[test]
    fn cert_rejects_intra_sequence_trailing_bytes() {
        use straumr_crypto::der::{encode_sequence, encode_tlv};

        let key = rsa_test_key_a();
        let good = Certificate::self_signed(
            &key,
            &DistinguishedName::common_name("trail.example"),
            &validity(),
            1,
            false,
        )
        .unwrap();

        // Decompose the good cert's outer SEQUENCE into its three parts,
        // then re-encode with one extra (BOOLEAN false) TLV spliced in
        // before the close.
        let mut outer = Reader::new(good.to_der());
        let mut seq = outer.read_sequence().unwrap();
        let tbs = seq.read_element().unwrap();
        let algid = seq.read_element().unwrap();
        let sig_bit = seq.read_element().unwrap();
        // Stray trailer: a BOOLEAN(false). 0x01 / 0x01 / 0x00.
        let trailer = encode_tlv(0x01, &[0x00]);

        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(tbs);
        body.extend_from_slice(algid);
        body.extend_from_slice(sig_bit);
        body.extend_from_slice(&trailer);
        let tampered_der = encode_sequence(&body);

        // The outer SEQUENCE wrapper is well-formed, so from_der accepts -
        // but ANY accessor now fails, because all of them read the envelope to
        // its end.
        let tampered = Certificate::from_der(tampered_der).unwrap();
        assert!(tampered.subject().is_err());
        assert!(tampered.signature_algorithm_oid().is_err());
    }

    /// Builds a synthetic `SubjectAltName` extension body (the bytes that
    /// would sit inside the OCTET STRING wrapper of the v3 extension)
    /// containing a single dNSName entry with the supplied raw bytes.
    fn san_with_dns(value: &[u8]) -> alloc::vec::Vec<u8> {
        // GeneralName CHOICE [2] IMPLICIT IA5String  →  context tag 0x82.
        let mut entry = alloc::vec![0x82u8];
        // single-byte length (every test value is short).
        assert!(value.len() < 128, "test helper assumes short value");
        entry.push(u8::try_from(value.len()).unwrap());
        entry.extend_from_slice(value);
        // Wrap in SEQUENCE.
        let mut seq = alloc::vec![0x30u8, u8::try_from(entry.len()).unwrap()];
        seq.extend_from_slice(&entry);
        seq
    }

    #[test]
    fn san_dns_parser_rejects_embedded_nul() {
        let der = san_with_dns(b"victim.example\x00attacker.example");
        assert!(parse_general_names(&der).is_err());
    }

    #[test]
    fn san_dns_parser_rejects_control_characters() {
        for bad in [
            b"victim.example\nattacker.example".as_slice(),
            b"victim.example\rinjection".as_slice(),
            b"victim.example\x01ctrl".as_slice(),
            b"victim.example\x7fdel".as_slice(),
        ] {
            let der = san_with_dns(bad);
            assert!(parse_general_names(&der).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn san_dns_parser_rejects_empty_entry() {
        let der = san_with_dns(b"");
        assert!(parse_general_names(&der).is_err());
    }

    #[test]
    fn san_dns_parser_rejects_ipv4_literal() {
        for bad in [
            b"10.0.0.1".as_slice(),
            b"127.0.0.1".as_slice(),
            b"255.255.255.255".as_slice(),
            b"0.0.0.0".as_slice(),
        ] {
            let der = san_with_dns(bad);
            assert!(parse_general_names(&der).is_err(), "should reject {bad:?}");
        }
    }

    /// Regression: every IPv4 spelling `inet_aton` accepts (short forms, a
    /// bare 32-bit number, hex, octal) is IP-shaped, not only the strict
    /// dotted quad - such a dNSName reached an IP while dodging iPAddress
    /// name constraints. Empty labels are refused too (`victim.com..`
    /// escaped an excluded `victim.com`).
    #[test]
    fn san_dns_parser_rejects_inet_aton_forms_and_empty_labels() {
        for bad in [
            b"10.1".as_slice(),
            b"127.1".as_slice(),
            b"2130706433".as_slice(),
            b"0x7f.1".as_slice(),
            b"0x7f000001".as_slice(),
            b"0X7F000001".as_slice(),
            b"017700000001".as_slice(),
            b"10.0.0.1.".as_slice(),
            b"1.2.3.4.5".as_slice(),
            b"victim.com..".as_slice(),
            b"a..victim.com".as_slice(),
            b".victim.com".as_slice(),
        ] {
            let der = san_with_dns(bad);
            assert!(parse_general_names(&der).is_err(), "should reject {bad:?}");
        }
        assert!(!super::looks_like_ip_literal("1password.com"));
        assert!(!super::looks_like_ip_literal("123.example"));
        assert!(!super::looks_like_ip_literal("example.com."));
        assert!(!super::looks_like_ip_literal("0xg"));
        assert!(!super::has_empty_dns_label("example.com."));
        assert!(super::has_empty_dns_label("example.com.."));
        assert!(super::has_empty_dns_label(""));
    }

    #[test]
    fn san_dns_parser_rejects_ipv6_literal() {
        for bad in [
            b"::1".as_slice(),
            b"2001:db8::1".as_slice(),
            b"::ffff:10.0.0.1".as_slice(),
            b"fe80::1".as_slice(),
        ] {
            let der = san_with_dns(bad);
            assert!(parse_general_names(&der).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn san_dns_parser_accepts_normal_names() {
        for ok in [
            b"example.com".as_slice(),
            b"www.example.com".as_slice(),
            b"*.example.com".as_slice(),
            b"xn--bcher-kva.example.de".as_slice(), // IDN A-label
            // Numeric-looking labels are fine as long as they're not a full
            // IPv4 dotted-quad (e.g. AS-number-style labels).
            b"v6.example.com".as_slice(),
            b"10.example".as_slice(), // last label not numeric → not IP
            b"1password.com".as_slice(),
            b"123.example".as_slice(),
            b"0x7f.example".as_slice(),
            b"a.b.c.d.example.com.".as_slice(), // single trailing dot is fine
        ] {
            let name = GeneralName::Dns(core::str::from_utf8(ok).unwrap().into());
            assert_eq!(parse_general_names(&san_with_dns(ok)), Ok(vec![name]));
        }
    }

    /// Builds a synthetic `SubjectAltName` body containing a single
    /// iPAddress (tag 0x87) entry of the supplied length.
    fn san_with_ip(bytes: &[u8]) -> alloc::vec::Vec<u8> {
        let mut entry = alloc::vec![0x87u8, u8::try_from(bytes.len()).unwrap()];
        entry.extend_from_slice(bytes);
        let mut seq = alloc::vec![0x30u8, u8::try_from(entry.len()).unwrap()];
        seq.extend_from_slice(&entry);
        seq
    }

    #[test]
    fn san_ip_parser_accepts_v4_and_v6() {
        let v4_der = san_with_ip(&[10, 0, 0, 1]);
        let v4 = GeneralName::Ip([10, 0, 0, 1].into());
        assert_eq!(parse_general_names(&v4_der), Ok(vec![v4]));

        let mut v6 = [0u8; 16];
        v6[..2].copy_from_slice(&[0x20, 0x01]); // 2001:db8::1
        v6[2..4].copy_from_slice(&[0x0d, 0xb8]);
        v6[15] = 1;
        let v6_der = san_with_ip(&v6);
        assert_eq!(
            parse_general_names(&v6_der),
            Ok(vec![GeneralName::Ip(v6.into())])
        );
    }

    #[test]
    fn san_ip_parser_rejects_ipv4_mapped_ipv6() {
        // ::ffff:10.0.0.1 - first 10 bytes zero, bytes 10-11 = 0xff 0xff,
        // bytes 12..16 = the IPv4. The host stack treats this as the
        // IPv4 address, but the SAN matcher compares 16 bytes - refuse.
        let mut bytes = [0u8; 16];
        bytes[10] = 0xff;
        bytes[11] = 0xff;
        bytes[12] = 10;
        bytes[13] = 0;
        bytes[14] = 0;
        bytes[15] = 1;
        assert!(parse_general_names(&san_with_ip(&bytes)).is_err());
    }

    #[test]
    fn san_ip_parser_rejects_wrong_length() {
        // 5 bytes is neither IPv4 nor IPv6.
        assert!(parse_general_names(&san_with_ip(&[10, 0, 0, 1, 99])).is_err());
    }

    #[test]
    fn cidr_mask_accepts_canonical_and_rejects_non_contiguous() {
        // Every valid /n prefix length for IPv4 passes.
        for n in 0..=32u32 {
            let mut mask = [0u8; 4];
            let mut bits = n;
            for byte in &mut mask {
                let take = bits.min(8);
                *byte = if take == 0 { 0 } else { 0xffu8 << (8 - take) };
                bits -= take;
            }
            assert!(
                name_constraints::is_contiguous_cidr_mask(&mask),
                "rejected canonical /{n}: {mask:02x?}"
            );
        }
        // Classic non-CIDR shapes are rejected.
        assert!(!name_constraints::is_contiguous_cidr_mask(&[
            0xff, 0x00, 0xff, 0x00
        ]));
        assert!(!name_constraints::is_contiguous_cidr_mask(&[
            0x80, 0x80, 0x00, 0x00
        ]));
        assert!(!name_constraints::is_contiguous_cidr_mask(&[
            0xfe, 0xff, 0xff, 0xff
        ])); // gap in MSB byte
        // A byte that is itself non-contiguous (0x0f, 0xa5, ...) fails.
        assert!(!name_constraints::is_contiguous_cidr_mask(&[
            0xff, 0xff, 0x0f, 0x00
        ]));
    }

    #[test]
    fn name_constraints_rejects_non_contiguous_ip_mask() {
        use straumr_crypto::der::encode_sequence;
        // Forge a permittedSubtrees containing a single GeneralSubtree whose
        // base is iPAddress [7] = addr (4) || mask (4), with the mask set to
        // a non-CIDR shape (0xff00ff00). The parser must reject this rather
        // than store it as a usable subtree.
        let bad = [10u8, 0, 0, 0, 0xff, 0x00, 0xff, 0x00];
        // iPAddress [7] IMPLICIT OCTET STRING - primitive context-specific 7.
        let mut ip_tlv = alloc::vec::Vec::new();
        ip_tlv.push(0x87);
        ip_tlv.push(u8::try_from(bad.len()).unwrap());
        ip_tlv.extend_from_slice(&bad);
        let subtree = encode_sequence(&ip_tlv);
        // permittedSubtrees [0] IMPLICIT SEQUENCE OF GeneralSubtree
        let mut perm = alloc::vec::Vec::new();
        perm.push(0xA0); // context 0, constructed
        perm.push(u8::try_from(subtree.len()).unwrap());
        perm.extend_from_slice(&subtree);
        let body = encode_sequence(&perm);
        assert!(name_constraints::parse_name_constraints(&body).is_err());
    }

    /// Address and mask are of one width. A mask that is one octet longer than an address
    /// would be a good one without that rule, so nothing else refuses it.
    #[test]
    fn an_ip_subtree_has_a_mask_as_wide_as_the_address() {
        let read = |value: &[u8]| {
            let mut out = NameSubtrees::default();
            let body = subtree_of(&straumr_crypto::der::encode_tlv(0x87, value), &[]);
            name_constraints::parse_subtrees(ConstraintList::Permitted, &body, &mut out)
                .map(|()| out.ip)
        };
        let v4 = [192, 0, 2, 0, 0xff, 0xff, 0xff, 0];
        let network = IpSubtree::new([192, 0, 2, 0].into(), 24).unwrap();
        assert_eq!(read(&v4), Ok(vec![network]));
        assert_eq!(
            read(&[&v4[..], &[0]].concat()),
            Err(Error::Malformed(Fault::Constraint(
                ConstraintList::Permitted,
                ConstraintRule::AddressLength
            )))
        );
        assert_eq!(
            read(&v4[..7]),
            Err(Error::Malformed(Fault::Constraint(
                ConstraintList::Permitted,
                ConstraintRule::AddressLength
            )))
        );

        let v6 = [[0x20; 16], [0; 16]].concat();
        let network = IpSubtree::new([0x20; 16].into(), 0).unwrap();
        assert_eq!(read(&v6), Ok(vec![network]));
        assert_eq!(
            read(&[&v6[..], &[0]].concat()),
            Err(Error::Malformed(Fault::Constraint(
                ConstraintList::Permitted,
                ConstraintRule::AddressLength
            )))
        );
        assert_eq!(
            read(&v6[..31]),
            Err(Error::Malformed(Fault::Constraint(
                ConstraintList::Permitted,
                ConstraintRule::AddressLength
            )))
        );
    }

    /// What is wrong with a subtree is told of the list that it is in.
    #[test]
    fn a_broken_subtree_says_in_which_list_it_is() {
        use straumr_crypto::der::{encode_context, encode_tlv};
        let good = subtree_of(&encode_tlv(0x82, b"a.example"), &[]);
        let mapped = core::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets();
        let mapped = [&mapped[..], &[0xff; 16]].concat();
        for (number, list, field) in [
            (0, ConstraintList::Permitted, NameField::PermittedSubtree),
            (1, ConstraintList::Excluded, NameField::ExcludedSubtree),
        ] {
            let read = |subtrees: &[u8]| {
                let value = encode_sequence(&encode_context(number, subtrees));
                name_constraints::parse_name_constraints(&value).err()
            };
            assert_eq!(read(&good), None);
            assert_eq!(read(&[]), Some(list.breaks(ConstraintRule::Empty)));
            let text = ConstraintRule::Text;
            for (base, trailing, rule) in [
                (encode_tlv(0x82, b"a\0"), &[][..], text(TextName::Dns)),
                (encode_tlv(0x81, b"a\n"), &[], text(TextName::Email)),
                (encode_tlv(0x86, b"\xc3\xa9"), &[], text(TextName::Uri)),
                (encode_tlv(0x89, b"x"), &[], ConstraintRule::Form),
                (
                    encode_tlv(0x87, &[10, 0, 0, 0]),
                    &[],
                    ConstraintRule::AddressLength,
                ),
                (
                    encode_tlv(0x87, &[10, 0, 0, 0, 0xff, 0, 0xff, 0]),
                    &[],
                    ConstraintRule::Mask,
                ),
                // A minimum, spelled out, and a maximum.
                (
                    encode_tlv(0x82, b"a"),
                    &[0x80, 1, 0],
                    ConstraintRule::Trailing,
                ),
                (
                    encode_tlv(0x82, b"a"),
                    &[0x81, 1, 5],
                    ConstraintRule::Trailing,
                ),
            ] {
                let bad = subtree_of(&base, trailing);
                for subtrees in [bad.clone(), [good.clone(), bad].concat()] {
                    assert_eq!(read(&subtrees), Some(list.breaks(rule)), "{subtrees:02x?}");
                }
            }
            let name = org_name(tag::UTF8_STRING, "Co\u{0}rp");
            assert_eq!(
                read(&subtree_of(&encode_tlv(0xa4, &name), &[])),
                Some(field.breaks(NameRule::Control))
            );
            // A reader takes it, and nobody here writes it.
            assert_eq!(read(&subtree_of(&encode_tlv(0x87, &mapped), &[])), None);
        }
        assert_eq!(
            IpSubtree::new([10, 0, 0, 0].into(), 33),
            Err(Error::Malformed(Fault::SubtreePrefix))
        );
    }

    /// The readers know the rules of the builders, which write none of these.
    #[test]
    fn a_broken_policy_extension_says_what_is_wrong_with_it() {
        let one = encode_oid(straumr_crypto::oid!(1, 2, 3));
        let any = encode_oid(oid::ANY_POLICY);
        let list = |entries: &[Vec<u8>]| encode_sequence(&entries.concat());
        let nothing = encode_sequence(&[]);
        // A qualifier that nobody here knows, whose value has a tag number of 31.
        let qualified = |value: &[u8]| {
            let qualifier = encode_sequence(&[&one[..], value].concat());
            list(&[one.clone(), encode_sequence(&qualifier)])
        };
        let foreign = qualified(&[0x9f, 0x1f, 1, 0]);
        let twice = Error::Malformed(Fault::DuplicatePolicy);
        for (value, error) in [
            (nothing.clone(), Error::Malformed(Fault::EmptyPolicies)),
            (list(&[encode_sequence(&one), encode_sequence(&one)]), twice),
            (
                list(&[list(&[one.clone(), nothing.clone()])]),
                Error::Malformed(Fault::EmptyQualifiers),
            ),
            // The unknown qualifier hides nothing, in it or behind it.
            (
                list(&[qualified(&[])]),
                Error::Der(straumr_crypto::der::Error::Truncated),
            ),
            (
                list(&[qualified(&[5, 0, 5, 0])]),
                Error::Der(straumr_crypto::der::Error::TrailingData),
            ),
            (list(&[foreign.clone(), encode_sequence(&one)]), twice),
        ] {
            let read = parse_certificate_policies(&value);
            assert_eq!(read.err(), Some(error), "{value:02x?}");
        }
        for (entries, noted) in [
            (
                vec![foreign.clone(), encode_sequence(&any)],
                Processing::Unsupported,
            ),
            (
                vec![encode_sequence(&any), foreign],
                Processing::Unsupported,
            ),
            (
                vec![encode_sequence(&any), encode_sequence(&one)],
                Processing::Understood,
            ),
        ] {
            let (oids, processing) = parse_certificate_policies(&list(&entries)).unwrap();
            assert_eq!((oids.len(), processing), (2, noted));
        }
        let mapped = |from: &Vec<u8>, to: &Vec<u8>| list(&[list(&[from.clone(), to.clone()])]);
        for (value, fault) in [
            (nothing.clone(), Fault::EmptyPolicyMappings),
            (mapped(&any, &one), Fault::MappedFromAnyPolicy),
            (mapped(&one, &any), Fault::MappedToAnyPolicy),
            (mapped(&any, &any), Fault::MappedFromAnyPolicy),
        ] {
            let read = parse_policy_mappings(&value);
            assert_eq!(read.err(), Some(Error::Malformed(fault)), "{value:02x?}");
        }
        assert_eq!(
            parse_policy_constraints(&nothing).err(),
            Some(Error::Malformed(Fault::EmptyPolicyConstraints))
        );
    }

    #[test]
    fn name_constraints_rejects_empty_sequence() {
        use straumr_crypto::der::encode_sequence;
        // RFC 5280 §4.2.1.10: at least one of permittedSubtrees /
        // excludedSubtrees MUST be present. An empty NameConstraints SEQUENCE
        // constrains nothing and must be rejected, not parsed as a vacuous
        // (no-op) constraint.
        let body = encode_sequence(&[]);
        assert_eq!(
            name_constraints::parse_name_constraints(&body),
            Err(Error::Malformed(Fault::EmptyNameConstraints))
        );
        // A NameConstraints with one real subtree still parses.
        let dns = b"example.com";
        let mut dns_tlv = alloc::vec::Vec::new();
        dns_tlv.push(0x82); // dNSName [2] IMPLICIT IA5String
        dns_tlv.push(u8::try_from(dns.len()).unwrap());
        dns_tlv.extend_from_slice(dns);
        let subtree = encode_sequence(&dns_tlv);
        let mut perm = alloc::vec::Vec::new();
        perm.push(0xA0);
        perm.push(u8::try_from(subtree.len()).unwrap());
        perm.extend_from_slice(&subtree);
        let body = encode_sequence(&perm);
        let nc = name_constraints::parse_name_constraints(&body).unwrap();
        assert_eq!(
            nc.permitted.dns,
            alloc::vec![DnsSubtree::Domain("example.com".into())]
        );
    }

    /// Every `SEQUENCE SIZE (1..MAX)` extension body must be rejected when
    /// empty rather than read as "extension present but constrains nothing":
    /// an empty extKeyUsage would otherwise pass the chain validator's
    /// "no EKU ⇒ unconstrained" test, an empty permittedSubtrees would read
    /// as "everything permitted", and an empty subjectAltName /
    /// certificatePolicies is simply malformed (RFC 5280 §4.2.1.4, §4.2.1.6,
    /// §4.2.1.10, §4.2.1.12).
    #[test]
    fn empty_size_constrained_extension_bodies_are_rejected() {
        use straumr_crypto::der::encode_sequence;
        let empty_seq = encode_sequence(&[]);
        let ext = |o: Oid<'_>| Extension {
            oid: o.into(),
            critical: false,
            value: empty_seq.clone(),
        };

        let cert = forge_cert_with_version_and_exts(2, &[ext(oid::EXT_KEY_USAGE)]);
        assert!(matches!(
            cert.extended_key_usages(),
            Err(Error::Malformed(Fault::EmptyExtendedKeyUsage))
        ));

        let cert = forge_cert_with_version_and_exts(2, &[ext(oid::SUBJECT_ALT_NAME)]);
        assert!(matches!(
            cert.subject_alt_names(),
            Err(Error::Malformed(Fault::EmptyAltNames))
        ));
        assert!(matches!(
            cert.subject_alt_ips(),
            Err(Error::Malformed(Fault::EmptyAltNames))
        ));

        let cert = forge_cert_with_version_and_exts(2, &[ext(oid::CERTIFICATE_POLICIES)]);
        assert!(matches!(
            cert.certificate_policies(),
            Err(Error::Malformed(Fault::EmptyPolicies))
        ));

        // permittedSubtrees [0] present but empty.
        let body = encode_sequence(&[0xA0, 0x00]);
        assert!(name_constraints::parse_name_constraints(&body).is_err());
        // excludedSubtrees [1] present but empty, alongside a real permitted
        // entry - the empty list still poisons the whole extension.
        let mut perm = alloc::vec![0xA0u8];
        let subtree = encode_sequence(&[0x82, 0x01, b'a']);
        perm.push(u8::try_from(subtree.len()).unwrap());
        perm.extend_from_slice(&subtree);
        perm.extend_from_slice(&[0xA1, 0x00]);
        assert!(name_constraints::parse_name_constraints(&encode_sequence(&perm)).is_err());
    }

    /// Forges a TBSCertificate with a caller-controlled `version` tag and an
    /// `[3] EXPLICIT extensions` block, signs it with the issuer key, and
    /// returns the resulting [`Certificate`]. Used by the v1/v2-extensions
    /// regression tests below.
    fn forge_cert_with_version_and_exts(version: u8, exts: &[Extension]) -> Certificate {
        forge_cert_with_splices(version, &[], exts, &[])
    }

    // X509-1: RFC 5280 §4.1.2.1 forbids the `[3] extensions` field on v1
    // (version INTEGER 0) and v2 (version INTEGER 1) certificates. Two parsers
    // that disagree on whether to read those extensions for policy can be
    // steered to opposite trust decisions; reject the malformed shape outright.
    #[test]
    fn v1_cert_with_extensions_is_rejected() {
        let ext = extension::basic_constraints(true, None).unwrap();
        let cert = forge_cert_with_version_and_exts(0, &[ext]);
        // Every accessor that goes by an extension must reject.
        assert!(matches!(
            cert.subject_alt_names(),
            Err(Error::Malformed(Fault::ExtensionsVersion))
        ));
        assert!(matches!(
            cert.ca_status(),
            Err(Error::Malformed(Fault::ExtensionsVersion))
        ));
        assert!(matches!(
            cert.extensions(),
            Err(Error::Malformed(Fault::ExtensionsVersion))
        ));
        assert!(matches!(
            cert.check_well_formed(),
            Err(Error::Malformed(Fault::ExtensionsVersion))
        ));
    }

    #[test]
    fn v2_cert_with_extensions_is_rejected() {
        let ext = extension::basic_constraints(false, None).unwrap();
        let cert = forge_cert_with_version_and_exts(1, &[ext]);
        assert!(matches!(
            cert.subject_alt_names(),
            Err(Error::Malformed(Fault::ExtensionsVersion))
        ));
        assert!(matches!(
            cert.ca_status(),
            Err(Error::Malformed(Fault::ExtensionsVersion))
        ));
        assert!(matches!(
            cert.extensions(),
            Err(Error::Malformed(Fault::ExtensionsVersion))
        ));
        assert!(matches!(
            cert.check_well_formed(),
            Err(Error::Malformed(Fault::ExtensionsVersion))
        ));
    }

    #[test]
    fn v3_cert_with_extensions_is_accepted() {
        // Same forge path, but with the version tag set to 2 (v3); this must
        // succeed so the prior two tests are not spuriously passing because
        // of an unrelated parse failure.
        let ext = extension::basic_constraints(true, None).unwrap();
        let cert = forge_cert_with_version_and_exts(2, &[ext]);
        cert.check_well_formed().unwrap();
        let bc = cert.ca_status().unwrap();
        assert_eq!(bc, CaStatus::Ca { path_len: None });
    }

    fn forge_v3_cert_with_splices(before: &[u8], exts: &[Extension], after: &[u8]) -> Certificate {
        forge_cert_with_splices(2, before, exts, after)
    }

    /// Forges a signed certificate whose TBSCertificate carries `before`
    /// spliced in after the SPKI (where the optional unique IDs live), then
    /// the `[3] extensions` block (omitted when `exts` is empty), then
    /// `after`, whether or not a certificate of that version can. `version` is the number on
    /// the wire, and 0 is not written, since it is the default.
    fn forge_cert_with_splices(
        version: u8,
        before: &[u8],
        exts: &[Extension],
        after: &[u8],
    ) -> Certificate {
        use straumr_crypto::der::{
            encode_bit_string, encode_context, encode_integer, encode_sequence,
        };

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("spliced");
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let spki = AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der();
        let mut body = alloc::vec::Vec::new();
        if version != 0 {
            body.extend_from_slice(&encode_context(0, &encode_integer(&[version])));
        }
        body.extend_from_slice(&encode_integer(&1u64.to_be_bytes()));
        body.extend_from_slice(&algid);
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&validity().to_der().unwrap());
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&spki);
        body.extend_from_slice(before);
        if !exts.is_empty() {
            body.extend_from_slice(&extension::encode_extensions_field(exts));
        }
        body.extend_from_slice(after);
        let tbs = encode_sequence(&body);
        let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
        Certificate::owned(der)
    }

    /// Regression: the accessors treated any tag other than `[3]` after
    /// the SPKI as "no extensions" and never checked that TBSCertificate
    /// ended after them. A `[4] NULL` spliced in before `[3]` silently
    /// dropped basicConstraints and the SAN while `check_well_formed`
    /// passed, and junk after `[3]` was accepted. Both must be rejected as
    /// structurally invalid: `Malformed` for an unexpected element where
    /// `[3]` belongs, the DER layer's `TrailingData` for bytes after it.
    #[test]
    fn tbs_certificate_is_parsed_to_the_end() {
        let exts = [
            extension::basic_constraints(true, None).unwrap(),
            extension::subject_alt_name(&[GeneralName::Dns("spliced.example".into())]).unwrap(),
        ];
        // `[4] { NULL }` - a constructed context tag no TBSCertificate
        // field uses - and a bare NULL as trailing junk.
        let stray = [0xA4u8, 0x02, 0x05, 0x00];
        let junk = [0x05u8, 0x00];
        fn structural<T>(r: &Result<T, Error>) -> bool {
            matches!(
                r,
                Err(Error::Malformed(Fault::Extensions(
                    ExtensionsField::Certificate,
                    ExtensionsRule::Unexpected
                )) | Error::Der(straumr_crypto::der::Error::TrailingData))
            )
        }
        let assert_malformed = |cert: &Certificate, what: &str| {
            assert!(
                structural(&Certificate::decode_checked(cert.to_der())),
                "{what}"
            );
            assert!(structural(&cert.ca_status()), "{what}");
            assert!(structural(&cert.subject_alt_names()), "{what}");
            assert!(structural(&cert.critical_extension_oids()), "{what}");
            assert!(structural(&cert.check_well_formed()), "{what}");
        };

        // Baseline: the same forge path without splices parses.
        let ok = forge_v3_cert_with_splices(&[], &exts, &[]);
        ok.check_well_formed().unwrap();
        assert_eq!(ok.ca_status().unwrap(), CaStatus::Ca { path_len: None });
        assert_eq!(ok.subject_alt_names().unwrap(), ["spliced.example"]);
        // Both unique IDs, once each and in order, are still legal in v3.
        let uids = [0x81u8, 0x02, 0x00, 0xAA, 0x82, 0x02, 0x00, 0xBB];
        let with_uids = forge_v3_cert_with_splices(&uids, &exts, &[]);
        assert_eq!(
            with_uids.ca_status().unwrap(),
            CaStatus::Ca { path_len: None }
        );

        assert_malformed(
            &forge_v3_cert_with_splices(&stray, &exts, &[]),
            "[4] before [3]",
        );
        assert_malformed(
            &forge_v3_cert_with_splices(&[], &exts, &junk),
            "junk after [3]",
        );
        assert_malformed(
            &forge_v3_cert_with_splices(&[], &exts, &stray),
            "[4] after [3]",
        );
        // With no extensions at all the trailing element is just as stray.
        assert_malformed(
            &forge_v3_cert_with_splices(&stray, &[], &[]),
            "[4] with no [3]",
        );
        // A repeated or out-of-order unique ID is a stray element too.
        let repeated = [0x81u8, 0x02, 0x00, 0xAA, 0x81, 0x02, 0x00, 0xAA];
        assert_malformed(
            &forge_v3_cert_with_splices(&repeated, &exts, &[]),
            "repeated issuerUniqueID",
        );
        let swapped = [0x82u8, 0x02, 0x00, 0xBB, 0x81, 0x02, 0x00, 0xAA];
        assert_malformed(
            &forge_v3_cert_with_splices(&swapped, &exts, &[]),
            "subjectUniqueID before issuerUniqueID",
        );
        let repeated = [&uids[..], &[0x82, 0x02, 0x00, 0xBB]].concat();
        assert_malformed(
            &forge_v3_cert_with_splices(&repeated, &exts, &[]),
            "repeated subjectUniqueID",
        );
    }

    /// Either unique ID can be there from v2 on, and is a BIT STRING as DER has it.
    #[test]
    fn a_unique_id_is_a_bit_string_of_v2_or_later() {
        for version in 0..=2 {
            let read = |ids: &[u8]| {
                let cert = forge_cert_with_splices(version, ids, &[], &[]);
                let strict = Certificate::decode_checked(cert.to_der()).map(drop);
                assert_eq!(cert.check_well_formed(), strict, "{ids:02x?}");
                assert_eq!(cert.extensions().map(drop), strict, "{ids:02x?}");
                strict
            };
            assert_eq!(read(&[]), Ok(()));
            for (tag, too_old, no_bits) in [
                (
                    0x81,
                    Fault::IssuerUniqueIdVersion,
                    Fault::IssuerUniqueIdBits,
                ),
                (
                    0x82,
                    Fault::SubjectUniqueIdVersion,
                    Fault::SubjectUniqueIdBits,
                ),
            ] {
                // Empty, whole octets, and three bits of an octet that are not used.
                for good in [&[0][..], &[0, 0xaa], &[3, 0xa0]] {
                    let expected = if version == 0 {
                        Err(Error::Malformed(too_old))
                    } else {
                        Ok(())
                    };
                    let id = straumr_crypto::der::encode_tlv(tag, good);
                    assert_eq!(read(&id), expected, "v{} {id:02x?}", version + 1);
                }
                for bad in [&[][..], &[1], &[3, 0xa1], &[8, 0]] {
                    let id = straumr_crypto::der::encode_tlv(tag, bad);
                    assert_eq!(
                        read(&id),
                        Err(Error::Malformed(if version == 0 {
                            too_old
                        } else {
                            no_bits
                        })),
                        "{id:02x?}"
                    );
                }
            }
        }
    }

    // X509-2: RFC 5280 §4.1.2.2 - serial magnitude must fit in 20 octets.
    // Build a TBSCertificate with a 21-octet INTEGER body and confirm
    // `serial_number` rejects it. Negative serials are already rejected at the
    // DER layer by `Reader::read_unsigned_integer_bytes`, but exercise that
    // path here too so the check stays exercised.
    #[test]
    fn serial_with_21_octet_magnitude_is_rejected() {
        use straumr_crypto::der::{
            encode_bit_string, encode_context, encode_integer, encode_sequence,
        };

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("serial-test");
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let spki = AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der();

        // 21 magnitude bytes all = 0x01: high bit clear so no sign-byte pad
        // is added by encode_integer; the INTEGER body itself is 21 bytes.
        let serial_body = [0x01u8; 21];
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&encode_context(0, &encode_integer(&[2])));
        body.extend_from_slice(&encode_integer(&serial_body));
        body.extend_from_slice(&algid);
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&validity().to_der().unwrap());
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&spki);
        body.extend_from_slice(&extension::encode_extensions_field(&[
            extension::basic_constraints(false, None).unwrap(),
        ]));
        let tbs = encode_sequence(&body);
        let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
        let cert = Certificate::owned(der);
        assert!(matches!(
            cert.serial_number(),
            Err(Error::Malformed(Fault::SerialTooLong))
        ));
    }

    #[test]
    fn serial_with_20_octet_magnitude_and_leading_zero_is_accepted() {
        use straumr_crypto::der::{
            encode_bit_string, encode_context, encode_integer, encode_sequence,
        };

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("serial-test");
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let spki = AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der();

        // 20 magnitude bytes with the high bit set on the first; encode_integer
        // will prepend a 0x00 sign byte → 21-byte INTEGER body, of which 20 are
        // magnitude. RFC 5280 permits this.
        let mut serial_body = [0xCCu8; 20];
        serial_body[0] = 0x80;
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&encode_context(0, &encode_integer(&[2])));
        body.extend_from_slice(&encode_integer(&serial_body));
        body.extend_from_slice(&algid);
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&validity().to_der().unwrap());
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&spki);
        body.extend_from_slice(&extension::encode_extensions_field(&[
            extension::basic_constraints(false, None).unwrap(),
        ]));
        let tbs = encode_sequence(&body);
        let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
        let cert = Certificate::owned(der);
        let serial = cert.serial_number().unwrap();
        assert_eq!(serial.magnitude(), serial_body);
    }

    #[test]
    fn negative_serial_is_rejected() {
        use straumr_crypto::der::{
            encode_bit_string, encode_context, encode_sequence, encode_tlv, tag,
        };

        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("neg-serial");
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let spki = AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der();

        // Forge a negative INTEGER serial (high bit set, no leading 0x00).
        // `Reader::read_unsigned_integer_bytes` (called from `serial_number`)
        // must reject this as malformed per X.690.
        let neg = encode_tlv(tag::INTEGER, &[0xFF, 0x42]);
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&encode_context(
            0,
            &straumr_crypto::der::encode_integer(&[2]),
        ));
        body.extend_from_slice(&neg);
        body.extend_from_slice(&algid);
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&validity().to_der().unwrap());
        body.extend_from_slice(&name.to_der());
        body.extend_from_slice(&spki);
        body.extend_from_slice(&extension::encode_extensions_field(&[
            extension::basic_constraints(false, None).unwrap(),
        ]));
        let tbs = encode_sequence(&body);
        let sig = key.sign_pkcs1v15::<Sha256>(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());
        let cert = Certificate::owned(der);
        assert!(cert.serial_number().is_err());
    }

    #[test]
    fn inspection_order_does_not_hide_readable_fields() {
        use straumr_crypto::der::{encode_bit_string, encode_sequence};
        let algorithm = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let der =
            encode_sequence(&[encode_sequence(&[]), algorithm, encode_bit_string(&[1])].concat());
        let broken = Certificate::from_der(der.clone()).unwrap();
        assert!(broken.subject().is_err());
        assert!(broken.check_well_formed().is_err());
        let fresh = Certificate::from_der(der).unwrap();
        assert_eq!(broken, fresh);
        assert_eq!(
            broken.signature_algorithm_oid(),
            Ok(algorithm_oid::SHA256_WITH_RSA)
        );
        assert_eq!(
            fresh.signature_algorithm_oid(),
            broken.signature_algorithm_oid()
        );
        assert_eq!(fresh.subject(), broken.subject());

        let ext = extension::basic_constraints(false, None).unwrap();
        for entries in [vec![ext.clone()], vec![ext.clone(), ext]] {
            let cert = forge_cert_with_version_and_exts(2, &entries);
            let other = Certificate::from_der(cert.to_der().to_vec()).unwrap();
            assert!(cert.inspection.get().is_none());
            let result = cert.extensions();
            assert_eq!(result.is_ok(), entries.len() == 1);
            let cloned = cert.clone();
            assert!(core::ptr::eq(
                cert.inspection().unwrap(),
                cloned.inspection().unwrap()
            ));
            assert_eq!(other.subject().unwrap(), cloned.subject().unwrap());
            assert_eq!(
                other.serial_number().unwrap(),
                cert.serial_number().unwrap()
            );
            assert_eq!(other.spki_der().unwrap(), cert.spki_der().unwrap());
            assert_eq!(other.check_well_formed(), cert.check_well_formed());
            assert_eq!(other.extensions(), result);
            assert_eq!(cloned.extensions(), result);
            assert_eq!(other, cert);
        }
    }

    /// Whatever was looked at before, and in whichever order, a certificate is refused for its
    /// first fault by the order of the strict reader. An inspection goes as far as what it
    /// needs is sound, and that it got somewhere says nothing for the certificate.
    #[test]
    fn inspection_does_not_change_what_is_refused_first() {
        use crate::x509::fault::PssField;
        use straumr_crypto::der::{encode_context, encode_integer, encode_null, encode_string};
        use straumr_crypto::keys::PssRule;
        // What this crate does not read.
        let unsupported = [Error::UnsupportedName; 2];
        first_refusals(
            &encode_null(),
            unsupported,
            &[],
            Error::UnsupportedAlgorithm,
        );
        // What breaks a rule. A rule names the field that broke it, also to whoever asked for
        // another field.
        let digest = algorithm_identifier(algorithm_oid::ID_SHA256, true);
        let mask = [encode_oid(algorithm_oid::ID_MGF1), digest.clone()].concat();
        let default_salt = [
            encode_context(0, &digest),
            encode_context(1, &encode_sequence(&mask)),
            encode_context(2, &encode_integer(&[20])),
        ];
        first_refusals(
            &encode_string(tag::UTF8_STRING, "\n"),
            [NameField::Issuer, NameField::Subject].map(|field| field.breaks(NameRule::Control)),
            &encode_sequence(&default_salt.concat()),
            PssField::Signature.breaks(PssRule::ExplicitDefaultSaltLength),
        );
    }

    /// [`inspection_does_not_change_what_is_refused_first`] for one value that spoils a name, the
    /// issuer and the subject in turn, and one that spoils the parameters of the algorithm.
    fn first_refusals(
        spoilt: &[u8],
        [issuer, subject]: [Error; 2],
        spoilt_parameters: &[u8],
        parameters: Error,
    ) {
        use crate::tls::{RootCertStore, StoreError};
        use straumr_crypto::der::{Error as DerError, encode_string, encode_tlv};
        use straumr_crypto::mldsa;

        const SERIAL: usize = 0;
        const MISMATCH: usize = 1;
        const ISSUER: usize = 2;
        const DATE: usize = 3;
        const SUBJECT: usize = 4;
        const PARAMETERS: usize = 5;
        const KEY: usize = 6;
        // In the order in which they are found. No two neighbours have the same error.
        let faults = [
            Error::Der(DerError::Malformed),
            Error::Malformed(Fault::SignatureAlgorithms),
            issuer,
            Error::Malformed(Fault::Time(TimeField::NotAfter, TimeRule::Month)),
            subject,
            parameters,
            Error::MlDsa(mldsa::Error::InvalidKey),
        ];

        let key = rsa_test_key_a();
        let build = |has: &dyn Fn(usize) -> bool| {
            let name = DistinguishedName::common_name("faults").to_der();
            let foreign = [&encode_oid(straumr_crypto::oid!(1, 2, 3, 6))[..], spoilt];
            let foreign = encode_tlv(tag::SET, &encode_sequence(&foreign.concat()));
            let foreign = encode_sequence(&foreign);
            let name = |bad| if bad { foreign.clone() } else { name.clone() };
            let dates = if has(DATE) {
                let first = encode_string(tag::UTC_TIME, "240101000000Z");
                let last = encode_string(tag::UTC_TIME, "341301000000Z");
                encode_sequence(&[first, last].concat())
            } else {
                validity().to_der().unwrap()
            };
            let algorithm = if has(PARAMETERS) {
                let id = encode_oid(algorithm_oid::ID_RSASSA_PSS);
                encode_sequence(&[&id[..], spoilt_parameters].concat())
            } else {
                algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true)
            };
            let inner = if has(MISMATCH) {
                algorithm_identifier(algorithm_oid::SHA384_WITH_RSA, true)
            } else {
                algorithm.clone()
            };
            let spki = if has(KEY) {
                let id = algorithm_identifier(mldsa::ParameterSet::MlDsa44.oid(), false);
                encode_sequence(&[id, encode_bit_string(&[1])].concat())
            } else {
                AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der()
            };
            let tbs = [
                encode_tlv(tag::INTEGER, if has(SERIAL) { &[0x80] } else { &[1] }),
                inner,
                name(has(ISSUER)),
                dates,
                name(has(SUBJECT)),
                spki,
            ];
            let tbs = encode_sequence(&tbs.concat());
            let signature = encode_bit_string(&key.sign_pkcs1v15::<Sha256>(&tbs).unwrap());
            encode_sequence(&[tbs, algorithm, signature].concat())
        };

        type Look = fn(&Certificate) -> Result<(), Error>;
        const LOOKS: [Look; 7] = [
            |cert| cert.serial_number().map(drop),
            |cert| cert.issuer().map(drop),
            |cert| cert.validity().map(drop),
            |cert| cert.subject().map(drop),
            |cert| cert.spki_der().map(drop),
            |cert| cert.signature_algorithm().map(drop),
            |cert| cert.signature_algorithm_oid().map(drop),
        ];
        // What each fault hides, by the place in `LOOKS`.
        let hidden: [&[usize]; 7] = [&[0], &[], &[1, 2, 3, 4], &[2, 3, 4], &[3, 4], &[5], &[]];

        let judge = |present: &[usize]| {
            let der = build(&|fault| present.contains(&fault));
            let first = present.iter().min().copied();
            let refusal = first.map(|fault| faults[fault]);
            // Structure alone has nothing to say of the last two.
            let framing = refusal.filter(|_| first < Some(PARAMETERS));
            let cert = || Certificate::from_der(der.clone()).unwrap();
            let (forwards, backwards, untouched) = (cert(), cert(), cert());
            let there = LOOKS.map(|look| look(&forwards));
            let mut back = LOOKS;
            back.reverse();
            let mut back = back.map(|look| look(&backwards));
            back.reverse();
            assert_eq!(there, back, "{present:?}");
            for (at, found) in there.into_iter().enumerate() {
                let hides = |&&fault: &&usize| hidden[fault].contains(&at);
                let reason = present.iter().filter(hides).min();
                assert_eq!(found.err(), reason.map(|&fault| faults[fault]), "{at}");
            }
            for cert in [&forwards, &backwards, &untouched] {
                assert_eq!(cert.check_well_formed().err(), framing, "{present:?}");
                let strict = Certificate::parse_der(cert.to_der()).err();
                assert_eq!(strict, refusal, "{present:?}");
                let mut roots = RootCertStore::new();
                let trusted = roots.add_der(cert.to_der().to_vec()).err();
                assert_eq!(trusted, refusal.map(StoreError::Certificate));
                assert_eq!(roots.is_empty(), refusal.is_some());
            }
        };
        judge(&[]);
        for fault in SERIAL..=KEY {
            judge(&[fault]);
            for later in fault + 1..=KEY {
                judge(&[fault, later]);
            }
        }

        // A signature is checked over a certificate that no strict reader takes. What says
        // under which algorithm it is counts first, then the policy, then the signature.
        let own = AnyPublicKey::Rsa(key.public_key().clone());
        let other = AnyPublicKey::Rsa(rsa_test_key_b().public_key().clone());
        let modern = crate::signature_registry::SignaturePolicy::modern();
        let nothing = crate::signature_registry::SignaturePolicy::empty();
        let verify = |present: &[usize], by: &AnyPublicKey, policy| {
            let cert = Certificate::from_der(build(&|fault| present.contains(&fault))).unwrap();
            let inspected = cert.serial_number();
            assert_eq!(inspected.is_err(), present.contains(&SERIAL));
            cert.verify_signature_with_policy(by, policy)
        };
        for fault in [SERIAL, ISSUER, DATE, SUBJECT, KEY] {
            assert_eq!(verify(&[fault], &own, &modern), Ok(()));
        }
        for policy in [&modern, &nothing] {
            let both = [MISMATCH, PARAMETERS];
            assert_eq!(
                verify(&both, &other, policy),
                Err(Error::Malformed(Fault::SignatureAlgorithms))
            );
            assert_eq!(verify(&[PARAMETERS], &other, policy), Err(parameters));
        }
        let refused = Err(Error::DisallowedAlgorithm);
        assert_eq!(verify(&[], &other, &nothing), refused);
        assert!(matches!(verify(&[], &other, &modern), Err(Error::Rsa(_))));
    }

    /// Both dates are read before it is asked whether there is an issuer, and only then in which
    /// order they are.
    #[test]
    fn an_empty_issuer_comes_between_the_dates_and_their_order() {
        use straumr_crypto::der::{encode_context, encode_integer, encode_string};
        let algorithm = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let read = |issuer: &DistinguishedName, dates: [&str; 2]| {
            let dates = dates.map(|date| encode_string(tag::UTC_TIME, date));
            let tbs = [
                encode_context(0, &encode_integer(&[2])),
                encode_integer(&[1]),
                algorithm.clone(),
                issuer.to_der(),
                encode_sequence(&dates.concat()),
                DistinguishedName::common_name("leaf").to_der(),
                AnyPublicKey::Rsa(rsa_test_key_a().public_key().clone()).to_spki_der(),
            ];
            let signature = encode_bit_string(&[1]);
            let der = [encode_sequence(&tbs.concat()), algorithm.clone(), signature].concat();
            let cert = Certificate::from_der(encode_sequence(&der)).unwrap();
            let strict = Certificate::parse_der(cert.to_der()).err();
            assert_eq!(cert.check_well_formed().err(), strict);
            strict
        };
        let (first, last) = ("240101000000Z", "340101000000Z");
        let impossible = "241301000000Z";
        let month = |field: TimeField| Some(field.breaks(TimeRule::Month));
        let nobody = Some(NameField::Issuer.breaks(NameRule::Empty));
        let order = Some(Error::Malformed(Fault::ValidityOrder));
        let (empty, named) = (
            DistinguishedName::new(),
            DistinguishedName::common_name("ca"),
        );
        for (dates, with_none, with_one) in [
            ([first, last], nobody, None),
            ([last, first], nobody, order),
            (
                [impossible, impossible],
                month(TimeField::NotBefore),
                month(TimeField::NotBefore),
            ),
            (
                [last, impossible],
                month(TimeField::NotAfter),
                month(TimeField::NotAfter),
            ),
        ] {
            assert_eq!(read(&empty, dates), with_none, "{dates:?}");
            assert_eq!(read(&named, dates), with_one, "{dates:?}");
        }
    }

    // X509-3: RFC 5280 §4.2 - at most one occurrence of any extension OID.
    // Forge a TBSCertificate carrying two basicConstraints extensions and
    // confirm every extension-walking accessor returns `Error::Malformed`.
    #[test]
    fn duplicate_extension_oid_is_rejected() {
        let dup_a = extension::basic_constraints(true, Some(0)).unwrap();
        let dup_b = extension::basic_constraints(false, None).unwrap();
        // Version 2 (=v3) so the version check is satisfied and the duplicate
        // detection (not the version gate) is what fires.
        let cert = forge_cert_with_version_and_exts(2, &[dup_a, dup_b]);
        assert!(matches!(
            cert.ca_status(),
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Certificate,
                ExtensionsRule::Duplicate
            )))
        ));
        assert!(matches!(
            cert.subject_alt_names(),
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Certificate,
                ExtensionsRule::Duplicate
            )))
        ));
        assert!(matches!(
            cert.extensions(),
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Certificate,
                ExtensionsRule::Duplicate
            )))
        ));
        assert!(matches!(
            cert.check_well_formed(),
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Certificate,
                ExtensionsRule::Duplicate
            )))
        ));
    }

    #[test]
    fn distinct_extensions_are_accepted() {
        use crate::x509::extension::KeyUsageBits;
        let exts = [
            extension::basic_constraints(true, Some(0)).unwrap(),
            extension::key_usage(KeyUsageBits::KEY_CERT_SIGN).unwrap(),
        ];
        let cert = forge_cert_with_version_and_exts(2, &exts);
        cert.check_well_formed().unwrap();
        assert_eq!(cert.extensions().unwrap().len(), 2);
    }

    /// No arc is too large to be read, passed over, or refused by name.
    #[test]
    fn an_identifier_of_any_size_is_like_any_other() {
        use crate::x509::cert::CaRole;
        use crate::x509::{CertSigner, DistinguishedName, KeyPurpose, Time, UnsupportedExtension};
        let key = crate::test_util::rsa_test_key_a();
        let validity = super::Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let ids = oid::of_any_size();
        for id in &ids {
            let certificate = |critical| {
                let odd = Extension {
                    oid: id.clone(),
                    critical,
                    value: alloc::vec![0x05, 0x00],
                };
                let usage = extension::extended_key_usage(&[id.as_oid()]).unwrap();
                Certificate::self_signed_with_extensions(
                    &CertSigner::Rsa(&key),
                    &DistinguishedName::common_name("x"),
                    &validity,
                    1,
                    &[usage, odd],
                )
                .unwrap()
            };
            let cert = certificate(false);
            assert_eq!(cert.extensions().unwrap()[1].oid, *id);
            let usages = cert.extended_key_usages().unwrap();
            for other in &ids {
                assert_eq!(
                    usages.contains(&KeyPurpose::from(other.clone())),
                    other == id
                );
            }
            for (critical, expected) in [(false, None), (true, Some(id))] {
                let cert = certificate(critical);
                let checked = Certificate::decode_checked(cert.to_der()).unwrap();
                let refusal = CaRole::Leaf
                    .check_critical_extensions(&checked.fields)
                    .err();
                assert_eq!(
                    refusal.as_ref().map(UnsupportedExtension::oid),
                    expected.map(OidBuf::as_oid)
                );
            }
        }
        let exts = ids.map(|oid| Extension {
            oid,
            critical: false,
            value: alloc::vec![0x05, 0x00],
        });
        let cert = forge_cert_with_version_and_exts(2, &exts);
        assert_eq!(cert.extensions().unwrap(), exts);
        for ext in exts {
            let twice = forge_cert_with_version_and_exts(2, &[ext.clone(), ext]);
            assert_eq!(
                twice.check_well_formed(),
                Err(Error::Malformed(Fault::Extensions(
                    ExtensionsField::Certificate,
                    ExtensionsRule::Duplicate
                )))
            );
        }
    }

    /// One distinct, non-critical private-arc extension per index, so a
    /// forged certificate can carry an arbitrary number of entries without
    /// tripping the duplicate-OID guard.
    fn distinct_private_extensions(n: usize) -> Vec<Extension> {
        (0..n)
            .map(|i| Extension {
                oid: OidBuf::from_arcs(&[1, 3, 6, 1, 4, 1, 99_999, i as u128]).unwrap(),
                critical: false,
                value: alloc::vec![0x05, 0x00], // NULL
            })
            .collect()
    }

    /// The per-certificate extension count is bounded: the duplicate-OID scan
    /// is quadratic and re-run by every accessor, so a peer must not be able
    /// to pack thousands of distinct extensions into one cert and turn chain
    /// validation into a CPU sink. Exactly the cap parses; one more is
    /// over the limit from every accessor, not only from `extensions()`.
    #[test]
    fn extension_count_is_capped() {
        use extension::MAX_EXTENSIONS;
        const TOO_MANY: Error = Error::LimitExceeded(ParseLimit::Extensions);
        let at_cap =
            forge_cert_with_version_and_exts(2, &distinct_private_extensions(MAX_EXTENSIONS));
        assert_eq!(at_cap.extensions().unwrap().len(), MAX_EXTENSIONS);
        at_cap.check_well_formed().unwrap();

        let over =
            forge_cert_with_version_and_exts(2, &distinct_private_extensions(MAX_EXTENSIONS + 1));
        assert_eq!(over.extensions().err(), Some(TOO_MANY));
        assert_eq!(over.subject_alt_names().err(), Some(TOO_MANY));
        assert_eq!(over.ca_status().err(), Some(TOO_MANY));
        assert_eq!(over.check_well_formed().err(), Some(TOO_MANY));
    }

    /// Wraps a dNSName byte string into a single `GeneralSubtree` SEQUENCE
    /// (`base` = dNSName `[2]`, tag 0x82), the unit `parse_subtrees` consumes.
    fn dns_subtree(name: &[u8]) -> alloc::vec::Vec<u8> {
        let mut base = alloc::vec![0x82u8, u8::try_from(name.len()).unwrap()];
        base.extend_from_slice(name);
        let mut seq = alloc::vec![0x30u8, u8::try_from(base.len()).unwrap()];
        seq.extend_from_slice(&base);
        seq
    }

    #[test]
    fn name_constraint_dns_subtree_rejects_control_chars() {
        // A nameConstraints dNSName subtree carrying an embedded NUL (or other
        // control char) must be rejected, mirroring the SAN dNSName parser.
        for bad in [b"evil\x00.example".as_slice(), b"evil\n.example".as_slice()] {
            let body = dns_subtree(bad);
            let mut out = NameSubtrees::default();
            assert!(
                name_constraints::parse_subtrees(ConstraintList::Permitted, &body, &mut out)
                    .is_err(),
                "should reject {bad:?}"
            );
        }
        // ...but an EMPTY dNSName is legal (RFC 5280 §4.2.1.10: it is a
        // left-extension of every name, so it matches all DNS names - the
        // CA/Browser Forum technically-constrained sub-CA form). It must parse
        // and be carried through to the matcher, not rejected as Malformed.
        let body = dns_subtree(b"");
        let mut out = NameSubtrees::default();
        name_constraints::parse_subtrees(ConstraintList::Permitted, &body, &mut out).unwrap();
        assert_eq!(out.dns, alloc::vec![DnsSubtree::Any]);
        assert_eq!(out.unsupported_forms, GeneralNameForms::default());
    }

    #[test]
    fn name_constraint_dns_subtree_accepts_normal_name() {
        let body = dns_subtree(b".example.com");
        let mut out = NameSubtrees::default();
        name_constraints::parse_subtrees(ConstraintList::Permitted, &body, &mut out).unwrap();
        assert_eq!(
            out.dns,
            alloc::vec![DnsSubtree::Subdomains(".example.com".into())]
        );
    }

    /// Wraps one raw `GeneralName` TLV into a `GeneralSubtree` SEQUENCE,
    /// optionally followed by raw trailing bytes (`minimum` / `maximum`).
    fn subtree_of(base: &[u8], trailing: &[u8]) -> alloc::vec::Vec<u8> {
        use straumr_crypto::der::encode_sequence;
        encode_sequence(&[base, trailing].concat())
    }

    /// A raw DER `Name` with a single `O=` attribute of the given string tag.
    fn org_name(tag_byte: u8, value: &str) -> alloc::vec::Vec<u8> {
        use straumr_crypto::der::{encode_sequence, encode_string, encode_tlv, tag};
        let atv = encode_sequence(
            &[
                encode_oid(oid::ORGANIZATION),
                encode_string(tag_byte, value),
            ]
            .concat(),
        );
        encode_sequence(&encode_tlv(tag::SET, &atv))
    }

    /// Every evaluable form lands in its own list, verbatim; the forms the
    /// crate cannot evaluate are recorded as a bitmask over the CHOICE index.
    #[test]
    fn name_constraint_subtrees_split_by_form() {
        use straumr_crypto::der::{encode_context, encode_sequence, encode_tlv, tag};
        let name = org_name(tag::UTF8_STRING, "Corp");
        let other_name = encode_context(
            0,
            &[
                encode_oid(straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 311, 20, 2, 3)),
                encode_context(0, &encode_tlv(tag::UTF8_STRING, b"u@corp")),
            ]
            .concat(),
        );
        let body = [
            subtree_of(&encode_tlv(0x81, b".Example.COM"), &[]),
            subtree_of(&encode_tlv(0x82, b"example.com"), &[]),
            subtree_of(&encode_tlv(0xA4, &name), &[]),
            subtree_of(&encode_tlv(0x86, b"host.example"), &[]),
            subtree_of(&encode_tlv(0x87, &[10, 0, 0, 0, 255, 0, 0, 0]), &[]),
            subtree_of(&other_name, &[]),
            subtree_of(&encode_tlv(0x88, &[0x2b, 0x06, 0x01]), &[]),
            subtree_of(&encode_context(3, &encode_sequence(&[])), &[]),
            subtree_of(&encode_context(5, &encode_sequence(&[])), &[]),
        ]
        .concat();
        let mut out = NameSubtrees::default();
        name_constraints::parse_subtrees(ConstraintList::Permitted, &body, &mut out).unwrap();
        assert_eq!(
            out.email,
            alloc::vec![EmailSubtree::Host(HostSubtree::Subdomains(
                ".Example.COM".into()
            ))]
        );
        assert_eq!(
            out.dns,
            alloc::vec![DnsSubtree::Domain("example.com".into())]
        );
        assert_eq!(out.directory, [Name::from_der(&name).unwrap()]);
        assert_eq!(
            out.uri,
            alloc::vec![HostSubtree::Exact("host.example".into())]
        );
        assert_eq!(
            out.ip,
            alloc::vec![IpSubtree::new([10, 0, 0, 0].into(), 8).unwrap()]
        );
        assert_eq!(
            out.unsupported_forms,
            [Form::Other, Form::X400, Form::EdiParty, Form::RegisteredId]
                .into_iter()
                .collect()
        );
        // Through the extension body, into the two lists.
        let nc_body = encode_sequence(
            &[
                encode_context(0, &subtree_of(&encode_tlv(0x81, b"corp.example"), &[])),
                encode_context(1, &subtree_of(&other_name, &[])),
            ]
            .concat(),
        );
        let nc = name_constraints::parse_name_constraints(&nc_body).unwrap();
        assert_eq!(
            nc.permitted.email,
            alloc::vec![EmailSubtree::Host(HostSubtree::Exact(
                "corp.example".into()
            ))]
        );
        assert_eq!(nc.permitted.unsupported_forms, GeneralNameForms::default());
        assert_eq!(
            nc.excluded.unsupported_forms,
            [Form::Other].into_iter().collect()
        );
        assert_eq!(nc.unsupported_forms(), [Form::Other].into_iter().collect());
        // An empty directoryName (a prefix of every name) is legal.
        let mut out = NameSubtrees::default();
        name_constraints::parse_subtrees(
            ConstraintList::Permitted,
            &subtree_of(&encode_tlv(0xA4, &encode_sequence(&[])), &[]),
            &mut out,
        )
        .unwrap();
        assert!(matches!(&out.directory[..], [name] if name.is_empty()));
    }

    /// RFC 5280 §4.2.1.10: `minimum` MUST be 0 and `maximum` MUST be absent.
    #[test]
    fn name_constraint_subtree_rejects_minimum_and_maximum() {
        use straumr_crypto::der::encode_tlv;
        let base = encode_tlv(0x82, b"example.com");
        // minimum [0] = 1
        assert!(
            name_constraints::parse_subtrees(
                ConstraintList::Permitted,
                &subtree_of(&base, &[0x80, 0x01, 0x01]),
                &mut NameSubtrees::default()
            )
            .is_err()
        );
        // minimum [0] = 0, explicitly encoded (non-DER for a DEFAULT value)
        assert!(
            name_constraints::parse_subtrees(
                ConstraintList::Permitted,
                &subtree_of(&base, &[0x80, 0x01, 0x00]),
                &mut NameSubtrees::default()
            )
            .is_err()
        );
        // maximum [1] = 5
        assert!(
            name_constraints::parse_subtrees(
                ConstraintList::Permitted,
                &subtree_of(&base, &[0x81, 0x01, 0x05]),
                &mut NameSubtrees::default()
            )
            .is_err()
        );
        // Sanity: without either the same subtree parses.
        name_constraints::parse_subtrees(
            ConstraintList::Permitted,
            &subtree_of(&base, &[]),
            &mut NameSubtrees::default(),
        )
        .unwrap();
    }

    /// A directoryName subtree must wrap exactly one well-formed `Name`.
    #[test]
    fn name_constraint_subtree_rejects_malformed_directory_name() {
        use straumr_crypto::der::{encode_sequence, encode_tlv, tag};
        let bad = [
            // Not a SEQUENCE at all.
            encode_tlv(0x04, b"x"),
            // Two Names.
            [
                org_name(tag::UTF8_STRING, "a"),
                org_name(tag::UTF8_STRING, "b"),
            ]
            .concat(),
            // An RDN that is not a SET.
            encode_sequence(&encode_sequence(&[])),
            // An empty SET (SIZE (1..MAX)).
            encode_sequence(&encode_tlv(tag::SET, &[])),
            // A value with an unsupported string tag (BOOLEAN).
            encode_sequence(&encode_tlv(
                tag::SET,
                &encode_sequence(
                    &[encode_oid(oid::ORGANIZATION), encode_tlv(0x01, &[0xff])].concat(),
                ),
            )),
            // A control character in the value.
            org_name(tag::UTF8_STRING, "Co\u{0}rp"),
            // Truncated.
            org_name(tag::UTF8_STRING, "Corp")[..5].to_vec(),
            // Nothing inside the [4].
            alloc::vec![],
        ];
        for name in bad {
            let body = subtree_of(&encode_tlv(0xA4, &name), &[]);
            assert!(
                name_constraints::parse_subtrees(
                    ConstraintList::Permitted,
                    &body,
                    &mut NameSubtrees::default()
                )
                .is_err(),
                "should reject {name:02x?}"
            );
        }
        // A primitive [4] is not how an EXPLICIT Name is encoded.
        let body = subtree_of(&encode_tlv(0x84, &org_name(tag::UTF8_STRING, "Corp")), &[]);
        assert!(
            name_constraints::parse_subtrees(
                ConstraintList::Permitted,
                &body,
                &mut NameSubtrees::default()
            )
            .is_err()
        );
    }

    /// rfc822Name / URI subtrees follow the dNSName byte rules; a tag that
    /// is not a GeneralName alternative is malformed rather than "unsupported".
    #[test]
    fn name_constraint_subtree_rejects_bad_ia5_and_unknown_tags() {
        use straumr_crypto::der::encode_tlv;
        for t in [0x81u8, 0x86] {
            for bad in [
                b"a\x00@x".as_slice(),
                b"a\n".as_slice(),
                b"\xc3\xa9".as_slice(),
            ] {
                let body = subtree_of(&encode_tlv(t, bad), &[]);
                assert!(
                    name_constraints::parse_subtrees(
                        ConstraintList::Permitted,
                        &body,
                        &mut NameSubtrees::default()
                    )
                    .is_err(),
                    "tag {t:02x} should reject {bad:?}"
                );
            }
        }
        for t in [0x89u8, 0x80, 0xA1, 0xA2, 0xA6, 0xA7, 0xA8] {
            let body = subtree_of(&encode_tlv(t, b"x"), &[]);
            assert!(
                name_constraints::parse_subtrees(
                    ConstraintList::Permitted,
                    &body,
                    &mut NameSubtrees::default()
                )
                .is_err(),
                "tag {t:02x} should be malformed"
            );
        }
    }

    /// The SAN accessors for the rfc822Name / URI / directoryName forms and
    /// the presence bitmask.
    #[test]
    fn subject_alt_name_accessors_by_form() {
        use straumr_crypto::der::{encode_sequence, encode_tlv, tag};
        let dn = DistinguishedName::common_name("alias").with_organization("Corp");
        let cert = forge_cert_with_version_and_exts(
            2,
            &[extension::subject_alt_name(&[
                GeneralName::Dns("host.example".into()),
                GeneralName::Email("a@example.com".into()),
                GeneralName::Uri("https://example.com/".into()),
                GeneralName::DirectoryName(dn.to_name().unwrap()),
                GeneralName::Ip([10, 0, 0, 1].into()),
            ])
            .unwrap()],
        );
        assert_eq!(
            cert.subject_alt_names().unwrap(),
            vec![String::from("host.example")]
        );
        assert_eq!(
            cert.subject_alt_emails().unwrap(),
            vec![String::from("a@example.com")]
        );
        assert_eq!(
            cert.subject_alt_uris().unwrap(),
            vec![String::from("https://example.com/")]
        );
        assert_eq!(
            cert.subject_alt_directory_names().unwrap(),
            vec![dn.to_name().unwrap()]
        );
        assert_eq!(
            cert.subject_alt_name_forms().unwrap(),
            [Form::Email, Form::Dns, Form::Directory, Form::Uri, Form::Ip]
                .into_iter()
                .collect()
        );
        let san = Certificate::decode_checked(cert.to_der())
            .unwrap()
            .fields
            .san;
        assert_eq!(san.count, 5);
        assert_eq!(san.forms, cert.subject_alt_name_forms().unwrap());
        assert_eq!(san.dns, cert.subject_alt_names().unwrap());
        assert_eq!(san.ips, cert.subject_alt_ips().unwrap());
        assert_eq!(san.emails, cert.subject_alt_emails().unwrap());
        assert_eq!(san.uris, cert.subject_alt_uris().unwrap());
        let directory = cert.subject_alt_directory_names().unwrap();
        assert!(
            san.directory
                .iter()
                .copied()
                .eq(directory.iter().map(Name::to_der))
        );
        // No SAN at all: empty everything, zero mask.
        let bare = forge_cert_with_version_and_exts(
            2,
            &[extension::basic_constraints(false, None).unwrap()],
        );
        assert!(bare.subject_alt_emails().unwrap().is_empty());
        assert!(bare.subject_alt_uris().unwrap().is_empty());
        assert!(bare.subject_alt_directory_names().unwrap().is_empty());
        assert_eq!(
            bare.subject_alt_name_forms().unwrap(),
            GeneralNameForms::default()
        );
        // Malformed entries of each form make the accessor fail.
        let raw_san = |entries: &[alloc::vec::Vec<u8>]| Extension {
            oid: oid::SUBJECT_ALT_NAME.into(),
            critical: false,
            value: encode_sequence(&entries.concat()),
        };
        let cert = forge_cert_with_version_and_exts(
            2,
            &[raw_san(&[encode_tlv(0xA4, &encode_sequence(&[]))])],
        );
        let directory = cert.subject_alt_directory_names();
        assert_eq!(
            directory,
            Err(Error::Malformed(Fault::Name(
                NameField::AltName,
                NameRule::Empty
            )))
        );
        let cert = forge_cert_with_version_and_exts(2, &[raw_san(&[encode_tlv(0x81, b"")])]);
        assert!(matches!(
            cert.subject_alt_emails(),
            Err(Error::Malformed(Fault::AltNameBlank(TextName::Email)))
        ));
        assert!(matches!(
            Certificate::decode_checked(cert.to_der()),
            Err(Error::Malformed(Fault::AltNameBlank(TextName::Email)))
        ));
        let cert = forge_cert_with_version_and_exts(2, &[raw_san(&[encode_tlv(0x86, b"a\x00")])]);
        assert!(matches!(
            cert.subject_alt_uris(),
            Err(Error::Malformed(Fault::AltNameText(TextName::Uri)))
        ));
        let cert = forge_cert_with_version_and_exts(
            2,
            &[raw_san(&[encode_tlv(0xA4, &encode_tlv(tag::SET, &[]))])],
        );
        assert!(cert.subject_alt_directory_names().is_err());
        // ...while the other accessors on the same certificate are unaffected
        // by an entry of a different form.
        let cert = forge_cert_with_version_and_exts(2, &[raw_san(&[encode_tlv(0x81, b"")])]);
        assert!(cert.subject_alt_names().unwrap().is_empty());
        assert_eq!(
            cert.subject_alt_name_forms().unwrap(),
            [Form::Email].into_iter().collect()
        );
    }

    /// `cA BOOLEAN DEFAULT FALSE` - DER forbids encoding the default,
    /// so an explicit `01 01 00` is rejected rather than read as `false`.
    #[test]
    fn ca_status_role_permissions() {
        use CaRole::*;
        use CaStatus::*;

        let missing = KeyUsage::Absent;
        let signing = KeyUsage::Present(KeyUsageBits::KEY_CERT_SIGN);
        let digital = KeyUsage::Present(KeyUsageBits::DIGITAL_SIGNATURE);

        assert!(LegacyUnstated.permits(missing, Anchor));
        assert!(!LegacyUnstated.permits(missing, Intermediate));
        assert!(!LegacyUnstated.permits(digital, Anchor));
        assert!(!EndEntity.permits(signing, Anchor));
        assert!(!EndEntity.permits(signing, Leaf));
        assert!(!EndEntity.permits(signing, OcspResponder));
        assert!(EndEntity.permits(missing, OcspResponder));
        let ca = Ca { path_len: Some(0) };
        assert!(ca.permits(missing, Intermediate));
        assert!(!ca.permits(digital, Intermediate));
        assert!(!ca.permits(digital, OcspResponder));
    }

    #[test]
    fn basic_constraints_rejects_explicit_default_false() {
        use crate::x509::extension::Extension;
        use straumr_crypto::der::{encode_boolean, encode_sequence};
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"bc-false", b"n");
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("bc-false");
        let ext = Extension {
            oid: oid::BASIC_CONSTRAINTS.into(),
            critical: true,
            value: encode_sequence(&encode_boolean(false)),
        };
        let cert = Certificate::self_signed_with_extensions(&signer, &name, &validity(), 1, &[ext])
            .unwrap();
        assert!(matches!(
            cert.ca_status(),
            Err(Error::Malformed(Fault::CaFalse))
        ));
        // The canonical empty SEQUENCE still reads as CA:FALSE.
        let cert = Certificate::self_signed_with_extensions(
            &signer,
            &name,
            &validity(),
            1,
            &[extension::basic_constraints(false, None).unwrap()],
        )
        .unwrap();
        assert_eq!(cert.ca_status().unwrap(), CaStatus::EndEntity);
    }

    /// An `Extension` whose `critical` is an explicit `BOOLEAN FALSE`
    /// encodes its DEFAULT and is rejected by every accessor that walks the
    /// extensions; the `TRUE` counterpart parses.
    #[test]
    fn extension_explicit_critical_false_is_rejected() {
        use straumr_crypto::der::{
            encode_boolean, encode_context, encode_octet_string, encode_sequence,
        };
        let raw_ext = |critical: &[u8]| {
            encode_sequence(
                &[
                    encode_oid(oid::BASIC_CONSTRAINTS),
                    critical.to_vec(),
                    encode_octet_string(&encode_sequence(&[])),
                ]
                .concat(),
            )
        };
        let field = |ext: Vec<u8>| encode_context(3, &encode_sequence(&ext));
        let bad = forge_v3_cert_with_splices(&[], &[], &field(raw_ext(&encode_boolean(false))));
        assert!(matches!(
            bad.extensions(),
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Certificate,
                ExtensionsRule::CriticalFalse
            )))
        ));
        assert!(matches!(
            bad.check_well_formed(),
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Certificate,
                ExtensionsRule::CriticalFalse
            )))
        ));
        let good = forge_v3_cert_with_splices(&[], &[], &field(raw_ext(&encode_boolean(true))));
        assert!(good.extensions().unwrap()[0].critical);
        let good = forge_v3_cert_with_splices(&[], &[], &field(raw_ext(&[])));
        assert!(!good.extensions().unwrap()[0].critical);
    }

    /// A `keyUsage` BIT STRING is a named bit list, so DER §11.2.2
    /// trims trailing zero bits: a zero final octet (`03 03 07 80 00`) or
    /// more than the two octets RFC 5280's nine bits need is rejected
    /// instead of having the extra octets ignored.
    #[test]
    fn key_usage_rejects_non_minimal_bit_string() {
        use crate::x509::extension::Extension;
        use straumr_crypto::der::{encode_tlv, tag};
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"ku-minimal", b"n");
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let signer = crate::x509::CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("ku-minimal");
        let with = |content: &[u8]| {
            let ext = Extension {
                oid: oid::KEY_USAGE.into(),
                critical: true,
                value: encode_tlv(tag::BIT_STRING, content),
            };
            Certificate::self_signed_with_extensions(&signer, &name, &validity(), 1, &[ext])
                .unwrap()
                .key_usage()
        };
        // Trailing zero octet.
        assert!(matches!(
            with(&[0x07, 0x80, 0x00]),
            Err(Error::Malformed(Fault::KeyUsagePadding))
        ));
        // Three content octets, even with a defined-looking pattern.
        assert!(matches!(
            with(&[0x07, 0x80, 0x80, 0x80]),
            Err(Error::Malformed(Fault::KeyUsageLength))
        ));
        // Minimal encodings of the same usages parse.
        assert_eq!(
            with(&[0x07, 0x80]).unwrap(),
            KeyUsage::Present(KeyUsageBits(0x0080))
        );
        assert_eq!(
            with(&[0x07, 0x80, 0x80]).unwrap(),
            KeyUsage::Present(KeyUsageBits(0x8080))
        );
        // RFC 5280 requires at least one asserted bit. Named bit lists
        // must also encode the exact number of unused bits.
        for (value, fault) in [
            (&[0x00][..], Fault::KeyUsageEmpty),
            (&[0x01, 0x80], Fault::KeyUsagePadding),
            (&[0x06, 0x80, 0x40], Fault::KeyUsageUndefined),
            (&[0x06, 0x80, 0xc0], Fault::KeyUsageUndefined),
        ] {
            assert_eq!(with(value), Err(Error::Malformed(fault)), "{value:02x?}");
        }
    }

    /// A 512-bit RSA self-signed certificate made by OpenSSL 3.5
    /// (`testdata/rsa512_selfsigned_cert.pem`): the certificate parses, the
    /// default key parser refuses its key, the insecure one loads it, and
    /// the policy-gated verify rejects it under the default 2048-bit floor
    /// (and under 1024) but accepts it once the floor is lowered to 512.
    #[test]
    fn rsa512_certificate_needs_explicit_policy_opt_in() {
        use crate::signature_registry::SignaturePolicy;
        use straumr_crypto::keys::AnyPublicKey;
        let cert =
            Certificate::from_pem(include_str!("../../../testdata/rsa512_selfsigned_cert.pem"))
                .unwrap();
        assert!(cert.subject_public_key().is_err());
        let legacy = &straumr_crypto::rsa::RsaPolicy::LEGACY;
        let key = cert.subject_public_key_with_rsa_policy(legacy).unwrap();
        match &key {
            AnyPublicKey::Rsa(k) => assert_eq!(k.modulus().bit_len(), 512),
            _ => panic!("expected an RSA key"),
        }
        let spki = cert.spki_der().unwrap();
        assert!(AnyPublicKey::from_spki_der(spki).is_err());
        assert!(AnyPublicKey::from_spki_der_with_rsa_policy(spki, legacy).is_ok());
        assert!(cert.subject_public_key_matches(&key).unwrap());

        for policy in [
            SignaturePolicy::modern(),
            SignaturePolicy::modern().with_min_rsa_bits(1024),
        ] {
            assert_eq!(
                cert.verify_signature_with_policy(&key, &policy),
                Err(Error::DisallowedKey)
            );
        }
        let legacy = SignaturePolicy::modern().with_min_rsa_bits(512);
        cert.verify_signature_with_policy(&key, &legacy).unwrap();
        // The policy that admits the key also reads it, and the one that
        // refuses it refuses at the read.
        let read = legacy
            .key_from_spki(crate::signature_registry::Use::Chain, spki)
            .unwrap();
        cert.verify_signature_with_policy(&read, &legacy).unwrap();
        assert_eq!(
            SignaturePolicy::modern()
                .key_from_spki(crate::signature_registry::Use::Chain, spki)
                .err(),
            Some(Error::DisallowedKey)
        );

        // A policy that does not whitelist the algorithm still refuses it,
        // whatever the key size.
        let narrow = SignaturePolicy::empty()
            .permit(crate::signature_registry::AlgorithmId::EcdsaP384Sha384)
            .with_min_rsa_bits(512);
        assert_eq!(
            cert.verify_signature_with_policy(&key, &narrow),
            Err(Error::DisallowedAlgorithm)
        );
        // A different key never verifies.
        let other = Certificate::self_signed(
            &rsa_test_key_a(),
            &DistinguishedName::common_name("x"),
            &validity(),
            1,
            false,
        )
        .unwrap()
        .subject_public_key()
        .unwrap();
        assert!(cert.verify_signature_with_policy(&other, &legacy).is_err());
    }
}
