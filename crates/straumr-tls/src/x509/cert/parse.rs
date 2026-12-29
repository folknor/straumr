//! Certificate decoding, accessors, and signature verification.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use super::{CaStatus, Certificate, Version};
use crate::ident::{has_empty_dns_label, looks_like_ip_literal};
use crate::x509::extension::{
    ExtendedKeyUsage, Extension, Extensions, KeyUsage, PolicyConstraints, PolicyCounters,
    PolicyMapping, admit_policy, certificate_count, parse_ca_status, parse_key_usage,
};
use crate::x509::fault::{ExtensionsField, NameField, NameRule, PartyNameField, TextName};
use crate::x509::name_constraints::{ia5_name, parse_name_constraints};
use crate::x509::signed::{Envelope, Signed};
use crate::x509::{
    EMPTY_NAME, Error, Fault, GeneralName, KeyPurpose, Name, NameConstraints, PolicyOid,
    SerialNumber, SignatureAlgorithmIdentifier, Validity, check_directory_string, oid,
};
use crate::x509::{GeneralNameForm as Form, GeneralNameForms};
use straumr_crypto::der::{
    AlgorithmIdentifier, Oid, OidBuf, PemLabel, Reader, is_canonical_bit_string, pem_decode,
    pem_encode, tag,
};
use straumr_crypto::keys::SubjectPublicKeyInfo;

#[cfg(test)]
std::thread_local! {
    static STRUCTURE_READS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

mod checked;
mod inspection;
use crate::x509::extension::Kind;
use checked::Frame;
#[cfg(test)]
pub(crate) use checked::STRICT_READS;
pub(super) use checked::check_tbs_for_signing;
pub(crate) use checked::{
    CaConstraints, CertFields, ParsedCert, Policies, PolicyLimits, Processing, SubjectAltNames,
};
use inspection::IndexedExtensions;

const SUBJECT_KEY: Codec<Vec<u8>> = Codec {
    kind: Kind::SubjectKey,
    decode: |value| {
        let mut reader = Reader::new(value);
        let identifier = reader.read_octet_string()?;
        reader.finish()?;
        Ok(identifier.to_vec())
    },
};
const SCT: Codec<Vec<u8>> = Codec {
    kind: Kind::Sct,
    decode: |value| Ok(value.to_vec()),
};
const BASIC_CONSTRAINTS: Codec<CaStatus> = Codec {
    kind: Kind::Basic,
    decode: parse_ca_status,
};
const KEY_USAGE: Codec<KeyUsage> = Codec {
    kind: Kind::Usage,
    decode: parse_key_usage,
};
const EXT_KEY_USAGE: Codec<ExtendedKeyUsage> = Codec {
    kind: Kind::Extended,
    decode: parse_extended_key_usages,
};
const NAME_CONSTRAINTS: Codec<NameConstraints> = Codec {
    kind: Kind::Names,
    decode: parse_name_constraints,
};
const CERTIFICATE_POLICIES: Codec<(Vec<PolicyOid>, Processing)> = Codec {
    kind: Kind::Policies,
    decode: parse_certificate_policies,
};
const POLICY_MAPPINGS: Codec<Vec<PolicyMapping>> = Codec {
    kind: Kind::Mappings,
    decode: parse_policy_mappings,
};
const POLICY_CONSTRAINTS: Codec<PolicyConstraints> = Codec {
    kind: Kind::Constraints,
    decode: parse_policy_constraints,
};
const INHIBIT_ANY_POLICY: Codec<u32> = Codec {
    kind: Kind::InhibitAny,
    decode: parse_inhibit_any_policy,
};

struct Codec<T> {
    kind: Kind<'static>,
    decode: fn(&[u8]) -> Result<T, Error>,
}

pub(super) use inspection::Inspection;

const PEM_LABEL: PemLabel = PemLabel::Certificate;

/// The fields of a `TBSCertificate` (RFC 5280 §4.1), found in one pass. Apart from the version
/// and the algorithm they are what the encoding has there, and nobody has looked into them:
/// whoever needs one asks for it, so a certificate can be inspected as far as it is sound.
type Tbs<'a> = Located<'a, Version, AlgorithmIdentifier<'a>>;

/// The platform needs locations even if a serial or algorithm cannot be
/// decoded. Local parsing checks those as it goes to preserve error order.
pub(crate) struct Located<'a, V, A> {
    version: V,
    pub(crate) serial: &'a [u8],
    pub(crate) algorithm: A,
    pub(crate) issuer: &'a [u8],
    validity: &'a [u8],
    pub(crate) subject: &'a [u8],
    pub(crate) spki: &'a [u8],
    fields: &'a [u8],
    pub(crate) rest: Reader<'a>,
}

impl<'a, V, A> Located<'a, V, A> {
    pub(crate) fn locate<E: From<straumr_crypto::der::Error>>(
        mut seq: Reader<'a>,
        version: impl FnOnce(&mut Reader<'a>) -> Result<V, E>,
        serial: impl FnOnce(&mut Reader<'a>) -> Result<&'a [u8], E>,
        algorithm: impl FnOnce(&mut Reader<'a>) -> Result<A, E>,
    ) -> Result<Self, E> {
        Ok(Self {
            fields: seq.remaining(),
            version: version(&mut seq)?,
            serial: serial(&mut seq)?,
            algorithm: algorithm(&mut seq)?,
            issuer: seq.read_element()?.encoded(),
            validity: seq.read_element()?.encoded(),
            subject: seq.read_element()?.encoded(),
            spki: seq.read_element()?.encoded(),
            rest: seq,
        })
    }
}

fn same_name(issuer: &[u8], subject: &[u8]) -> bool {
    issuer == subject
}

impl Version {
    fn read(seq: &mut Reader<'_>) -> Result<Self, Error> {
        // `version [0] EXPLICIT Version DEFAULT v1`, so v1 (0) is never written.
        Ok(if seq.peek_tag() == Some(tag::context::<0>()) {
            let mut version = Reader::new(seq.read_tlv(tag::context::<0>())?);
            let number = version.read_integer_body()?;
            version.finish()?;
            match number {
                [1] => Self::V2,
                [2] => Self::V3,
                _ => return Err(Error::Malformed(Fault::CertificateVersion)),
            }
        } else {
            Self::V1
        })
    }
}

fn check_issuer(der: &[u8]) -> Result<(), Error> {
    Name::skip(NameField::Issuer, &mut Reader::new(der))
}
fn read_dates(issuer: Result<(), Error>, der: &[u8]) -> Result<Validity, Error> {
    issuer?;
    Validity::decode(&mut Reader::new(der))
}
fn check_subject(dates: Result<Validity, Error>, der: &[u8]) -> Result<(), Error> {
    dates?;
    Name::skip(NameField::Subject, &mut Reader::new(der))
}

impl<'a> Tbs<'a> {
    fn read(der: &'a [u8]) -> Result<Self, Error> {
        Self::locate(
            Reader::only_sequence(der)?,
            Version::read,
            |seq| Ok(seq.read_integer_body()?),
            |seq| Ok(AlgorithmIdentifier::read(seq)?),
        )
    }

    /// A serial number is not negative and has a magnitude of at most 20 octets.
    fn serial(&self) -> Result<SerialNumber, Error> {
        let body = straumr_crypto::der::unsigned_integer(self.serial)?.body();
        let magnitude = SerialNumber::without_sign_pad(body);
        if magnitude.len() > crate::x509::limits::MAGNITUDE_OCTETS {
            return Err(Error::Malformed(Fault::SerialTooLong));
        }
        Ok(SerialNumber::from_magnitude(magnitude))
    }

    fn validity(&self) -> Result<Validity, Error> {
        read_dates(check_issuer(self.issuer), self.validity)
    }

    /// The bytes before the extensions, and the extensions.
    fn split_at_extensions(
        version: Version,
        fields: &'a [u8],
        mut rest: Reader<'a>,
    ) -> Result<(&'a [u8], Extensions<'a>), Error> {
        // issuerUniqueID [1] and subjectUniqueID [2] are IMPLICIT BIT STRINGs, each at
        // most once and in that order, and RFC 5280 §4.1.2.8 has none in v1.
        for (tag, too_old, no_bits) in [
            (
                tag::context_primitive::<1>(),
                Fault::IssuerUniqueIdVersion,
                Fault::IssuerUniqueIdBits,
            ),
            (
                tag::context_primitive::<2>(),
                Fault::SubjectUniqueIdVersion,
                Fault::SubjectUniqueIdBits,
            ),
        ] {
            if rest.peek_tag() == Some(tag) {
                let raw = rest.read_tlv(tag)?;
                if !version.unique_ids() {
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
        if !version.extensions() && !extensions.is_empty() {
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
        Self::from_der_with_budget(der, crate::x509::ParseBudget::STANDARD)
    }

    /// Read with explicit per-document limits. Bound the input at its source as well.
    pub fn from_der_with_budget(
        der: Vec<u8>,
        budget: crate::x509::ParseBudget,
    ) -> Result<Self, Error> {
        budget.admit(der.len(), 0)?;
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
        crate::x509::StrictCertificate::read(der)?;
        let cert = Self::owned(der.to_vec());
        // The strict frame and SAN checks include every structural check.
        assert!(
            cert.document.well_formed.set(Ok(())).is_ok(),
            "fresh certificate"
        );
        Ok(cert)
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
        Self::from_pem_with_budget(pem, crate::x509::ParseBudget::STANDARD)
    }

    /// Read with explicit per-document limits. Bound the input at its source as well.
    pub fn from_pem_with_budget(
        pem: &str,
        budget: crate::x509::ParseBudget,
    ) -> Result<Self, Error> {
        budget.pem(pem)?;
        Self::from_der_with_budget(pem_decode(pem, PEM_LABEL)?, budget)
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
        self.tbs()?.issuer_name()
    }

    /// The raw DER bytes of the certificate's `issuer` field - the full
    /// `Name` TLV (`30 LL ...`). Used for byte-exact chain-building matches
    /// (RFC 5280 §7.1 requires byte equality for issuer/subject linking).
    // Consumed by the path validator (`tls::pki`).
    pub(crate) fn issuer_der(&self) -> Result<&[u8], Error> {
        Ok(self.tbs()?.issuer_der())
    }

    /// Uses the same exact Name comparison as chain building. A rollover
    /// can be self-issued without being signed by its new subject key.
    // Envelope-only certificates have no parsed frame to query.
    pub fn is_self_issued(&self) -> Result<bool, Error> {
        Ok(same_name(self.issuer_der()?, self.subject_der()?))
    }

    /// The certificate subject.
    pub fn subject(&self) -> Result<Name, Error> {
        self.tbs()?.subject_name()
    }

    /// The raw DER bytes of the certificate's `subject` field - the full
    /// `Name` TLV. Used for byte-exact chain-building matches.
    pub(crate) fn subject_der(&self) -> Result<&[u8], Error> {
        Ok(self.tbs()?.subject_der())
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
        self.tbs()?.spki_der()
    }

    /// The raw value of the `subjectPublicKey` BIT STRING (the key bits,
    /// with the leading unused-bits octet stripped, exactly as the wire
    /// carried them). Used to compute the `issuerKeyHash` field of an OCSP
    /// `CertID` (RFC 6960 §4.1.1): the hash MUST be over the SubjectPublicKey
    /// BIT STRING's value content excluding the tag, length, and number-of-
    /// unused-bits octets.
    pub(crate) fn subject_public_key_bits(&self) -> Result<&[u8], Error> {
        Ok(SubjectPublicKeyInfo::from_der(self.spki_der()?)?.key())
    }

    /// The subject and the key bits of a certificate that is only looked at, as
    /// [`subject_der`](Self::subject_der) and
    /// [`subject_public_key_bits`](Self::subject_public_key_bits) give them, without a copy of
    /// it. It says nothing about whether the rest of the certificate is in order, and there may
    /// even be no signature.
    pub(crate) fn subject_and_key_bits(der: &[u8]) -> Result<(&[u8], &[u8]), Error> {
        let tbs = Tbs::read(Envelope::from_der(der)?.tbs)?;
        check_subject(tbs.validity(), tbs.subject)?;
        Ok((tbs.subject, SubjectPublicKeyInfo::from_der(tbs.spki)?.key()))
    }

    /// The identifier carried by the subjectKeyIdentifier extension, if present.
    pub fn subject_key_identifier(&self) -> Result<Option<Vec<u8>>, Error> {
        self.read_extension(&SUBJECT_KEY)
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
            Ok(dns.transpose()?.map(String::from))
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
    /// An IP-only SAN gives an empty [`Certificate::subject_alt_names`]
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
    /// Path length limits above [`u32::MAX`] are reported as [`u32::MAX`].
    /// Use [`Self::extensions`] for the original encoding.
    pub fn ca_status(&self) -> Result<CaStatus, Error> {
        let stated = self.read_extension(&BASIC_CONSTRAINTS)?;
        match stated {
            Some(status) => Ok(status),
            None => Ok(self.tbs()?.version.unstated()),
        }
    }

    /// Returns the parsed `nameConstraints` extension (RFC 5280 §4.2.1.10),
    /// or `None` if the certificate has none. The dNSName, iPAddress,
    /// rfc822Name, uniformResourceIdentifier and directoryName subtrees are
    /// surfaced by form; any other GeneralName form is recorded in
    /// `NameSubtrees::unsupported_forms` so the chain validator can fail
    /// closed when a subordinate certificate presents a name of that form.
    pub fn name_constraints(&self) -> Result<Option<NameConstraints>, Error> {
        self.read_extension(&NAME_CONSTRAINTS)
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
        self.read_extension(&CERTIFICATE_POLICIES)
            .map(|read| read.map(|(oids, _)| oids))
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
        self.read_extension(&POLICY_MAPPINGS)
    }

    /// Returns the `policyConstraints` extension (RFC 5280 §4.2.1.11) as
    /// `(requireExplicitPolicy, inhibitPolicyMapping)` skip-counts, each
    /// `Option<u32>` (`None` when that field is absent). Returns `None` for the whole extension if the
    /// certificate carries no `policyConstraints` extension.
    /// Counts above [`u32::MAX`] are reported as [`u32::MAX`].
    /// Use [`Self::extensions`] for the original encoding.
    pub fn policy_constraints(&self) -> Result<Option<PolicyConstraints>, Error> {
        self.read_extension(&POLICY_CONSTRAINTS)
    }

    /// Returns the `inhibitAnyPolicy` skip-count (RFC 5280 §4.2.1.14), or
    /// `None` if the extension is absent.
    /// Counts above [`u32::MAX`] are reported as [`u32::MAX`].
    /// Use [`Self::extensions`] for the original encoding.
    pub fn inhibit_any_policy(&self) -> Result<Option<u32>, Error> {
        self.read_extension(&INHIBIT_ANY_POLICY)
    }

    /// Returns the raw inner DER (the `extnValue` body) of the
    /// `SignedCertificateTimestampList` extension (RFC 6962 §3.3), or `None`
    /// if the certificate carries no embedded-SCT extension. The body is the
    /// DER OCTET STRING wrapping the TLS-serialized SCT list - see
    /// [`crate::x509::sct`] for parsing.
    pub fn sct_list_extension(&self) -> Result<Option<Vec<u8>>, Error> {
        self.read_extension(&SCT)
    }

    /// Returns the raw DER `TBSCertificate` element (tag-length-value) - the
    /// bytes the certificate signature commits to.
    #[cfg(test)]
    pub(crate) fn tbs_der(&self) -> Result<&[u8], Error> {
        Ok(self.inspection()?.envelope.tbs())
    }

    /// The number that people use: 1, 2 or 3.
    #[cfg(test)]
    pub(crate) fn version(&self) -> Result<u8, Error> {
        Ok(self.tbs()?.version as u8 + 1)
    }

    /// The parts of the `TBSCertificate` that a precertificate has in common with it: the
    /// contents before the extensions, and the extensions. For [`crate::x509::sct`].
    pub(crate) fn split_at_extensions(&self) -> Result<(&[u8], IndexedExtensions<'_>), Error> {
        self.tbs()?.extensions()
    }

    /// Returns the certificate's declared key usages, if the extension is present.
    pub fn key_usage(&self) -> Result<KeyUsage, Error> {
        let usage = self.read_extension(&KEY_USAGE)?;
        Ok(usage.unwrap_or_default())
    }

    /// Returns the presence and purpose OIDs of the `extKeyUsage` extension.
    pub fn extended_key_usages(&self) -> Result<ExtendedKeyUsage, Error> {
        let usages = self.read_extension(&EXT_KEY_USAGE)?;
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
    fn read_extension<T>(&self, codec: &Codec<T>) -> Result<Option<T>, Error> {
        self.checked_extensions()?
            .get(codec.kind.oid())
            .map(|extension| (codec.decode)(extension.value))
            .transpose()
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
    /// [`Error::ExtensionLimit`] and [`Error::UnsupportedName`] say that this crate reads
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
        *self
            .document
            .well_formed
            .get_or_init(|| self.check_structure())
    }

    fn check_structure(&self) -> Result<(), Error> {
        #[cfg(test)]
        STRUCTURE_READS.set(STRUCTURE_READS.get() + 1);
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
        admit_policy(&oids, &pid)?;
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
                    qualifier.read_element()?.encoded();
                } else {
                    processing = Processing::Unsupported;
                    // Its type is up to the identifier, so any tag will do.
                    qualifier.read_unknown()?.encoded();
                }
                qualifier.finish()?;
            }
        }
        pi.finish()?;
    }

    Ok((oids, processing))
}

fn parse_policy_mappings(value: &[u8]) -> Result<Vec<PolicyMapping>, Error> {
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
        pairs.push(PolicyMapping::decode(pairs.len(), issuer, subject)?);
    }

    Ok(pairs)
}

fn parse_policy_constraints(value: &[u8]) -> Result<PolicyConstraints, Error> {
    let mut seq = Reader::only_sequence(value)?;
    // PolicyConstraints ::= SEQUENCE {
    //   requireExplicitPolicy [0] SkipCerts OPTIONAL,
    //   inhibitPolicyMapping  [1] SkipCerts OPTIONAL }
    // SkipCerts ::= INTEGER (0..MAX). The fields are IMPLICIT-
    // tagged on a primitive INTEGER, so they carry the PRIMITIVE
    // context tags 0x80 ([0]) / 0x81 ([1]) - not the constructed
    // 0xA0 / 0xA1.
    const CTX0: u8 = tag::context_primitive::<0>();
    const CTX1: u8 = tag::context_primitive::<1>();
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
    PolicyCounters {
        require_explicit: require,
        inhibit_mapping: inhibit,
    }
    .try_into()
}

fn parse_inhibit_any_policy(value: &[u8]) -> Result<u32, Error> {
    // InhibitAnyPolicy ::= SkipCerts ::= INTEGER (0..MAX).
    let mut r = Reader::new(value);
    let n = certificate_count(r.read_tlv(tag::INTEGER)?)?;
    r.finish()?;

    Ok(n)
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

struct FramedName<'a> {
    form: Form,
    value: &'a [u8],
}

enum DecodedName<'a> {
    Dns(&'a str),
    Ip(IpAddr),
    Email(&'a str),
    Uri(&'a str),
    Directory(&'a [u8]),
    Unsupported,
}

impl<'a> FramedName<'a> {
    fn decode(self) -> Result<DecodedName<'a>, Error> {
        let Self { form, value } = self;
        Ok(match form {
            Form::Dns => DecodedName::Dns(dns_san_name(value)?),
            Form::Ip => DecodedName::Ip(ip_san_name(value)?),
            Form::Email => DecodedName::Email(ia5_san_name(TextName::Email, value)?),
            Form::Uri => DecodedName::Uri(ia5_san_name(TextName::Uri, value)?),
            Form::Directory => DecodedName::Directory(directory_san_name(value)?),
            Form::RegisteredId | Form::Other | Form::X400 | Form::EdiParty => {
                check_unread_name(form, value)?;
                DecodedName::Unsupported
            }
        })
    }
}

/// Every entry of a `SubjectAltName` value in its order, each exactly as it is
/// encoded: written again they give the same bytes. An entry that
/// [`GeneralName`] cannot express is [`Error::UnsupportedName`], so that nobody
/// takes the list for all of them.
pub(in crate::x509) fn parse_general_names(der: &[u8]) -> Result<Vec<GeneralName>, Error> {
    let mut out = Vec::new();
    walk_general_names(der, |entry| {
        out.push(match entry.decode()? {
            DecodedName::Dns(name) => GeneralName::Dns(name.into()),
            DecodedName::Ip(ip) => GeneralName::Ip(ip),
            DecodedName::Email(name) => GeneralName::Email(name.into()),
            DecodedName::Uri(name) => GeneralName::Uri(name.into()),
            DecodedName::Directory(name) => {
                GeneralName::DirectoryName(Name::from_checked_der(name))
            }
            DecodedName::Unsupported => return Err(Error::UnsupportedName),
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
    mut f: impl FnMut(FramedName<'a>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut seq = Reader::only_sequence(der)?;
    // RFC 5280 §4.2.1.6: `GeneralNames ::= SEQUENCE SIZE (1..MAX) OF
    // GeneralName` - an empty subjectAltName is malformed.
    if seq.is_empty() {
        return Err(Error::Malformed(Fault::EmptyAltNames));
    }
    let mut unsupported = false;
    while !seq.is_empty() {
        let (t, value) = seq.read_element()?.parts();
        let form = Form::decode(t).ok_or(Error::Malformed(Fault::AltNameForm))?;
        match f(FramedName { form, value }) {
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
            let mut value = Reader::new(r.read_tlv(tag::context::<0>())?);
            value.read_unknown()?.encoded();
            value.finish()?;
        }
        // SEQUENCE { nameAssigner [0] DirectoryString OPTIONAL,
        //            partyName    [1] DirectoryString }
        Form::EdiParty => {
            let string = |field, der| {
                let mut string = Reader::new(der);
                let (tag, text) = string.read_element()?.parts();
                string.finish()?;
                check_directory_string(tag, text)
                    .map_err(|rule| Error::Malformed(Fault::PartyName(field, rule)))
            };
            if r.peek_tag() == Some(tag::context::<0>()) {
                string(
                    PartyNameField::NameAssigner,
                    r.read_tlv(tag::context::<0>())?,
                )?;
            }
            string(PartyNameField::PartyName, r.read_tlv(tag::context::<1>())?)?;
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
    let name = reader.read_element()?.encoded();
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
mod tests;
