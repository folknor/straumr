//! What can be wrong with an X.509 structure: the rule that [`Error::Malformed`](super::Error)
//! names.
//!
//! A rule names the field that broke it, as whoever read or wrote that field knew it. In a
//! certificate that is looked into field by field, a question about one field can fail over
//! another that comes before it, and then the rule is about that one. Which certificate, CRL or
//! response it is in is for the error around it, or for the caller. No rule holds anything that
//! a peer sent.

use super::{Error, GeneralNameForm};
use straumr_crypto::keys::PssRule;

/// Enums whose variants are described by the text that is printed. A variant with fields has
/// them in its text.
macro_rules! described {
    ($(#[$attr:meta])* $name:ident {
        $($variant:ident = $text:literal,)*
        $(;$($(#[$doc:meta])* $with:ident($($field:ident: $type:ty),+) = $format:literal,)+)?
    }) => {
        $(#[$attr])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name {
            $(#[doc = $text] $variant,)*
            $($($(#[$doc])* $with($($type),+),)+)?
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self {
                    $(Self::$variant => f.write_str($text),)*
                    $($(Self::$with($($field),+) => write!(f, $format),)+)?
                }
            }
        }
    };
}

described! {
    /// The rule that a certificate, a request, a CRL, an OCSP response, a list of SCTs or a part
    /// of one breaks. What is written here is held to it as well as what is read, and to some
    /// more.
    Fault {
        CertificateVersion = "the certificate spells out a version other than v2 and v3",
        SerialTooLong = "the magnitude of the serial number of the certificate has more than 20 octets",
        SerialZero = "a serial number that is issued is zero",
        SerialTooWide = "a serial number that is issued has more than 159 bits",
        IssuerUniqueIdVersion = "a certificate of version 1 has an issuerUniqueID",
        SubjectUniqueIdVersion = "a certificate of version 1 has a subjectUniqueID",
        IssuerUniqueIdBits = "the issuerUniqueID is not a canonical BIT STRING",
        SubjectUniqueIdBits = "the subjectUniqueID is not a canonical BIT STRING",
        ExtensionsVersion = "a certificate of version 1 or 2 has extensions",
        SignatureAlgorithms = "the inner and the outer signature algorithm identifier of the certificate differ",
        EmptySignature = "the signature is empty",
        ValidityOrder = "notAfter is before notBefore",
        EmptyPublicKey = "the public key is empty",
        EmptySubject = "the subject is empty, and no critical subjectAltName is in its place",
        NamelessAuthority = "the subject of a CA, or of a signer of certificates or CRLs, is empty",
        X25519KeyLength = "the X25519 public key does not have 32 octets",
        MlDsaKeyUsage = "the keyUsage has a usage that an ML-DSA key must not have",

        CaFalse = "the basicConstraints spell out that cA is FALSE",
        PathLengthWithoutCa = "the basicConstraints have a pathLenConstraint and no cA",
        KeyUsageBits = "the keyUsage is not a canonical BIT STRING",
        KeyUsageLength = "the keyUsage has more than two octets",
        KeyUsageEmpty = "the keyUsage has no usage",
        KeyUsagePadding = "the keyUsage has zero bits at its end",
        KeyUsageUndefined = "the keyUsage has a bit that is not defined",
        EmptyExtendedKeyUsage = "the extKeyUsage is an empty list",
        EmptyPolicies = "the certificatePolicies are an empty list",
        DuplicatePolicy = "the certificatePolicies have a policy twice",
        EmptyQualifiers = "a policy in the certificatePolicies has an empty list of qualifiers",
        EmptyPolicyMappings = "the policyMappings are an empty list",
        MappedFromAnyPolicy = "the policyMappings have anyPolicy as an issuerDomainPolicy",
        MappedToAnyPolicy = "the policyMappings have anyPolicy as a subjectDomainPolicy",
        EmptyPolicyConstraints = "the policyConstraints have neither of their fields",
        EmptyNameConstraints = "the nameConstraints have neither of their lists",
        SubtreePrefix = "the prefix of a network is longer than its address",
        EmptyDistributionPoints = "the cRLDistributionPoints are an empty list",
        DistributionPointText = "a URL of a CRL has a character outside of printable ASCII",
        DistributionPointBlank = "a URL of a CRL is blank",

        EmptyAltNames = "the subjectAltName is an empty list",
        AltNameForm = "the subjectAltName has an entry with a tag that no form of name has",
        DnsNameIsAddress = "a dNSName in the subjectAltName looks like an IP address",
        DnsNameLabel = "a dNSName in the subjectAltName has an empty label",
        AltAddressLength = "an iPAddress in the subjectAltName has neither 4 nor 16 octets",
        MappedAltAddress = "an iPAddress in the subjectAltName is an IPv4-mapped IPv6 address",
        X400Attributes = "an x400Address has an empty list of domain-defined attributes",
        X400Extensions = "an x400Address has an empty set of extension attributes",
        HostName = "a name to certify is neither a DNS name nor an IP address",
        WildcardAddress = "a name to certify is a wildcard before an IP address",

        CrlVersion = "the CRL spells out a version other than v2",
        CrlExtensionsVersion = "a CRL without a version has extensions, or one of its entries has",
        CrlWindow = "nextUpdate of the CRL is before its thisUpdate",
        CrlDuplicateSerial = "the CRL lists a serial number twice",
        CrlNumberTooWide = "a cRLNumber that is issued has more than 159 bits",
        CriticalCrlNumber = "the cRLNumber is critical",
        CriticalAuthorityKeyIdentifier = "the authorityKeyIdentifier of the CRL is critical",
        CriticalReason = "the cRLReason of an entry is critical",
        CriticalInvalidityDate = "the invalidityDate of an entry is critical",
        RevocationReason = "the reason of a revocation is a code that is not assigned",
        RemoveFromCrl = "an entry of a complete CRL has the reason removeFromCRL",

        RequestVersion = "the certification request has a version other than v1",
        EmptyAttribute = "an attribute of the certification request has no value",
        DuplicateExtensionRequest = "the certification request has two extensionRequests",

        OcspResponseStatus = "the responseStatus of the OCSP response is a code that is not assigned",
        OcspNoResponse = "the OCSP response is a successful one and has no responseBytes",
        OcspVersion = "the OCSP response has a version other than v1",
        ResponderChoice = "the responderID is neither a name nor the hash of a key",
        OcspCertStatus = "the certStatus is neither good nor revoked nor unknown",
        OcspGoodContents = "the certStatus good has contents",
        OcspUnknownContents = "the certStatus unknown has contents",
        OcspWindow = "nextUpdate of the OCSP response is not after its thisUpdate",
        RequestNonceLength = "the nonce of an OCSP request does not have 32 to 128 octets",
        ResponseNonceLength = "the nonce of an OCSP response does not have 1 to 128 octets",

        EmptySctList = "the list of SCTs is empty",
        SctListTrailing = "something follows the list of SCTs",
        SctTrailing = "something follows the signature within an SCT",
        SctExtensionsLength = "the extensions of an SCT have more than 65535 octets",
        SctSignatureLength = "the signature of an SCT has more than 65535 octets",
        SctEntryLength = "an SCT has more than 65535 octets",
        SctListLength = "the list of SCTs has more than 65535 octets",
        SctCertificateLength = "the certificate that an SCT is for does not have 1 to 16777215 octets",
        SctPrecertificateLength =
            "the TBSCertificate that an SCT is for does not have 1 to 16777215 octets",
        ;
        /// A name breaks this rule.
        Name(field: NameField, rule: NameRule) = "{field} {rule}",
        /// A time breaks this rule.
        Time(field: TimeField, rule: TimeRule) = "{field} {rule}",
        /// The parameters of RSASSA-PSS break this rule.
        PssParameters(field: PssField, rule: PssRule) = "{field} {rule}",
        /// A list of extensions breaks this rule.
        Extensions(field: ExtensionsField, rule: ExtensionsRule) = "{field} {rule}",
        /// A list in the `nameConstraints` breaks this rule.
        Constraint(list: ConstraintList, rule: ConstraintRule) = "{list} {rule}",
        /// A part of an `ediPartyName` in the `subjectAltName` breaks this rule.
        PartyName(field: PartyNameField, rule: PartyNameRule) = "{field} {rule}",
        /// An entry of the `subjectAltName` is empty or of spaces alone.
        AltNameBlank(form: TextName) = "{form} in the subjectAltName is blank",
        /// An entry of the `subjectAltName` has a character outside of printable ASCII.
        AltNameText(form: TextName) =
            "{form} in the subjectAltName has a character outside of printable ASCII",
        /// An entry of the `subjectAltName` of a form that is not read here has no contents.
        EmptyAltName(form: GeneralNameForm) =
            "an entry of the subjectAltName of the form {form:?} is empty",
        /// The list ends within this part of it.
        SctShort(field: SctField) = "the list of SCTs is cut short in {field}",
    }
}

described! {
    /// Where a name stands.
    NameField {
        Name = "the name",
        Issuer = "the issuer",
        Subject = "the subject",
        AltName = "a directoryName in the subjectAltName",
        PermittedSubtree = "a directoryName in the permittedSubtrees",
        ExcludedSubtree = "a directoryName in the excludedSubtrees",
        Responder = "the name of the OCSP responder",
    }
}

described! {
    /// A rule for names. The last two are for whoever writes or signs one, and a reader lets
    /// such a name pass.
    NameRule {
        Empty = "is empty",
        EmptyRdn = "has an empty relative distinguished name",
        NotText = "has an attribute that has to be a string and is of another type",
        BitString = "has an x500UniqueIdentifier that is not a canonical BIT STRING",
        Encoding = "has a string with something that its type cannot hold",
        Control = "has a control character",
        BlankPart = "has a part that is blank",
        Blank = "has attributes, and all of them are blank",
    }
}

described! {
    /// Where a time stands.
    TimeField {
        Time = "the time",
        NotBefore = "notBefore",
        NotAfter = "notAfter",
        ThisUpdate = "thisUpdate",
        NextUpdate = "nextUpdate",
        RevocationDate = "the revocationDate",
        RevocationTime = "the revocationTime",
        ProducedAt = "producedAt",
    }
}

described! {
    /// A rule for times.
    TimeRule {
        Missing = "is missing",
        Type = "is of a type that is not allowed there",
        Length = "does not have the length that its type has with seconds and no fraction",
        UtcSuffix = "does not end in Z",
        Digits = "has something else in place of a digit",
        Year = "is not in one of the years 1 to 9999",
        Month = "has a month outside of 1 to 12",
        Day = "is on a day that its month does not have",
        TimeOfDay = "is not between 00:00:00 and 23:59:59 on its day",
        BeforeEpoch = "is before 1970",
    }
}

described! {
    /// Where parameters of RSASSA-PSS stand.
    PssField {
        PublicKey = "the RSASSA-PSS parameters of the public key",
        Signature = "the RSASSA-PSS parameters of the signature algorithm",
    }
}

described! {
    /// Where a list of extensions stands.
    ExtensionsField {
        Certificate = "the list of extensions of the certificate",
        Request = "the list of extensions of the certification request",
        Crl = "the list of extensions of the CRL",
        CrlEntry = "the list of extensions of an entry of the CRL",
        OcspResponse = "the list of extensions of the OCSP response",
        OcspSingleResponse = "the list of extensions beside a status in the OCSP response",
    }
}

described! {
    /// A rule for lists of extensions.
    ExtensionsRule {
        Empty = "is empty",
        Duplicate = "has an extension twice",
        Unexpected = "has something else in its place",
        CriticalFalse = "spells out that an extension is not critical",
    }
}

described! {
    /// One of the two lists in the `nameConstraints`.
    ConstraintList {
        Permitted = "the permittedSubtrees",
        Excluded = "the excludedSubtrees",
    }
}

described! {
    /// A rule for the lists in the `nameConstraints`.
    ConstraintRule {
        Empty = "are an empty list",
        Form = "have a base with a tag that no form of name has",
        AddressLength = "have an iPAddress that is no address with a mask of the same length",
        Mask = "have an iPAddress with a mask that is not contiguous",
        MappedAddress = "have an IPv4-mapped IPv6 address",
        Trailing = "have a subtree with something after its base",
        ;
        /// A name has a character outside of printable ASCII.
        Text(form: TextName) = "have {form} with a character outside of printable ASCII",
    }
}

described! {
    /// A form of name that is written in ASCII.
    TextName {
        Dns = "a dNSName",
        Email = "an rfc822Name",
        Uri = "a uniformResourceIdentifier",
    }
}

described! {
    /// A part of an `ediPartyName`.
    PartyNameField {
        NameAssigner = "the nameAssigner of an ediPartyName",
        PartyName = "the partyName of an ediPartyName",
    }
}

described! {
    /// A rule for the parts of an `ediPartyName`.
    PartyNameRule {
        Type = "is no DirectoryString",
        Empty = "is empty",
        Encoding = "has something that its type of string cannot hold",
        Control = "has a control character",
        Supplementary = "is a BMPString with a character beyond U+FFFF",
    }
}

described! {
    /// A part of a list of signed certificate timestamps.
    SctField {
        List = "the list itself",
        Entry = "the framing of an SCT",
        Version = "the version of an SCT",
        LogId = "the log ID of an SCT",
        Timestamp = "the timestamp of an SCT",
        Extensions = "the extensions of an SCT",
        HashAlgorithm = "the hash algorithm of an SCT",
        SignatureAlgorithm = "the signature algorithm of an SCT",
        Signature = "the signature of an SCT",
    }
}

impl NameField {
    pub(super) fn breaks(self, rule: NameRule) -> Error {
        Error::Malformed(Fault::Name(self, rule))
    }
}

impl TimeField {
    pub(super) fn breaks(self, rule: TimeRule) -> Error {
        Error::Malformed(Fault::Time(self, rule))
    }
}

impl PssField {
    pub(super) fn breaks(self, rule: PssRule) -> Error {
        Error::Malformed(Fault::PssParameters(self, rule))
    }
}

impl ExtensionsField {
    pub(super) fn breaks(self, rule: ExtensionsRule) -> Error {
        Error::Malformed(Fault::Extensions(self, rule))
    }
}

impl ConstraintList {
    pub(super) fn breaks(self, rule: ConstraintRule) -> Error {
        Error::Malformed(Fault::Constraint(self, rule))
    }

    /// Where a name in this list stands.
    pub(super) fn name_field(self) -> NameField {
        match self {
            Self::Permitted => NameField::PermittedSubtree,
            Self::Excluded => NameField::ExcludedSubtree,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn a_rule_is_a_sentence_with_its_field() {
        for (fault, text) in [
            (Fault::EmptyAltNames, "the subjectAltName is an empty list"),
            (
                Fault::Name(NameField::Issuer, NameRule::Control),
                "the issuer has a control character",
            ),
            (
                Fault::Time(TimeField::NotAfter, TimeRule::Month),
                "notAfter has a month outside of 1 to 12",
            ),
            (
                Fault::PssParameters(PssField::Signature, PssRule::TrailerField),
                "the RSASSA-PSS parameters of the signature algorithm have a trailerField that is not the DER encoding of 1",
            ),
            (
                Fault::Constraint(
                    ConstraintList::Excluded,
                    ConstraintRule::Text(TextName::Email),
                ),
                "the excludedSubtrees have an rfc822Name with a character outside of printable ASCII",
            ),
            (
                Fault::EmptyAltName(GeneralNameForm::RegisteredId),
                "an entry of the subjectAltName of the form RegisteredId is empty",
            ),
        ] {
            let error = Error::Malformed(fault);
            assert_eq!(error.to_string(), text);
            assert!(core::error::Error::source(&error).is_none());
        }
    }
}
