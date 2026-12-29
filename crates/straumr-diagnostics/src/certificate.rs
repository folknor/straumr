//! Typed, payload-free certificate faults. A field can only accompany its own rule.
//! The spelling used by log consumers is independent of the Rust variant name.
macro_rules! vocabulary {
    ($name:ident { $($variant:ident => $text:literal,)* }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name { $($variant,)* }
        impl $name {
            pub const fn name(self) -> &'static str {
                match self { $(Self::$variant => $text,)* }
            }
        }
    };
}
vocabulary! { ParseLimit {
    Document => "Limit.Document",
    Extensions => "Limit.Extensions",
    CertificatePolicies => "Limit.CertificatePolicies",
    PolicyMappings => "Limit.PolicyMappings",
    Hosts => "Limit.Hosts",
    Scts => "Limit.Scts",
}}
vocabulary! { NameField {
    Name => "Name",
    Issuer => "Issuer",
    Subject => "Subject",
    AltName => "AltName",
    PermittedSubtree => "PermittedSubtree",
    ExcludedSubtree => "ExcludedSubtree",
    Responder => "Responder",
}}
vocabulary! { NameRule {
    Empty => "Name.Empty",
    EmptyRdn => "Name.EmptyRdn",
    NotText => "Name.NotText",
    BitString => "Name.BitString",
    Encoding => "Name.Encoding",
    Control => "Name.Control",
    BlankPart => "Name.BlankPart",
    Blank => "Name.Blank",
}}
vocabulary! { TimeField {
    Time => "Time",
    NotBefore => "NotBefore",
    NotAfter => "NotAfter",
    ThisUpdate => "ThisUpdate",
    NextUpdate => "NextUpdate",
    RevocationDate => "RevocationDate",
    RevocationTime => "RevocationTime",
    ProducedAt => "ProducedAt",
}}
vocabulary! { TimeRule {
    Missing => "Time.Missing",
    Type => "Time.Type",
    Length => "Time.Length",
    UtcSuffix => "Time.UtcSuffix",
    Digits => "Time.Digits",
    Year => "Time.Year",
    Month => "Time.Month",
    Day => "Time.Day",
    TimeOfDay => "Time.TimeOfDay",
    BeforeEpoch => "Time.BeforeEpoch",
}}
vocabulary! { PssField {
    PublicKey => "PublicKey",
    Signature => "Signature",
}}
vocabulary! { PssRule {
    ExplicitDefaultSaltLength => "PssParameters.ExplicitDefaultSaltLength",
    SaltLengthTooWide => "PssParameters.SaltLengthTooWide",
    TrailerField => "PssParameters.TrailerField",
}}
vocabulary! { ExtensionsField {
    Certificate => "Certificate",
    Request => "Request",
    Crl => "Crl",
    CrlEntry => "CrlEntry",
    OcspResponse => "OcspResponse",
    OcspSingleResponse => "OcspSingleResponse",
}}
vocabulary! { ExtensionsRule {
    Empty => "Extensions.Empty",
    Duplicate => "Extensions.Duplicate",
    Unexpected => "Extensions.Unexpected",
    Critical => "Extensions.Critical",
    CriticalFalse => "Extensions.CriticalFalse",
}}
vocabulary! { ConstraintList {
    Permitted => "Permitted",
    Excluded => "Excluded",
}}
vocabulary! { ConstraintRule {
    Empty => "Constraint.Empty",
    Form => "Constraint.Form",
    AddressLength => "Constraint.AddressLength",
    Mask => "Constraint.Mask",
    InvalidBase => "Constraint.InvalidBase",
    MappedAddress => "Constraint.MappedAddress",
    Trailing => "Constraint.Trailing",
    TextDns => "Constraint.Text.Dns",
    TextEmail => "Constraint.Text.Email",
    TextUri => "Constraint.Text.Uri",
}}
vocabulary! { TextName {
    Dns => "Dns",
    Email => "Email",
    Uri => "Uri",
}}
vocabulary! { PartyNameField {
    NameAssigner => "NameAssigner",
    PartyName => "PartyName",
}}
vocabulary! { PartyNameRule {
    Type => "PartyName.Type",
    Empty => "PartyName.Empty",
    Encoding => "PartyName.Encoding",
    Control => "PartyName.Control",
    Supplementary => "PartyName.Supplementary",
}}
vocabulary! { GeneralNameForm {
    Other => "EmptyAltName.Other",
    Email => "EmptyAltName.Email",
    Dns => "EmptyAltName.Dns",
    X400 => "EmptyAltName.X400",
    Directory => "EmptyAltName.Directory",
    EdiParty => "EmptyAltName.EdiParty",
    Uri => "EmptyAltName.Uri",
    Ip => "EmptyAltName.Ip",
    RegisteredId => "EmptyAltName.RegisteredId",
}}
vocabulary! { SctField {
    List => "SctShort.List",
    Entry => "SctShort.Entry",
    Version => "SctShort.Version",
    LogId => "SctShort.LogId",
    Timestamp => "SctShort.Timestamp",
    Extensions => "SctShort.Extensions",
    HashAlgorithm => "SctShort.HashAlgorithm",
    SignatureAlgorithm => "SctShort.SignatureAlgorithm",
    Signature => "SctShort.Signature",
}}
vocabulary! { Der {
    Truncated => "Der.Truncated",
    InvalidLength => "Der.InvalidLength",
    Malformed => "Der.Malformed",
    TrailingData => "Der.TrailingData",
    UnexpectedTag => "Der.UnexpectedTag",
    Pem => "Der.Pem",
    Other => "Der.Other",
}}
vocabulary! { Rsa {
    UnexpectedAlgorithm => "Rsa.UnexpectedAlgorithm",
    EvenModulus => "Rsa.EvenModulus",
    Exponent => "Rsa.Exponent",
    PrimeCount => "Rsa.PrimeCount",
    EncodingCapacity => "Rsa.EncodingCapacity",
    InvalidLength => "Rsa.InvalidLength",
    Verification => "Rsa.Verification",
    InvalidKey => "Rsa.InvalidKey",
    SelfCheck => "Rsa.SelfCheck",
    ModulusBits => "Rsa.ModulusBits",
    Entropy => "Rsa.Entropy",
    Decryption => "Rsa.Decryption",
    Other => "Rsa.Other",
}}
vocabulary! { Ec {
    InvalidPoint => "Ec.InvalidPoint",
    InvalidKey => "Ec.InvalidKey",
    CurveMismatch => "Ec.CurveMismatch",
    Verification => "Ec.Verification",
    Malformed => "Ec.Malformed",
    UnsupportedCurve => "Ec.UnsupportedCurve",
    UnexpectedAlgorithm => "Ec.UnexpectedAlgorithm",
    Decryption => "Ec.Decryption",
    Other => "Ec.Other",
}}
vocabulary! { MlDsa {
    UnexpectedAlgorithm => "MlDsa.UnexpectedAlgorithm",
    InvalidKey => "MlDsa.InvalidKey",
    MalformedSignature => "MlDsa.MalformedSignature",
    Verification => "MlDsa.Verification",
    Other => "MlDsa.Other",
}}

macro_rules! faults {
    ($($simple:ident => $label:literal,)*) => {
        /// Safe explanation of a refused certificate, with no peer text.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum CertificateFault {
            $($simple,)*
            Name(NameField, NameRule),
            Time(TimeField, TimeRule),
            Extensions(ExtensionsField, ExtensionsRule),
            Constraint(ConstraintList, ConstraintRule),
            PartyName(PartyNameField, PartyNameRule),
            PssParameters(PssField, PssRule),
            AltNameBlank(TextName),
            AltNameText(TextName),
            EmptyAltName(GeneralNameForm),
            SctShort(SctField),
            Limit(ParseLimit),
            Der(Der),
            Ec(Ec),
            Rsa(Rsa),
            MlDsa(MlDsa),

        }
        impl CertificateFault {
            /// Stable field (if present) and rule labels for text consumers.
            pub const fn names(self) -> (Option<&'static str>, &'static str) {
                match self {
                    $(Self::$simple => (None, $label),)*
                    Self::Name(field, rule) => (Some(field.name()), rule.name()),
                    Self::Time(field, rule) => (Some(field.name()), rule.name()),
                    Self::Extensions(field, rule) => (Some(field.name()), rule.name()),
                    Self::Constraint(field, rule) => (Some(field.name()), rule.name()),
                    Self::PartyName(field, rule) => (Some(field.name()), rule.name()),
                    Self::PssParameters(field, rule) => (Some(field.name()), rule.name()),
                    Self::AltNameBlank(TextName::Dns) => (None,"AltNameBlank.Dns"),
                    Self::AltNameBlank(TextName::Email) => (None,"AltNameBlank.Email"),
                    Self::AltNameBlank(TextName::Uri) => (None,"AltNameBlank.Uri"),
                    Self::AltNameText(TextName::Dns) => (None,"AltNameText.Dns"),
                    Self::AltNameText(TextName::Email) => (None,"AltNameText.Email"),
                    Self::AltNameText(TextName::Uri) => (None,"AltNameText.Uri"),
                    Self::EmptyAltName(GeneralNameForm::Other) => (None,"EmptyAltName.Other"),
                    Self::EmptyAltName(GeneralNameForm::Email) => (None,"EmptyAltName.Email"),
                    Self::EmptyAltName(GeneralNameForm::Dns) => (None,"EmptyAltName.Dns"),
                    Self::EmptyAltName(GeneralNameForm::X400) => (None,"EmptyAltName.X400"),
                    Self::EmptyAltName(GeneralNameForm::Directory) => (None,"EmptyAltName.Directory"),
                    Self::EmptyAltName(GeneralNameForm::EdiParty) => (None,"EmptyAltName.EdiParty"),
                    Self::EmptyAltName(GeneralNameForm::Uri) => (None,"EmptyAltName.Uri"),
                    Self::EmptyAltName(GeneralNameForm::Ip) => (None,"EmptyAltName.Ip"),
                    Self::EmptyAltName(GeneralNameForm::RegisteredId) => (None,"EmptyAltName.RegisteredId"),
                    Self::SctShort(SctField::List) => (None,"SctShort.List"),
                    Self::SctShort(SctField::Entry) => (None,"SctShort.Entry"),
                    Self::SctShort(SctField::Version) => (None,"SctShort.Version"),
                    Self::SctShort(SctField::LogId) => (None,"SctShort.LogId"),
                    Self::SctShort(SctField::Timestamp) => (None,"SctShort.Timestamp"),
                    Self::SctShort(SctField::Extensions) => (None,"SctShort.Extensions"),
                    Self::SctShort(SctField::HashAlgorithm) => (None,"SctShort.HashAlgorithm"),
                    Self::SctShort(SctField::SignatureAlgorithm) => (None,"SctShort.SignatureAlgorithm"),
                    Self::SctShort(SctField::Signature) => (None,"SctShort.Signature"),
                    Self::Limit(rule) => (None, rule.name()),
                    Self::Der(rule) => (None, rule.name()),
                    Self::Ec(rule) => (None, rule.name()),
                    Self::Rsa(rule) => (None, rule.name()),
                    Self::MlDsa(rule) => (None, rule.name()),
                }
            }
        }
    };
}
faults! {
    Unspecified => "Unspecified",
    Entropy => "Entropy",
    UnsupportedAlgorithm => "UnsupportedAlgorithm",
    DisallowedAlgorithm => "DisallowedAlgorithm",
    DisallowedKey => "DisallowedKey",
    UnsupportedName => "UnsupportedName",
    CertificateVersion => "CertificateVersion",
    SerialTooLong => "SerialTooLong",
    SerialZero => "SerialZero",
    SerialTooWide => "SerialTooWide",
    IssuerUniqueIdVersion => "IssuerUniqueIdVersion",
    SubjectUniqueIdVersion => "SubjectUniqueIdVersion",
    IssuerUniqueIdBits => "IssuerUniqueIdBits",
    SubjectUniqueIdBits => "SubjectUniqueIdBits",
    ExtensionsVersion => "ExtensionsVersion",
    SignatureAlgorithms => "SignatureAlgorithms",
    EmptySignature => "EmptySignature",
    ValidityOrder => "ValidityOrder",
    EmptyPublicKey => "EmptyPublicKey",
    EmptySubject => "EmptySubject",
    NamelessAuthority => "NamelessAuthority",
    X25519KeyLength => "X25519KeyLength",
    MlDsaKeyUsage => "MlDsaKeyUsage",
    CaFalse => "CaFalse",
    PathLengthWithoutCa => "PathLengthWithoutCa",
    KeyUsageBits => "KeyUsageBits",
    KeyUsageLength => "KeyUsageLength",
    KeyUsageEmpty => "KeyUsageEmpty",
    KeyUsagePadding => "KeyUsagePadding",
    KeyUsageUndefined => "KeyUsageUndefined",
    EmptyExtendedKeyUsage => "EmptyExtendedKeyUsage",
    EmptyPolicies => "EmptyPolicies",
    DuplicatePolicy => "DuplicatePolicy",
    EmptyQualifiers => "EmptyQualifiers",
    EmptyPolicyMappings => "EmptyPolicyMappings",
    MappedFromAnyPolicy => "MappedFromAnyPolicy",
    MappedToAnyPolicy => "MappedToAnyPolicy",
    EmptyPolicyConstraints => "EmptyPolicyConstraints",
    EmptyNameConstraints => "EmptyNameConstraints",
    SubtreePrefix => "SubtreePrefix",
    EmptyDistributionPoints => "EmptyDistributionPoints",
    DistributionPointText => "DistributionPointText",
    DistributionPointBlank => "DistributionPointBlank",
    EmptyAltNames => "EmptyAltNames",
    AltNameForm => "AltNameForm",
    DnsNameIsAddress => "DnsNameIsAddress",
    DnsNameLabel => "DnsNameLabel",
    AltAddressLength => "AltAddressLength",
    MappedAltAddress => "MappedAltAddress",
    X400Attributes => "X400Attributes",
    X400Extensions => "X400Extensions",
    HostName => "HostName",
    WildcardAddress => "WildcardAddress",
    CrlVersion => "CrlVersion",
    CrlExtensionsVersion => "CrlExtensionsVersion",
    CrlWindow => "CrlWindow",
    CrlDuplicateSerial => "CrlDuplicateSerial",
    CrlNumberTooWide => "CrlNumberTooWide",
    CriticalCrlNumber => "CriticalCrlNumber",
    CriticalAuthorityKeyIdentifier => "CriticalAuthorityKeyIdentifier",
    CriticalReason => "CriticalReason",
    CriticalInvalidityDate => "CriticalInvalidityDate",
    RevocationReason => "RevocationReason",
    RemoveFromCrl => "RemoveFromCrl",
    RequestVersion => "RequestVersion",
    EmptyAttribute => "EmptyAttribute",
    DuplicateExtensionRequest => "DuplicateExtensionRequest",
    OcspResponseStatus => "OcspResponseStatus",
    OcspNoResponse => "OcspNoResponse",
    OcspVersion => "OcspVersion",
    ResponderChoice => "ResponderChoice",
    OcspCertStatus => "OcspCertStatus",
    OcspGoodContents => "OcspGoodContents",
    OcspUnknownContents => "OcspUnknownContents",
    OcspWindow => "OcspWindow",
    RequestNonceLength => "RequestNonceLength",
    ResponseNonceLength => "ResponseNonceLength",
    EmptySctList => "EmptySctList",
    SctListTrailing => "SctListTrailing",
    SctTrailing => "SctTrailing",
    SctExtensionsLength => "SctExtensionsLength",
    SctSignatureLength => "SctSignatureLength",
    SctEntryLength => "SctEntryLength",
    SctListLength => "SctListLength",
    SctCertificateLength => "SctCertificateLength",
    SctPrecertificateLength => "SctPrecertificateLength",
}
