//! What a peer did wrong: the rule that [`Error::Protocol`] names, and the reason in
//! [`Error::UnsupportedVersion`].
//!
//! Each says what the check that refused has established, and no more. Whether a peer meant to
//! reorder a list or to drop an entry, for one, is not for a comparison of the two to say.
//! Nothing here holds what a peer sent but the code points of messages and extensions, which
//! are numbers.
//!
//! The alert follows from the rule in one place, [`ProtocolFault::alert`]. So there is no way
//! to refuse a message without saying why, or to give one rule two alerts.

use super::codec::ExtensionType;
use super::{AlertDescription, Error};

/// Enums whose variants are described by the text that is printed. A variant with fields has
/// them in its text.
macro_rules! described {
    ($(#[$attr:meta])* $name:ident {
        $($(#[$note:meta])* $variant:ident = $text:literal,)*
        $(;$($(#[$doc:meta])* $with:ident($($field:ident: $type:ty),+) = $format:literal,)+)?
    }) => {
        $(#[$attr])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name {
            $(#[doc = $text] $(#[$note])* $variant,)*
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
    /// A rule of TLS that the peer broke. [`alert`](Self::alert) is the alert for it.
    ProtocolFault {
        CutMessage = "a handshake message is cut short",

        // Both hellos of a client.
        LegacyVersion = "the legacy version of a ClientHello for TLS 1.3 is not that of TLS 1.2",
        CompressionMethods =
            "the compression methods of a ClientHello for TLS 1.3 are not the null method alone",
        NoNullCompression = "the ClientHello does not offer the null compression method",
        UnknownCookie = "the ClientHello has a cookie, and none was given out",
        PaddingContent = "the padding of the ClientHello is not of zeros",
        EarlyDataWithoutPsk = "the ClientHello offers early data and no PSK",
        PskOrder = "the pre_shared_key is not the last extension of the ClientHello",
        PskBinderCount = "the ClientHello has another number of PSK binders than of PSK identities",
        DuplicateNameType = "the server_name of the ClientHello has two names of one type",
        NoKeyExchange =
            "the ClientHello has no key shares, and no PSK that it offers to use without them",
        DuplicateShare = "the ClientHello has two key shares for one group",
        ShareOrder =
            "the ClientHello has a key share for a group that its supported_groups lack or have in another order",

        // The second hello of a client.
        RetryEarlyData = "the second ClientHello offers early data",
        RetryPskLost =
            "the second ClientHello does not match the next PSK identity and binder length that has to be kept of the first",
        RetryPskLeft =
            "the second ClientHello has a PSK identity and binder length that match none left of the first",
        RetryShareCount = "the second ClientHello does not have exactly one key share",
        RetryShareGroup = "the key share of the second ClientHello is not for the group that was asked for",

        // The hello of a server.
        DowngradeSentinel =
            "the random of the ServerHello ends with the mark of a downgrade",
        VersionAfterRetry = "the ServerHello behind a HelloRetryRequest does not select TLS 1.3",
        ServerCompression = "the ServerHello selects another compression method than null",
        UnofferedSuite12 = "the ServerHello selects a cipher suite that was not offered for TLS 1.2",
        SuiteAfterRetry =
            "the ServerHello selects another cipher suite than the HelloRetryRequest before it",
        UnsharedGroup = "the key share of the ServerHello is for a group without a share in the last ClientHello",
        NoSecureRenegotiation = "the ServerHello does not answer the renegotiation_info",
        EmptyRetry = "the HelloRetryRequest asks for no change",
        RetryUnoffered = "the HelloRetryRequest asks for a group that was not offered",
        RetryShared = "the HelloRetryRequest asks for a group that had a key share",

        // The rest of the handshake.
        CrlAboveLeaf = "a certificate behind the first has a stapled CRL",
        CurveType = "the ServerKeyExchange does not name its curve",
        UnofferedGroup12 = "the ServerKeyExchange is for a group that was not offered for TLS 1.2",
        CertificateSuite = "the key of the server's certificate does not go with the cipher suite",
        CertificateCurve = "the key of the server's certificate is on a curve that was not offered",
        Pkcs1Signature = "the CertificateVerify of TLS 1.3 is under an RSA PKCS#1 scheme",
        UpdateRequest = "the KeyUpdate has a request that is not defined",

        FinishedBeforeChange = "the Finished came before the ChangeCipherSpec",
        HelloRequestFromClient = "the client sent a HelloRequest",
        ;
        /// A record breaks this rule.
        Record(rule: RecordRule) = "{rule}",
        /// This field does not have the form that it must have.
        Form(message: HandshakeMessage, field: HandshakeField, rule: FormRule) =
            "{field} of {message} {rule}",
        /// The presence of this extension breaks a rule, or its absence.
        Extension(message: HandshakeMessage, extension: ExtensionType, rule: ExtensionRule) =
            "the extension {extension} of {message} {rule}",
        /// A certificate of the client has an extension.
        ClientCertificateExtension(extension: ExtensionType) =
            "a certificate of the client has the extension {extension}, and none is admitted there",
        /// The share of the peer cannot be used. In TLS 1.2 that is the point in a key exchange
        /// message.
        KeyShare(message: HandshakeMessage, rule: KeyShareRule) =
            "the key share of {message} {rule}",

        /// Another message was due.
        OutOfTurn(got: HandshakeMessage, due: Due) = "{got} came in place of {due}",
        /// A message that may come once.
        Repeated(message: HandshakeMessage) = "{message} came a second time",
        /// No such message may come once the handshake is over for the peer.
        AfterFinished(got: HandshakeMessage) = "{got} came behind the Finished of the peer",
        /// The connection had ended.
        AfterEnd(got: HandshakeMessage) = "{got} came after the end of the connection",
        /// The server waits for its own signature, without which it has not finished its flight.
        BeforeServerFinished(got: HandshakeMessage) =
            "{got} came before the server had sent its Finished",

        /// The second hello may differ from the first in little, and this is not among it. For a
        /// list of extensions, one was added, dropped or moved.
        RetryChanged(field: HandshakeField) = "the second ClientHello changes {field}",
        /// `supported_versions` of a server can only say TLS 1.3.
        SelectedVersion(message: HandshakeMessage) =
            "the supported_versions of {message} select another version than TLS 1.3",
        /// The server has to give back the session ID of the client.
        SessionIdEcho(message: HandshakeMessage) =
            "the session ID of {message} is not that of the ClientHello",
        /// The cipher suite is none of the client's.
        UnofferedSuite(message: HandshakeMessage) =
            "{message} selects a cipher suite that was not offered",
        /// The cipher suite was offered, for the other version.
        SuiteOfTls12(message: HandshakeMessage) =
            "{message} selects a cipher suite of TLS 1.2 for TLS 1.3",
        /// Points are uncompressed here, which every peer has to be able to read.
        PointFormats(message: HandshakeMessage) =
            "the ec_point_formats of {message} leave out the uncompressed one",
        /// There is nothing to renegotiate in a first handshake.
        RenegotiatedConnection(message: HandshakeMessage) =
            "the renegotiation_info of {message} is not empty in a first handshake",
        /// A server answers with one.
        ProtocolCount(message: HandshakeMessage) =
            "{message} does not select exactly one application protocol",
        /// The application protocol is none of the client's.
        UnofferedProtocol(message: HandshakeMessage) =
            "{message} selects an application protocol that was not offered",
        /// Less than 64, or from a server more than a record can hold.
        RecordSizeLimit(message: HandshakeMessage) =
            "the record_size_limit of {message} is out of its range",
        /// That is for authentication after the handshake.
        RequestContext(message: HandshakeMessage) =
            "the certificate_request_context of {message} is not empty",
        /// Nothing but OCSP is ever asked for.
        StatusType(message: HandshakeMessage) =
            "the certificate status in {message} is not of the type OCSP",
        /// The scheme is none that this side listed.
        UnofferedScheme(message: HandshakeMessage) =
            "{message} is signed under a scheme that was not offered",
        /// The version of TLS does not have the scheme, or it is not known here.
        SchemeVersion(message: HandshakeMessage) =
            "{message} is signed under a scheme that is not known for this version of TLS",
        /// The form of an RSA key counts too: `rsa_pss_rsae_*` is only for one that is certified
        /// as `rsaEncryption`, and `rsa_pss_pss_*` for one certified as `id-RSASSA-PSS`.
        SchemeKey(message: HandshakeMessage) =
            "{message} is signed under a scheme that does not fit the key of the certificate",
    }
}

described! {
    /// A handshake message.
    HandshakeMessage {
        HelloRequest = "the HelloRequest",
        ClientHello = "the ClientHello",
        ///
        /// That is by its type. Until its random is looked at, a HelloRetryRequest is one too.
        ServerHello = "the ServerHello",
        HelloRetryRequest = "the HelloRetryRequest",
        NewSessionTicket = "the NewSessionTicket",
        EndOfEarlyData = "the EndOfEarlyData",
        EncryptedExtensions = "the EncryptedExtensions",
        Certificate = "the Certificate",
        ServerKeyExchange = "the ServerKeyExchange",
        CertificateRequest = "the CertificateRequest",
        ServerHelloDone = "the ServerHelloDone",
        CertificateVerify = "the CertificateVerify",
        ClientKeyExchange = "the ClientKeyExchange",
        Finished = "the Finished",
        CertificateStatus = "the CertificateStatus",
        KeyUpdate = "the KeyUpdate",
        CompressedCertificate = "the CompressedCertificate",
        ;
        /// Of a type that is not known here.
        Unknown(kind: u8) = "a handshake message of the type {kind}",
    }
}

described! {
    /// A part of a handshake message.
    HandshakeField {
        Body = "the body",
        LegacyVersion = "the legacy version",
        Random = "the random",
        SessionId = "the session ID",
        CipherSuites = "the list of cipher suites",
        CipherSuite = "the cipher suite",
        CompressionMethods = "the list of compression methods",
        CompressionMethod = "the compression method",
        Extensions = "the list of extensions",
        PskIdentities = "the list of PSK identities",
        PskBinders = "the list of PSK binders",
        PskBinder = "a PSK binder",
        HostName = "the host name",
        RequestContext = "the certificate_request_context",
        Certificates = "the list of certificates",
        StatusType = "the type of the certificate status",
        ResponderIds = "the list of OCSP responders",
        RequestExtensions = "the list of extensions for the OCSP request",
        StatusResponse = "the OCSP response",
        CurveType = "the type of the curve",
        Group = "the group",
        KeyShare = "the key share",
        SignatureScheme = "the signature scheme",
        Signature = "the signature",
        CertificateTypes = "the list of certificate types",
        SignatureSchemes = "the list of signature schemes",
        Authorities = "the list of certificate authorities",
        TicketLifetime = "the lifetime of the ticket",
        TicketAgeAdd = "the ticket_age_add",
        TicketNonce = "the nonce of the ticket",
        Ticket = "the ticket",
        ;
        /// What is in this extension.
        Extension(extension: ExtensionType) = "the extension {extension}",
    }
}

described! {
    /// A rule for the form of a field.
    FormRule {
        Short = "is cut short",
        CutEntry = "ends within one of its entries",
        EmptyEntry = "has an empty entry",
        Trailing = "has something behind its end",
        Empty = "is empty",
        NotEmpty = "has something in it and has to be empty",
        TooLong = "is longer than it may be",
        TooShort = "is shorter than it may be",
        Length = "does not have the length that it has to have",
        NotUtf8 = "is not UTF-8",
    }
}

described! {
    /// A rule for whether an extension is there.
    ExtensionRule {
        Missing = "is missing",
        Unasked = "answers none that was sent",
        Misplaced = "does not belong into this message",
        Twice = "is there twice",
        NotOfTls12 = "is none that is admitted there in TLS 1.2",
    }
}

described! {
    /// A rule for the public key that a peer sends for the key exchange.
    KeyShareRule {
        Length = "does not have the length that its group has",
        Form = "is not an uncompressed point",
        Point = "is not a valid point of its curve",
        NoSecret = "is a point of small order, which gives no secret",
        EncapsulationKey = "has an encapsulation key that is not valid",
    }
}

described! {
    /// A rule for records.
    RecordRule {
        FragmentLength = "a record says that it is longer than any record may be",
        PlaintextLength = "a record is longer than the 16384 bytes that plaintext may have",
        InnerPlaintextLength =
            "what a protected record holds is longer than 16385 bytes",
        NegotiatedLength = "a record is longer than the record_size_limit of this side",
        Version = "a record has another version than the one that was negotiated",
        ShortProtected = "a protected record is too short for what its cipher adds",
        NoContentType = "a protected record has no content type",
        UnknownType = "a record is of a type that is not known",
        EmptyHandshake = "a handshake record is empty",
        PlaintextHandshake = "a handshake record is not protected, though there is a key for it",
        HandshakeInterrupted = "a record of another type came within a handshake message",
        ApplicationDataWithoutKey =
            "a record of application data came before there was a key to read it",
        EarlyApplicationData = "application data came before the end of the handshake",
        AlertLength = "an alert does not have two bytes",
        AlertLevel = "an alert has a level that is not defined",
        EmptyAlert = "an alert record is empty",
        EmptyProtectedAlert = "a protected alert record of TLS 1.3 is empty",
        PlaintextAlert = "an alert is not protected, though the peer has a key for it",
        ChangeCipherSpecContent = "a ChangeCipherSpec does not have the one byte that it has to have",
        ChangeCipherSpecTurn = "a ChangeCipherSpec came at a time when none may come",
        ChangeCipherSpecTwice = "a second ChangeCipherSpec came",
        AlertInterrupted = "a ChangeCipherSpec came within an alert",
        ProtectedChangeCipherSpec = "a protected record has a ChangeCipherSpec",
        ;
        /// Nothing may follow this message in its record, since what comes next is under
        /// another key or begins anew.
        BehindMessage(message: HandshakeMessage) =
            "something follows {message} in the record that has to end with it",
    }
}

described! {
    /// The messages that could have come.
    Due {
        ClientHello = "the ClientHello",
        ServerHello = "the ServerHello",
        EncryptedExtensions = "the EncryptedExtensions",
        CertificateOrRequest = "the Certificate or a CertificateRequest",
        Certificate = "the Certificate",
        CertificateVerify = "the CertificateVerify",
        StatusOrKeyExchange = "the CertificateStatus or the ServerKeyExchange",
        ServerKeyExchange = "the ServerKeyExchange",
        HelloDoneOrRequest = "the ServerHelloDone or a CertificateRequest",
        ServerHelloDone = "the ServerHelloDone",
        ClientKeyExchange = "the ClientKeyExchange",
        Finished = "the Finished",
    }
}

described! {
    /// Why there is no version of TLS to speak with the peer.
    VersionFault {
        OpeningRecord = "the version of one of the first records is none that is accepted there",
        ClientHello = "the legacy version of the ClientHello is lower than that of TLS 1.2",
        NoTls12Offered = "the supported_versions of the client leave out TLS 1.2",
        NoTls13Offered = "the client does not offer TLS 1.3",
        ServerHello = "the version in the ServerHello is not that of TLS 1.2, which is there for TLS 1.3 too",
        ServerHello12Extension = "the ServerHello for TLS 1.2 has supported_versions",
        Tls13NotSelected = "the server did not select TLS 1.3, and nothing else was offered",
        RetryWithoutVersion = "the HelloRetryRequest does not select TLS 1.3",
    }
}

impl HandshakeMessage {
    /// By the type byte, which a HelloRetryRequest shares with the ServerHello.
    pub(crate) fn of(kind: u8) -> Self {
        use super::codec::hs_type as t;
        match kind {
            t::HELLO_REQUEST => Self::HelloRequest,
            t::CLIENT_HELLO => Self::ClientHello,
            t::SERVER_HELLO => Self::ServerHello,
            t::NEW_SESSION_TICKET => Self::NewSessionTicket,
            t::END_OF_EARLY_DATA => Self::EndOfEarlyData,
            t::ENCRYPTED_EXTENSIONS => Self::EncryptedExtensions,
            t::CERTIFICATE => Self::Certificate,
            t::SERVER_KEY_EXCHANGE => Self::ServerKeyExchange,
            t::CERTIFICATE_REQUEST => Self::CertificateRequest,
            t::SERVER_HELLO_DONE => Self::ServerHelloDone,
            t::CERTIFICATE_VERIFY => Self::CertificateVerify,
            t::CLIENT_KEY_EXCHANGE => Self::ClientKeyExchange,
            t::FINISHED => Self::Finished,
            t::CERTIFICATE_STATUS => Self::CertificateStatus,
            t::KEY_UPDATE => Self::KeyUpdate,
            t::COMPRESSED_CERTIFICATE => Self::CompressedCertificate,
            kind => Self::Unknown(kind),
        }
    }

    pub(crate) fn field(self, field: HandshakeField) -> Place {
        Place(self, field)
    }

    pub(crate) fn extension(self, extension: ExtensionType) -> Place {
        self.field(HandshakeField::Extension(extension))
    }
}

/// Where something is read. Whoever knows it says it to the reader, and it is put into the
/// error once.
#[derive(Clone, Copy)]
pub(crate) struct Place(HandshakeMessage, HandshakeField);

impl Place {
    pub(crate) fn message(self) -> HandshakeMessage {
        self.0
    }

    pub(crate) fn breaks(self, rule: FormRule) -> Error {
        ProtocolFault::Form(self.0, self.1, rule).into()
    }
}

impl From<ProtocolFault> for Error {
    fn from(fault: ProtocolFault) -> Self {
        Self::Protocol(fault)
    }
}

impl From<RecordRule> for Error {
    fn from(rule: RecordRule) -> Self {
        Self::Protocol(ProtocolFault::Record(rule))
    }
}

impl From<VersionFault> for Error {
    fn from(fault: VersionFault) -> Self {
        Self::UnsupportedVersion(fault)
    }
}

impl ProtocolFault {
    /// The alert that goes with it, whether or not one can be sent.
    pub fn alert(&self) -> AlertDescription {
        use AlertDescription as A;
        match self {
            Self::Record(rule) => rule.alert(),
            Self::CutMessage | Self::Form(..) => A::DecodeError,
            Self::Extension(_, _, rule) => match rule {
                ExtensionRule::Missing => A::MissingExtension,
                ExtensionRule::Unasked | ExtensionRule::NotOfTls12 => A::UnsupportedExtension,
                ExtensionRule::Misplaced | ExtensionRule::Twice => A::IllegalParameter,
            },
            Self::NoKeyExchange => A::MissingExtension,
            Self::ClientCertificateExtension(_) => A::UnsupportedExtension,
            Self::FinishedBeforeChange
            | Self::HelloRequestFromClient
            | Self::OutOfTurn(..)
            | Self::Repeated(_)
            | Self::AfterFinished(_)
            | Self::AfterEnd(_)
            | Self::BeforeServerFinished(_) => A::UnexpectedMessage,
            Self::NoSecureRenegotiation
            | Self::RenegotiatedConnection(_)
            | Self::SuiteOfTls12(_)
            | Self::CertificateSuite
            | Self::CertificateCurve => A::HandshakeFailure,
            Self::LegacyVersion
            | Self::CompressionMethods
            | Self::NoNullCompression
            | Self::UnknownCookie
            | Self::PaddingContent
            | Self::EarlyDataWithoutPsk
            | Self::PskOrder
            | Self::PskBinderCount
            | Self::DuplicateNameType
            | Self::DuplicateShare
            | Self::ShareOrder
            | Self::RetryChanged(_)
            | Self::RetryEarlyData
            | Self::RetryPskLost
            | Self::RetryPskLeft
            | Self::RetryShareCount
            | Self::RetryShareGroup
            | Self::DowngradeSentinel
            | Self::VersionAfterRetry
            | Self::SelectedVersion(_)
            | Self::ServerCompression
            | Self::SessionIdEcho(_)
            | Self::UnofferedSuite(_)
            | Self::UnofferedSuite12
            | Self::SuiteAfterRetry
            | Self::UnsharedGroup
            | Self::EmptyRetry
            | Self::RetryUnoffered
            | Self::RetryShared
            | Self::PointFormats(_)
            | Self::ProtocolCount(_)
            | Self::UnofferedProtocol(_)
            | Self::RecordSizeLimit(_)
            | Self::RequestContext(_)
            | Self::CrlAboveLeaf
            | Self::StatusType(_)
            | Self::CurveType
            | Self::UnofferedGroup12
            | Self::KeyShare(..)
            | Self::Pkcs1Signature
            | Self::UnofferedScheme(_)
            | Self::SchemeVersion(_)
            | Self::SchemeKey(_)
            | Self::UpdateRequest => A::IllegalParameter,
        }
    }
}

impl RecordRule {
    fn alert(self) -> AlertDescription {
        use AlertDescription as A;
        match self {
            Self::FragmentLength
            | Self::PlaintextLength
            | Self::InnerPlaintextLength
            | Self::NegotiatedLength => A::RecordOverflow,
            Self::Version => A::IllegalParameter,
            Self::ShortProtected | Self::AlertLength | Self::AlertLevel | Self::EmptyAlert => {
                A::DecodeError
            }
            Self::NoContentType
            | Self::UnknownType
            | Self::EmptyHandshake
            | Self::PlaintextHandshake
            | Self::HandshakeInterrupted
            | Self::ApplicationDataWithoutKey
            | Self::EarlyApplicationData
            | Self::EmptyProtectedAlert
            | Self::PlaintextAlert
            | Self::ChangeCipherSpecContent
            | Self::ChangeCipherSpecTurn
            | Self::ChangeCipherSpecTwice
            | Self::AlertInterrupted
            | Self::ProtectedChangeCipherSpec
            | Self::BehindMessage(_) => A::UnexpectedMessage,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ExtensionRule as E, ExtensionType as Ty, FormRule as R, HandshakeField as F,
        HandshakeMessage as M, KeyShareRule as K, ProtocolFault as P, RecordRule, VersionFault,
    };
    use crate::tls::Error;
    use alloc::string::ToString;

    #[test]
    fn a_rule_is_a_sentence_with_its_place_and_an_alert() {
        for (error, code, text) in [
            (
                M::ServerHello.field(F::SessionId).breaks(R::TooLong),
                50,
                "the session ID of the ServerHello is longer than it may be",
            ),
            (
                M::CertificateRequest
                    .extension(Ty::SIGNATURE_ALGORITHMS_CERT)
                    .breaks(R::CutEntry),
                50,
                "the extension signature_algorithms_cert (50) of the CertificateRequest ends within one of its entries",
            ),
            (
                P::Extension(M::ServerHello, Ty::KEY_SHARE, E::Missing).into(),
                109,
                "the extension key_share (51) of the ServerHello is missing",
            ),
            (
                P::Extension(M::EncryptedExtensions, Ty(0x1a1a), E::Unasked).into(),
                110,
                "the extension 6682 of the EncryptedExtensions answers none that was sent",
            ),
            (
                P::Extension(M::ServerHello, Ty::SUPPORTED_GROUPS, E::NotOfTls12).into(),
                110,
                "the extension supported_groups (10) of the ServerHello is none that is admitted there in TLS 1.2",
            ),
            (
                P::Extension(M::Certificate, Ty::KEY_SHARE, E::Misplaced).into(),
                47,
                "the extension key_share (51) of the Certificate does not belong into this message",
            ),
            (
                P::KeyShare(M::ClientKeyExchange, K::Point).into(),
                47,
                "the key share of the ClientKeyExchange is not a valid point of its curve",
            ),
            (
                P::AfterFinished(M::of(99)).into(),
                10,
                "a handshake message of the type 99 came behind the Finished of the peer",
            ),
            (
                P::SuiteOfTls12(M::HelloRetryRequest).into(),
                40,
                "the HelloRetryRequest selects a cipher suite of TLS 1.2 for TLS 1.3",
            ),
            (
                RecordRule::BehindMessage(M::Finished).into(),
                10,
                "something follows the Finished in the record that has to end with it",
            ),
            (
                RecordRule::NegotiatedLength.into(),
                22,
                "a record is longer than the record_size_limit of this side",
            ),
            (
                VersionFault::NoTls13Offered.into(),
                70,
                "the client does not offer TLS 1.3",
            ),
        ] {
            assert_eq!(error.to_string(), text);
            assert_eq!(error.alert().as_u8(), code, "{text}");
            assert_eq!(error.alert_tls12(), error.alert());
            assert_eq!(error.peer_alert(), None);
            assert!(core::error::Error::source(&error).is_none());
            if let Error::Protocol(fault) = error {
                assert_eq!(fault.alert().as_u8(), code);
            }
            #[cfg(feature = "ureq")]
            assert!(matches!(
                error.client_fault(),
                crate::tls::ClientFault::Peer
            ));
        }
    }

    #[test]
    fn a_message_is_known_by_its_type() {
        for (kind, message) in [
            (0, M::HelloRequest),
            (1, M::ClientHello),
            (2, M::ServerHello),
            (4, M::NewSessionTicket),
            (5, M::EndOfEarlyData),
            // The type that a HelloRetryRequest had in drafts.
            (6, M::Unknown(6)),
            (8, M::EncryptedExtensions),
            (11, M::Certificate),
            (12, M::ServerKeyExchange),
            (13, M::CertificateRequest),
            (14, M::ServerHelloDone),
            (15, M::CertificateVerify),
            (16, M::ClientKeyExchange),
            (20, M::Finished),
            (22, M::CertificateStatus),
            (24, M::KeyUpdate),
            (25, M::CompressedCertificate),
        ] {
            assert_eq!(M::of(kind), message);
        }
    }
}
