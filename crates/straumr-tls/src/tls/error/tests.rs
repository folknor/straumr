use super::{AlertDescription as A, Error};
use crate::signature_registry::SignatureScheme;
use crate::tls::pki::{CertificateReason as Reason, OcspRefusal, PathLimit};

/// The mark for those who do not know this type says what `peer_alert` does, whatever
/// a signer or a verifier gives as its cause.
#[test]
fn an_alert_of_the_peer_is_marked_and_nothing_else_is() {
    use crate::tls::{Offer, OfferRefused, SignerFailure, VerifierUnavailable};
    use straumr_base::SaidByPeer;

    let refused = || {
        let offer = alloc::sync::Arc::new(Offer {
            versions: crate::tls::Versions::Tls13,
            groups: alloc::vec::Vec::new(),
            first_shares: alloc::vec::Vec::new(),
            cipher_suites: alloc::vec::Vec::new(),
            signature_schemes: alloc::vec::Vec::new(),
            advice: crate::tls::plan::Advice::new(alloc::vec::Vec::new()),
        });
        Error::OfferRefused(OfferRefused::new(A::CloseNotify, offer, None))
    };
    let alert = || Error::AlertReceived(A::BadCertificate);
    for error in [alert(), refused()] {
        assert!(error.peer_alert().is_some());
        assert!(SaidByPeer::marks(&error), "{error:?}");
    }
    let nested = || std::io::Error::other(alert());
    let mark = SaidByPeer::by::<Error>;
    for error in [
        Error::SignerFailed(SignerFailure::new(alert())),
        Error::SignerFailed(SignerFailure::new(nested())),
        Error::SignerFailed(SignerFailure::new(mark())),
        Error::VerifierUnavailable(VerifierUnavailable::new(alert())),
        Error::VerifierUnavailable(VerifierUnavailable::new(nested())),
        Error::VerifierUnavailable(VerifierUnavailable::new(mark())),
        Error::Certificate(Reason::Expired.into()),
        Error::Truncated,
        Error::BadRecordMac,
        Error::FinishedInvalid,
        Error::PeerSignatureInvalid(crate::x509::Error::Rsa(
            straumr_crypto::rsa::Error::Verification,
        )),
    ] {
        assert_eq!(error.peer_alert(), None);
        assert!(!SaidByPeer::marks(&error), "{error:?}");
    }
}

/// What a peer can bring about is for debugging. What is wrong on this side is louder.
#[test]
fn the_diagnostics_tell_whose_failure_it_was() {
    use super::{InternalFault, Negotiated, TlsLimit};
    use crate::tls::SignerFailure;
    use straumr_diagnostics::{
        CertificateRejection, Level, TlsFailure as F, TlsFailureLimit, TlsMismatch,
    };
    let signer = Error::SignerFailed(SignerFailure::new(std::io::Error::other("no token")));
    for (error, expected, level) in [
        (
            Error::AlertReceived(A::UnknownCa),
            F::PeerAlert(straumr_diagnostics::TlsAlertCode(48)),
            Level::Debug,
        ),
        (
            Error::Certificate(Reason::Expired.into()),
            F::Certificate {
                index: None,
                ocsp_index: None,
                judgement: None,
                cause: CertificateRejection::Expired,
            },
            Level::Debug,
        ),
        (
            Error::NothingInCommon(Negotiated::Group),
            F::NothingInCommon(TlsMismatch::Group),
            Level::Debug,
        ),
        (
            Error::NoApplicationProtocol,
            F::NothingInCommon(TlsMismatch::Protocol),
            Level::Debug,
        ),
        (
            Error::Limit(TlsLimit::ClientHello),
            F::Limit(TlsFailureLimit::ClientHello),
            Level::Debug,
        ),
        (Error::Truncated, F::Truncated, Level::Debug),
        (signer, F::Signer, Level::Warn),
        (Error::NoVerificationTime, F::NoTime, Level::Warn),
        (Error::OwnSignatureInvalid, F::OwnSignature, Level::Error),
        (
            Error::Internal(InternalFault::MissingEmsOffer),
            F::Internal,
            Level::Error,
        ),
    ] {
        let told = error.diagnostic();
        assert_eq!((told, told.level()), (expected, level), "{error:?}");
    }
}

/// Could not check is not refused, and nobody but the end of the transport is an end.
#[test]
fn the_kind_of_an_io_error_blames_no_peer_for_this_side() {
    use super::Negotiated;
    use crate::tls::{SignerFailure, VerifierUnavailable};
    use std::io::ErrorKind::{InvalidData, Other, UnexpectedEof};
    use straumr_crypto::rng::RngError;
    use straumr_diagnostics::{Level, TlsFailureClass};
    for (error, kind) in [
        (Error::Truncated, UnexpectedEof),
        (Error::AlertReceived(A::CloseNotify), InvalidData),
        (Error::Certificate(Reason::Expired.into()), InvalidData),
        (Error::NothingInCommon(Negotiated::Group), InvalidData),
        (Error::BadRecordMac, InvalidData),
        (Error::NotTls, InvalidData),
        (Error::CertificateRequired, InvalidData),
        (Error::ExtendedMasterSecretRequired, InvalidData),
        (Error::SignerFailed(SignerFailure::new("no token")), Other),
        (Error::OwnSignatureInvalid, Other),
        (Error::Entropy(RngError::Unavailable), Other),
        (Error::NoVerificationTime, Other),
        (
            Error::VerifierUnavailable(VerifierUnavailable::new("busy")),
            Other,
        ),
        (Error::ManualSignatureRequired, Other),
        (Error::MissingServerName, Other),
        (Error::UnsupportedKeyType, Other),
        (Error::OutputQueued, Other),
        (Error::InappropriateState, Other),
        (Error::OutputBufferFull, Other),
    ] {
        // Whatever is louder than debug is about this side.
        let told = error.diagnostic();
        assert!(told.level() == Level::Debug || told.class() == TlsFailureClass::Local);
        let io = error.clone().into_io();
        assert_eq!(io.kind(), kind, "{error:?}");
        assert_eq!(Error::of(&io), Some(&error));
    }
}

#[test]
fn unsupported_scheme_names_known_codes() {
    use alloc::string::ToString;

    let known = Error::UnsupportedSignatureScheme(SignatureScheme::RSA_PSS_RSAE_SHA256);
    assert!(known.to_string().ends_with("RSA_PSS_RSAE_SHA256 (0x0804)"));
    let unknown = Error::UnsupportedSignatureScheme(SignatureScheme::numbered(0xffff));
    assert!(unknown.to_string().ends_with("0xffff"));
}

#[test]
fn local_failures_keep_their_alerts() {
    use super::{ExporterFault as E, InternalFault as I};
    for (error, code) in [
        (Error::Internal(I::SessionIdLength), 40),
        (Error::Internal(I::CipherSuitesLength), 40),
        (Error::Internal(I::ExtensionLength), 40),
        (Error::Internal(I::ExtensionsLength), 40),
        (Error::Internal(I::AlpnNameLength), 40),
        (Error::Internal(I::AlpnListLength), 40),
        (Error::Internal(I::ServerNameLength), 40),
        (Error::Internal(I::UnsupportedGroup), 40),
        (Error::Internal(I::MissingEmsOffer), 47),
        (Error::Internal(I::MissingTrafficSecrets), 47),
        (Error::Internal(I::MissingApplicationEpoch), 10),
        (Error::Internal(I::KeyExchangeCurve), 47),
        (Error::Internal(I::SchemeWithoutVerifier), 47),
        (Error::Internal(I::UnreadExtension), 47),
        (Error::Internal(I::MissingRecordSizeLimit), 110),
        (Error::Internal(I::RecordLength), 22),
        (
            Error::Internal(I::RecordSeal(
                straumr_crypto::cipher::AeadLengthError::Payload(0),
            )),
            22,
        ),
        (Error::Exporter(E::ReservedLabel), 47),
        (Error::Exporter(E::ContextLength), 47),
        (Error::Exporter(E::OutputLength), 47),
        (Error::Exporter(E::LabelLength), 47),
        (
            Error::RsaSigning(straumr_crypto::rsa::Error::MessageTooLong),
            40,
        ),
    ] {
        assert_eq!(error.alert().as_u8(), code);
        assert_eq!(error.alert_tls12(), error.alert());
        assert_eq!(error.peer_alert(), None);
        assert!(
            !core::error::Error::source(&error)
                .is_some_and(<dyn core::error::Error>::is::<straumr_base::SaidByPeer>)
        );
        assert_eq!(error.into_io().kind(), std::io::ErrorKind::Other);
    }
}

/// Each limit has the alert that its refusal had when it had no name, and the numbers of
/// its sentence are those of the engines.
#[test]
fn a_limit_says_which_it_is() {
    use super::TlsLimit as L;
    use alloc::string::ToString;
    for (limit, code, peer, about, number) in [
        (L::ClientHello, 50, true, "ClientHello is", Some("65536")),
        (L::VersionSelection, 50, true, "version", Some("65536")),
        (L::Extensions, 50, true, "extensions", Some("64")),
        (
            L::CertificateMessage(2048),
            46,
            true,
            "max_certificate_message",
            Some("2048"),
        ),
        (
            L::HandshakeMessage,
            50,
            true,
            "handshake message",
            Some("131072"),
        ),
        (L::RetryCookie, 47, true, "cookie", Some("8192")),
        (L::EarlyDataSkip, 20, true, "do not open", Some("32768")),
        (
            L::EarlyDataSkipAfterRetry,
            10,
            true,
            "second ClientHello",
            Some("32768"),
        ),
        (L::QuietMessages, 47, true, "messages without", Some("1024")),
        (
            L::EmptyApplicationRecords,
            47,
            true,
            "empty application",
            Some("32"),
        ),
        (L::ConsecutiveKeyUpdates, 47, true, "in a row", Some("64")),
        (L::QuietBytes, 80, true, "bytes of TLS", Some("1048576")),
        (
            L::UnreadPlaintext,
            80,
            false,
            "received plaintext",
            Some("4194304"),
        ),
        (L::WriteKeyRecords(27), 80, false, "write key", Some("27")),
        (
            L::ReadKeyRecords,
            80,
            false,
            "sequence number",
            Some("18446744073709551615"),
        ),
        (
            L::SentKeyUpdates,
            80,
            false,
            "this side has sent",
            Some("281474976710655"),
        ),
    ] {
        let error = Error::Limit(limit);
        assert_eq!(error.alert().as_u8(), code, "{limit:?}");
        assert_eq!(error.alert_tls12(), error.alert());
        assert_eq!(error.peer_alert(), None);
        assert!(core::error::Error::source(&error).is_none());
        let said = error.to_string();
        assert!(said.contains(about), "{limit:?}: {said}");
        let found = said.split(' ').find(|word| word.parse::<u64>().is_ok());
        assert_eq!(found, number, "{said}");
        let kind = if peer {
            std::io::ErrorKind::InvalidData
        } else {
            std::io::ErrorKind::Other
        };
        assert_eq!(error.into_io().kind(), kind, "{limit:?}");
    }
}

#[test]
fn a_failed_seal_keeps_its_cause() {
    use straumr_crypto::cipher::AeadLengthError;
    let error = Error::Internal(super::InternalFault::RecordSeal(AeadLengthError::Payload(
        0,
    )));
    let cause = core::error::Error::source(&error).unwrap();
    assert_eq!(cause.downcast_ref(), Some(&AeadLengthError::Payload(0)));
}

#[test]
fn shared_failure_alerts() {
    for (error, code) in [
        (Error::NotTls, 10),
        (Error::ExtendedMasterSecretRequired, 40),
        (Error::FinishedInvalid, 51),
        (
            Error::PeerSignatureInvalid(crate::x509::Error::Rsa(
                straumr_crypto::rsa::Error::Verification,
            )),
            51,
        ),
        (Error::NoVerificationTime, 80),
        (Error::OutputBufferFull, 80),
        (Error::UnsupportedKeyType, 80),
        (Error::OwnSignatureInvalid, 80),
        (Error::ManualSignatureRequired, 80),
        (
            Error::UnsupportedSignatureScheme(SignatureScheme::numbered(0xffff)),
            80,
        ),
        (Error::InappropriateFallback, 86),
    ] {
        assert_eq!(error.alert(), A::from_u8(code));
        assert_eq!(error.alert().as_u8(), code);
        assert_eq!(error.alert_tls12(), error.alert());
        assert_eq!(error.certificate(), None);
    }
    assert_eq!(Error::CertificateRequired.alert(), A::CertificateRequired);
    assert_eq!(
        Error::CertificateRequired.alert_tls12(),
        A::HandshakeFailure
    );
}

#[test]
fn built_in_refusals_have_these_alerts() {
    for (reason, code) in [
        (Reason::Limit(PathLimit::Signatures), 42),
        (Reason::Purpose, 42),
        (Reason::NameMismatch, 42),
        (Reason::Revoked, 44),
        (Reason::Expired, 45),
        (Reason::UnknownIssuer, 48),
        (Reason::SelfSigned, 48),
        (Reason::OcspResponse(OcspRefusal::StatusUnknown), 113),
    ] {
        let error = Error::Certificate(reason.into());
        assert_eq!(error.alert().as_u8(), code, "{error:?}");
        assert_eq!(error.certificate().unwrap().alert(), error.alert());
    }
    // A verifier's `certificate_required` is its own choice.
    let chosen = crate::tls::CertificateError::new(Reason::Verifier { code: None })
        .with_alert(A::CertificateRequired);
    assert_eq!(
        Error::Certificate(chosen).alert_tls12(),
        A::CertificateRequired
    );
}

#[test]
fn descriptions_preserve_wire_codes() {
    use crate::tls::ProtocolVersion;
    use alloc::format;

    for code in 0..=u8::MAX {
        assert_eq!(A::from_u8(code).as_u8(), code);
    }
    assert_eq!(format!("{}", A::UnknownCa), "unknown_ca (48)");
    assert!(format!("{}", Error::AlertReceived(A::UnknownCa)).ends_with("unknown_ca (48)"));
    assert_eq!(format!("{}", A::from_u8(115)), "unknown (115)");
    for code in 0..=u16::MAX {
        assert_eq!(ProtocolVersion::from_u16(code).as_u16(), code);
    }
    assert_eq!(format!("{}", ProtocolVersion::TLSv1_3), "TLS 1.3 (0x0304)");
}

#[test]
fn refused_offers_keep_retry_and_first_share_details() {
    use super::{OfferRefused, RetryRequest};
    use crate::tls::{NamedGroup, Offer};
    use straumr_diagnostics::{TlsFailure, TlsRetry};
    let group = NamedGroup::X25519;
    let refusal = |shares, retry| {
        Error::OfferRefused(OfferRefused::new(
            A::HandshakeFailure,
            alloc::sync::Arc::new(Offer {
                versions: crate::tls::Versions::Tls13,
                groups: vec![group],
                first_shares: shares,
                cipher_suites: vec![],
                signature_schemes: vec![],
                advice: crate::tls::plan::Advice::new(alloc::vec::Vec::new()),
            }),
            retry,
        ))
    };
    let first = refusal(vec![group], None);
    assert!(format!("{first}").len() < 150);
    assert_ne!(format!("{first:#}"), format!("{:#}", refusal(vec![], None)));
    let cookie = refusal(vec![], Some(RetryRequest::Cookie));
    let requested = refusal(
        vec![],
        Some(RetryRequest::Group {
            group,
            cookie: true,
        }),
    );
    assert!(matches!(
        cookie.diagnostic(),
        TlsFailure::OfferRefused {
            retry: Some(TlsRetry::Cookie),
            ..
        }
    ));
    assert!(
        matches!(requested.diagnostic(), TlsFailure::OfferRefused {retry: Some(TlsRetry::Group { group: code, cookie: true }),..} if code.0 == group.codepoint())
    );
}
