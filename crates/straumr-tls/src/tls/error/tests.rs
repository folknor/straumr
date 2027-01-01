use super::{AlertDescription as A, Error};
use crate::signature_registry::SignatureScheme;
use straumr_pki::{CertificateReason as Reason, OcspRefusal, PathLimit};

fn refused() -> Error {
    use crate::tls::{Offer, OfferRefused};
    let offer = alloc::sync::Arc::new(Offer {
        versions: crate::tls::Versions::Tls13,
        groups: crate::tls::plan::Groups::new(&[], crate::tls::Versions::Tls13),
        first_shares: alloc::vec::Vec::new(),
        cipher_suites: alloc::vec::Vec::new(),
        signature_schemes: alloc::vec::Vec::new(),
        advice: crate::tls::plan::Advice::new(alloc::vec::Vec::new()),
    });
    Error::OfferRefused(OfferRefused::new(A::CloseNotify, offer, None))
}

/// One of each variant at least.
fn every_error() -> alloc::vec::Vec<Error> {
    use super::{ExporterFault, InternalFault, Mismatch, TlsLimit};
    use crate::model::TlsWorkerFailure;
    use crate::signature_registry::AlgorithmId;
    use crate::tls::{ProtocolFault, SignerFailure, VerifierUnavailable, VersionFault};
    use straumr_crypto::{mldsa, rng::RngError, rsa};

    let scheme = SignatureScheme::RSA_PSS_RSAE_SHA256;
    vec![
        Error::Internal(InternalFault::HandshakeState),
        Error::Exporter(ExporterFault::Ended),
        Error::RsaSigning(rsa::SignError::BlindingExhausted),
        Error::MlDsaSigning(mldsa::SignError::Search(
            straumr_crypto::mldsa::Search::Candidate,
        )),
        Error::WriteRefused(super::WriteLimit::Records(27)),
        Error::Limit(TlsLimit::RetryCookie),
        Error::Limit(TlsLimit::QuietBytes),
        Error::Limit(TlsLimit::UnreadPlaintext),
        Error::Limit(TlsLimit::WriteKeyRecords(27)),
        Error::Limit(TlsLimit::ReadKeyRecords),
        Error::Limit(TlsLimit::SentKeyUpdates),
        Error::Protocol(ProtocolFault::PaddingContent),
        Error::BadRecordMac,
        Error::NothingInCommon(Mismatch::Group),
        refused(),
        Error::UnsupportedVersion(VersionFault::NoTls13Offered),
        Error::Certificate(Reason::Expired.into()),
        Error::VerifierUnavailable(VerifierUnavailable::new("busy")),
        Error::Worker(TlsWorkerFailure::Lost),
        Error::DisallowedSignature {
            scheme,
            algorithm: AlgorithmId::Pkcs1Sha256,
        },
        Error::Truncated,
        Error::OutputQueued,
        Error::AlertReceived(A::UnknownCa),
        Error::InappropriateState,
        Error::HandshakeCancelled,
        Error::InappropriateFallback,
        Error::NoApplicationProtocol,
        Error::FinishedInvalid,
        Error::PeerSignatureInvalid(crate::x509::Error::Rsa(rsa::VerifyError::Verification)),
        Error::CertificateRequired,
        Error::NoVerificationTime,
        Error::MissingServerName,
        Error::EcdsaSigning(straumr_crypto::rng::NonceExhausted),
        Error::ScalarExhausted,
        Error::Entropy(RngError::Entropy(
            straumr_base::entropy::EntropyError::Unavailable,
        )),
        Error::SignerFailed(SignerFailure::new("no token")),
        Error::OwnSignatureInvalid,
        Error::ManualSignatureRequired,
        Error::UnsupportedKeyType,
        Error::UnsupportedSignatureScheme(scheme),
        Error::ExtendedMasterSecretRequired,
        Error::OutputBufferFull,
        Error::NotTls,
    ]
}

/// `WithCauses` prints each link, so none may have the text of the one before it.
#[test]
fn no_error_repeats_itself_as_its_cause() {
    use crate::tls::{ConfigError, PeerCheckError, ReferenceNameError};
    let config = ConfigError::InvalidServerName(ReferenceNameError::InvalidDns);
    let check = PeerCheckError::Certificate(Reason::Expired.into());
    let hello = crate::tls::RejectedHello {
        error: Error::Entropy(straumr_crypto::rng::RngError::Entropy(
            straumr_base::entropy::EntropyError::Unavailable,
        )),
        outgoing: vec![],
    };
    let mut errors: alloc::vec::Vec<alloc::boxed::Box<dyn core::error::Error>> =
        vec![config.into(), check.into(), hello.into()];
    errors.extend(every_error().into_iter().map(Into::into));
    for error in errors {
        let mut link = &*error;
        while let Some(cause) = link.source() {
            assert_ne!(format!("{link}"), format!("{cause}"), "{error:?}");
            link = cause;
        }
    }
}

/// The diagnostics must agree with the TLS classification. An alert must not
/// blame the peer for what the class lays to this side.
#[test]
fn a_failure_of_this_side_is_told_to_the_peer_as_an_internal_error() {
    use super::TlsLimit;
    use crate::model::TlsFailureClass as Class;
    // Without a wildcard, so that a new variant is missed here. It belongs in the list above too.
    let place = |error: &Error| match error {
        Error::Internal(_) => 0,
        Error::Exporter(_) => 1,
        Error::RsaSigning(_) => 2,
        Error::MlDsaSigning(_) => 3,
        Error::Limit(_) => 4,
        Error::Protocol(_) => 5,
        Error::BadRecordMac => 6,
        Error::NothingInCommon(_) => 7,
        Error::OfferRefused(_) => 8,
        Error::UnsupportedVersion(_) => 9,
        Error::Certificate(_) => 10,
        Error::VerifierUnavailable(_) => 11,
        Error::Worker(_) => 12,
        Error::DisallowedSignature { .. } => 13,
        Error::Truncated => 14,
        Error::OutputQueued => 15,
        Error::AlertReceived(_) => 16,
        Error::InappropriateState => 17,
        Error::InappropriateFallback => 18,
        Error::NoApplicationProtocol => 19,
        Error::FinishedInvalid => 20,
        Error::PeerSignatureInvalid(_) => 21,
        Error::CertificateRequired => 22,
        Error::NoVerificationTime => 23,
        Error::MissingServerName => 24,
        Error::Entropy(_) => 25,
        Error::SignerFailed(_) => 26,
        Error::OwnSignatureInvalid => 27,
        Error::ManualSignatureRequired => 28,
        Error::UnsupportedKeyType => 29,
        Error::UnsupportedSignatureScheme(_) => 30,
        Error::ExtendedMasterSecretRequired => 31,
        Error::OutputBufferFull => 32,
        Error::NotTls => 33,
        Error::WriteRefused(_) => 34,
        Error::HandshakeCancelled => 35,
        Error::ScalarExhausted => 36,
        Error::EcdsaSigning(_) => 37,
    };
    let mut seen = [false; 38];
    for error in every_error() {
        seen[place(&error)] = true;
        assert_eq!(error.diagnostic().class(), error.class());
        let expected = match error.class() {
            Class::Local | Class::Truncated => true,
            // An alert is not answered with another, and so much that says nothing breaks no rule.
            Class::Peer => {
                error.peer_alert().is_some() || error == Error::Limit(TlsLimit::QuietBytes)
            }
        };
        use crate::tls::{Disposition, ProtocolVersion};
        for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
            let reply = error.reply(version);
            assert_eq!(reply.is_some(), error.disposition() == Disposition::Failed);
            if let Some(alert) = reply {
                assert_eq!(
                    alert,
                    match version {
                        ProtocolVersion::TLSv1_2 => error.alert_tls12(),
                        ProtocolVersion::TLSv1_3 => error.alert(),
                    }
                );
            }
        }
        let internal = error.alert() == A::InternalError;
        assert_eq!(internal, expected, "{error:?}");
    }
    assert!(seen.iter().all(|&seen| seen), "{seen:?}");
}

/// The mark for those who do not know this type says what `peer_alert` does, whatever
/// a signer or a verifier gives as its cause.
#[test]
fn an_alert_of_the_peer_is_marked_and_nothing_else_is() {
    use crate::tls::{SignerFailure, VerifierUnavailable};
    use straumr_base::SaidByPeer;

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
            straumr_crypto::rsa::VerifyError::Verification,
        )),
    ] {
        assert_eq!(error.peer_alert(), None);
        assert!(!SaidByPeer::marks(&error), "{error:?}");
    }
}

/// What a peer can bring about is for debugging. What is wrong on this side is louder.
#[test]
fn the_diagnostics_tell_whose_failure_it_was() {
    use super::{InternalFault, Mismatch, TlsLimit};
    use crate::model::TlsFailure as F;
    use crate::tls::CertificateRejection;
    use crate::tls::SignerFailure;
    use straumr_diagnostics::Level;

    let signer = Error::SignerFailed(SignerFailure::new(std::io::Error::other("no token")));
    for (error, expected, level) in [
        (
            Error::AlertReceived(A::UnknownCa),
            F::PeerAlert(crate::tls::AlertDescription::UnknownCa),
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
            Error::NothingInCommon(Mismatch::Group),
            F::NothingInCommon(Mismatch::Group),
            Level::Debug,
        ),
        (
            Error::NoApplicationProtocol,
            F::NoApplicationProtocol,
            Level::Debug,
        ),
        (
            Error::Limit(TlsLimit::ClientHello),
            F::Limit(TlsLimit::ClientHello),
            Level::Debug,
        ),
        (Error::Truncated, F::Truncated, Level::Debug),
        (signer, F::Signer, Level::Warn),
        (Error::NoVerificationTime, F::NoTime, Level::Warn),
        (Error::OwnSignatureInvalid, F::OwnSignature, Level::Error),
        (
            Error::Internal(InternalFault::HandshakeState),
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
    use super::Mismatch;
    use crate::model::TlsFailureClass;
    use crate::tls::{SignerFailure, VerifierUnavailable};
    use std::io::ErrorKind::{InvalidData, Other, UnexpectedEof};
    use straumr_crypto::rng::RngError;
    use straumr_diagnostics::Level;
    for (error, kind) in [
        (Error::Truncated, UnexpectedEof),
        (Error::AlertReceived(A::CloseNotify), InvalidData),
        (Error::Certificate(Reason::Expired.into()), InvalidData),
        (Error::NothingInCommon(Mismatch::Group), InvalidData),
        (Error::BadRecordMac, InvalidData),
        (Error::NotTls, InvalidData),
        (Error::CertificateRequired, InvalidData),
        (Error::ExtendedMasterSecretRequired, InvalidData),
        (Error::SignerFailed(SignerFailure::new("no token")), Other),
        (Error::OwnSignatureInvalid, Other),
        (
            Error::Entropy(RngError::Entropy(
                straumr_base::entropy::EntropyError::Unavailable,
            )),
            Other,
        ),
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
    use crate::model::{TlsFailure, TlsFailureClass};
    for (error, code) in [
        (Error::Internal(I::HandshakeState), 80),
        (Error::Internal(I::RecordEpoch), 80),
        (Error::Internal(I::OpeningBuffer), 80),
        (Error::Internal(I::MissingKeyShare), 80),
        (Error::Internal(I::MissingEphemeral), 80),
        (Error::Internal(I::MissingSigner), 80),
        (Error::Internal(I::ExternalSigner12), 80),
        (Error::Internal(I::SigningMode), 80),
        (Error::Internal(I::FirstShares), 80),
        (Error::Internal(I::SessionIdLength), 80),
        (Error::Internal(I::CipherSuitesLength), 80),
        (Error::Internal(I::ExtensionLength), 80),
        (Error::Internal(I::ExtensionsLength), 80),
        (Error::Internal(I::ServerNameLength), 80),
        (Error::Internal(I::RecordLength), 80),
        (
            Error::Internal(I::RecordSeal(
                straumr_crypto::cipher::AeadLengthError::Payload(0),
            )),
            80,
        ),
        (
            Error::MlDsaSigning(straumr_crypto::mldsa::SignError::Search(
                straumr_crypto::mldsa::Search::Candidate,
            )),
            80,
        ),
        (
            Error::SignerFailed(crate::tls::SignerFailure::new(std::io::Error::other(
                "device",
            ))),
            80,
        ),
        (Error::Exporter(E::ReservedLabel), 80),
        (Error::Exporter(E::ContextLength), 80),
        (Error::Exporter(E::OutputLength), 80),
        (Error::Exporter(E::LabelLength), 80),
        (
            Error::RsaSigning(straumr_crypto::rsa::SignError::PssCapacity {
                available: 64,
                digest: 32,
                salt: 32,
            }),
            80,
        ),
    ] {
        let diagnostic = error.diagnostic();
        assert_eq!(diagnostic.class(), TlsFailureClass::Local);
        match &error {
            Error::Internal(_) => assert_eq!(diagnostic, TlsFailure::Internal),
            Error::EcdsaSigning(_)
            | Error::MlDsaSigning(_)
            | Error::RsaSigning(_)
            | Error::SignerFailed(_) => {
                assert_eq!(diagnostic, TlsFailure::Signer);
            }
            _ => assert_eq!(diagnostic, TlsFailure::Misuse),
        }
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
                straumr_crypto::rsa::VerifyError::Verification,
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
        let wire = crate::tls::codec::VersionCode::from_u16(code);
        assert_eq!(wire.as_u16(), code);
        assert_eq!(
            wire.supported().map(ProtocolVersion::as_u16),
            matches!(code, 0x0303 | 0x0304).then_some(code)
        );
    }
    assert_eq!(format!("{}", ProtocolVersion::TLSv1_3), "TLS 1.3 (0x0304)");
}

#[test]
fn refused_offers_keep_retry_and_first_share_details() {
    use super::{OfferRefused, RetryRequest};
    use crate::model::TlsFailure;
    use crate::tls::{NamedGroup, Offer};
    let group = NamedGroup::X25519;
    let refusal = |shares, retry| {
        Error::OfferRefused(OfferRefused::new(
            A::HandshakeFailure,
            alloc::sync::Arc::new(Offer {
                versions: crate::tls::Versions::Tls13,
                groups: crate::tls::plan::Groups::new(&[group], crate::tls::Versions::Tls13),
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
            retry: Some(crate::tls::RetryRequest::Cookie),
            ..
        }
    ));
    assert!(
        matches!(requested.diagnostic(), TlsFailure::OfferRefused {retry: Some(crate::tls::RetryRequest::Group { group: code, cookie: true }),..} if code == group)
    );
}
