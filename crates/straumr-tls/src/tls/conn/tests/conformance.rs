use crate::tls::Offer;
use crate::tls::codec::{CertificateFormat, CertificateList};
use crate::tls::conn::records;
use crate::tls::{
    Error, ExtensionRule, FormRule, HandshakeMessage as Message, ProtocolFault, Versions,
    codec::{ExtensionType, SignatureScheme, extension as ext},
};
use alloc::vec;

fn why_limit() -> Error {
    let limit = crate::tls::PathLimit::CertificateCount;
    Error::Certificate(crate::tls::CertificateReason::Limit(limit).into())
}

#[test]
fn chain_limit_matches_path_builder() {
    let limit = crate::tls::pki::MAX_CERTIFICATE_ENTRIES;
    assert_eq!(limit, 64);
    assert_eq!(limit, crate::tls::pki::limits::VERIFY_LIMITS.certificates);
    for count in [17, limit - 1, limit, limit + 1] {
        let mut results = vec![];
        for tls13 in [false, true] {
            let mut msg = if tls13 { vec![0] } else { vec![] };
            let entry: &[u8] = if tls13 {
                &[0, 0, 1, 42, 0, 0]
            } else {
                &[0, 0, 1, 42]
            };
            let bytes = entry.repeat(count);
            msg.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes()[1..]);
            msg.extend(bytes);
            if tls13 {
                results.push(
                    CertificateList::decode(
                        &msg,
                        CertificateFormat::Tls13(crate::tls::Role::Server),
                    )
                    .map(|c| c.len()),
                );
                results.push(
                    CertificateList::decode(
                        &msg,
                        CertificateFormat::Tls13(crate::tls::Role::Client),
                    )
                    .map(|c| c.len()),
                );
            } else {
                results.push(
                    CertificateList::decode(
                        &msg,
                        CertificateFormat::Tls12(crate::tls::Role::Server),
                    )
                    .map(|c| c.len()),
                );
            }
        }
        for actual in results {
            assert_eq!(
                actual,
                if count <= limit {
                    Ok(count)
                } else {
                    Err(why_limit())
                }
            );
        }
    }
}

#[test]
fn receive_limits_and_progress() {
    use crate::tls::TlsLimit as L;
    use crate::tls::limits::{MAX_EMPTY_RECORDS, MAX_QUIET_MESSAGES};
    let empty = u16::from(MAX_EMPTY_RECORDS.max());
    let quiet = MAX_QUIET_MESSAGES.max();
    assert_eq!((empty, quiet), (32, 1024));
    let mut budget = records::ReceiveBudget::default();
    for _ in 0..empty {
        budget.account(0, 0).unwrap();
    }
    let over = |limit| Err(Error::Limit(limit));
    assert_eq!(budget.account(0, 0), over(L::EmptyApplicationRecords));
    budget.account(0, 1).unwrap();
    for _ in 0..quiet {
        budget.control().unwrap();
    }
    assert_eq!(budget.control(), over(L::QuietMessages));
    // An empty record that is one too many for both is charged as a message first.
    budget.account(0, 1).unwrap();
    for _ in 0..quiet - empty {
        budget.control().unwrap();
    }
    for _ in 0..empty {
        budget.account(0, 0).unwrap();
    }
    assert_eq!(budget.account(0, 0), over(L::QuietMessages));
    let limit = crate::tls::limits::MAX_PENDING_PLAINTEXT.max();
    budget.account(limit - 1, 1).unwrap();
    budget.account(limit, 0).unwrap();
    assert_eq!(budget.account(limit, 1), over(L::UnreadPlaintext));
}

#[test]
fn signature_lists_have_distinct_scopes() {
    let common = crate::tls::opts::EngineCommon::default();
    let [v13, v12, spanning] = [Versions::Tls13, Versions::Tls12, Versions::Both]
        .map(|versions| Offer::of_defaults(&common, versions));
    let (v13, both, chain) = (
        v13.signature_schemes,
        spanning.signature_schemes,
        v13.advice.list().unwrap(),
    );
    assert_eq!(v12.signature_schemes, both);
    for scheme in [
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
    ] {
        assert!(!v13.contains(&scheme));
        assert!(both.contains(&scheme));
        assert!(chain.contains(&scheme));
    }
    assert!(!both.contains(&SignatureScheme::RSA_PKCS1_SHA512));
    assert!(chain.contains(&SignatureScheme::RSA_PKCS1_SHA512));
    let groups = Message::ClientHello.extension(ExtensionType::SUPPORTED_GROUPS);
    assert_eq!(
        ext::parse_supported_groups(&[0, 0], Message::ClientHello),
        Err(groups.breaks(FormRule::Empty))
    );
    let list = Message::ClientHello.extension(ExtensionType::SIGNATURE_ALGORITHMS);
    assert_eq!(
        ext::parse_signature_algorithms(&[0, 0], list),
        Err(list.breaks(FormRule::Empty))
    );
    let twice = ProtocolFault::Extension(
        Message::CertificateRequest,
        ExtensionType::numbered(0xff05),
        ExtensionRule::Twice,
    );
    assert_eq!(
        crate::tls::codec::parse_certificate_request_13(&[
            0, 0, 16, 0, 13, 0, 4, 0, 2, 4, 3, 0xff, 5, 0, 0, 0xff, 5, 0, 0
        ])
        .err(),
        Some(twice.into())
    );
}
