use crate::signature_registry::Use;
use crate::tls::codec::{CertificateFormat, CertificateList};
use crate::tls::conn::records;
use crate::tls::{
    Error, Versions,
    codec::{SignatureScheme, extension as ext},
};
use alloc::vec;

fn why_limit() -> Error {
    let limit = crate::tls::PathLimit::CertificateCount;
    Error::Certificate(crate::tls::CertificateReason::Limit(limit).into())
}

#[test]
fn chain_limit_matches_path_builder() {
    for count in [17, 64, 65] {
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
                    CertificateList::decode(&msg, CertificateFormat::Tls13Server).map(|c| c.len()),
                );
                results.push(
                    CertificateList::decode(&msg, CertificateFormat::Tls13Client).map(|c| c.len()),
                );
            } else {
                results
                    .push(CertificateList::decode(&msg, CertificateFormat::Tls12).map(|c| c.len()));
            }
        }
        for actual in results {
            assert_eq!(
                actual,
                if count <= 64 {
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
    let mut budget = records::ReceiveBudget::default();
    for _ in 0..32 {
        budget.account(0, 0).unwrap();
    }
    assert_eq!(budget.account(0, 0), Err(Error::PeerFlood));
    budget.account(0, 1).unwrap();
    for _ in 0..1024 {
        budget.control().unwrap();
    }
    assert_eq!(budget.control(), Err(Error::PeerFlood));
    let limit = crate::tls::limits::MAX_PENDING_PLAINTEXT;
    budget.account(limit - 1, 1).unwrap();
    budget.account(limit, 0).unwrap();
    assert_eq!(budget.account(limit, 1), Err(Error::PlaintextBufferFull));
}

#[test]
fn signature_lists_have_distinct_scopes() {
    let policy = crate::signature_registry::SignaturePolicy::modern();
    let v13 = policy.schemes(Versions::Tls13, Use::Handshake);
    let both = policy.schemes(Versions::Both, Use::Handshake);
    assert_eq!(policy.schemes(Versions::Tls12, Use::Handshake), both);
    let chain = ext::certificate_schemes(&policy, Versions::Tls13).1;
    let chain = ext::parse_signature_algorithms(&chain).unwrap();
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
    assert!(ext::parse_supported_groups(&[0, 0]).is_err());
    assert!(ext::parse_signature_algorithms(&[0, 0]).is_err());
    assert!(
        crate::tls::conn::peer::parse_certificate_request_13(&[
            0, 0, 16, 0, 13, 0, 4, 0, 2, 4, 3, 0xff, 5, 0, 0, 0xff, 5, 0, 0
        ])
        .is_err()
    );
}
