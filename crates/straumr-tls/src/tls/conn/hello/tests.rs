use super::*;

/// Whoever confirms a limit has nothing of it but what is kept here, so that has to be what
/// the hello says.
#[test]
fn the_limit_that_is_kept_is_the_one_that_was_sent() {
    use super::super::{ClientConnection, ClientConnection12};
    use crate::tls::connection::tests::fixtures::{V12, V13, client_offering};
    use crate::tls::{RootCertStore, config::compile::CompiledClient};
    let mut rng = straumr_test_crypto::drbg(b"limits", b"nonce");
    let limits = [64, 512, 16384, 16385].map(|n| RecordSizeLimit::new(n).unwrap());
    for versions in [&[V12][..], &[V13], &[V13, V12]] {
        for limit in [None].into_iter().chain(limits.map(Some)) {
            let target = client_offering(versions, RootCertStore::new());
            let target = match limit {
                Some(limit) => target.record_size_limit(limit),
                None => target,
            };
            let target = target.build().unwrap();
            let engines = CompiledClient::clone(&target.engines);
            let name = target.server_name.clone();
            let offer = if versions == [V12] {
                let made = ClientConnection12::prepare(engines, name, &mut rng);
                made.unwrap().1.offer
            } else {
                let made = ClientConnection::prepare(engines, name, &mut rng);
                made.unwrap().1.offer
            };
            if limit.is_some() {
                assert_eq!(offer.limit, limit);
            }
            let sent = ext::find(offer.extensions(), ExtensionType::RECORD_SIZE_LIMIT);
            let sent = sent.map(|body| u16::from_be_bytes(body.try_into().unwrap()));
            let kept = offer.limit.map(|limit| limit.announced(versions[0]));
            assert_eq!(sent, kept, "{versions:?} {limit:?}");
        }
    }
}
