//! What a client of TLS 1.2 holds. What it does is tested as a connection.
use super::*;
use crate::tls::NamedGroup;
use crate::tls::RootCertStore;
use crate::tls::codec::{CipherSuite, ServerRandom, hs_type};
use crate::tls::conn::{Start, Started};
use crate::tls::connection::tests::fixtures::*;

#[test]
fn generates_only_offered_ephemerals() {
    let mut rng = straumr_test_crypto::drbg(b"groups", b"nonce");
    let keys =
        Ephemerals::try_generate(&mut rng, &[NamedGroup::Secp384r1.tls12().unwrap()]).unwrap();
    let groups: Vec<_> = keys.0.iter().map(|(group, _)| *group).collect();
    assert_eq!(groups, [NamedGroup::Secp384r1.tls12().unwrap()]);
    assert_eq!(
        keys.choose(NamedGroup::X25519.tls12().unwrap()).err(),
        Some(Error::Internal(InternalFault::MissingEphemeral))
    );
}

/// The inbound buffer is compacted once per `process_new_packets` call,
/// so a partially received record stays buffered while the bytes already
/// consumed are dropped exactly once. That holds where the record before it is refused, too:
/// this hello leaves out the extended master secret.
#[test]
fn client12_compacts_the_inbound_buffer_once_per_call() {
    let target = client_of(V12, RootCertStore::new()).build().unwrap();
    let mut start = Start::client(&target).unwrap();
    let hello = hello_of(
        ServerRandom([0x11; 32]),
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        alloc::vec![ext::renegotiation_info_empty()],
    );
    let mut partial = said(&[hs_type::SERVER_HELLO, 0, 0, 16]);
    partial.truncate(7);
    let wire = [&hello[..], &partial].concat();
    let Some(Started::Client12(mut client)) = start.advance(&wire).unwrap() else {
        panic!("it has the ServerHello of TLS 1.2");
    };
    assert_eq!(client.records.io.inbuf[..], wire);
    assert_eq!(
        client.process_new_packets(),
        Err(Error::ExtendedMasterSecretRequired)
    );
    assert_eq!(client.records.io.in_off, 0);
    assert_eq!(client.records.io.inbuf[..], partial);
}
