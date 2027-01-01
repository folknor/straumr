#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
//! Run in a child because the allocator sees every thread.

#[expect(dead_code, reason = "tests/probe.rs uses all of it, and this a part")]
#[path = "support/party.rs"]
mod party;

use party::{Party, client, connect, server};
use std::sync::{Arc, Mutex};
use straumr_base::entropy::{EntropyError, EntropySource};
use straumr_crypto::{
    ec::X25519PrivateKey,
    hash::{Sha256, sha256},
    kdf::{Salt, hkdf_extract},
    mlkem::{
        EncapsulationRandomness, KeySeeds, MlKem768DecapsKey, MlKem1024DecapsKey, SeedMaterial,
    },
};
use straumr_test_support::freed::{Freed, search};
use straumr_tls::tls::{
    ClientPolicy, Connection, KeyLog, KeyLogRecord, NamedGroup, ProtocolVersion, ServerPolicy,
    SupportedCipherSuite,
};

#[global_allocator]
static ALLOCATOR: Freed = Freed;

// Test-only draws. Both X25519 scalars are known, and each 64-byte
// reservation has two distinct halves that occur in no other draw.
struct Script(u8);
const CLIENT: Script = Script(0x31);
const SERVER: Script = Script(0x52);
const D: [u8; 32] = [0x73; 32];
const Z: [u8; 32] = [0x94; 32];

impl EntropySource for Script {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        if dest.len() == 64 {
            dest[..32].copy_from_slice(&D);
            dest[32..].copy_from_slice(&Z);
        } else {
            dest.fill(self.0);
        }
        Ok(())
    }
}

// The handshake secret itself is never logged. Recompute the SHA-256
// schedule up to that point from the scripted X25519 keys and ML-KEM draws.
fn handshake_secret() -> Vec<u8> {
    let client = X25519PrivateKey::from_bytes(&[CLIENT.0; 32]);
    let server = X25519PrivateKey::from_bytes(&[SERVER.0; 32]);
    let shared = client.diffie_hellman(&server.public_key()).unwrap();
    let seeds = KeySeeds::import(SeedMaterial { d: &D, z: &Z });
    let (_, ek) = MlKem768DecapsKey::from_seeds(&seeds);
    let (_, kem) = ek.encapsulate_deterministic(EncapsulationRandomness(&[SERVER.0; 32]));
    let shared = [&kem[..], &shared[..]].concat();
    let early = hkdf_extract::<Sha256>(Salt(&[0; 32]), &[0; 32]);
    let mut info = b"\x00\x20\x0dtls13 derived\x20".to_vec();
    info.extend_from_slice(&sha256(&[]));
    let derived = early.expand_array::<32>(&info);
    hkdf_extract::<Sha256>(Salt(&derived[..]), &shared)
        .as_bytes()
        .to_vec()
}

#[derive(Default)]
struct Log(Mutex<Vec<Vec<u8>>>);

impl KeyLog for Log {
    fn log(&self, record: KeyLogRecord<'_>) {
        self.0.lock().unwrap().push(record.secret().to_vec());
    }
}

straumr_test_support::isolated_test!(handshake_secrets_are_wiped_before_free, exercise);

fn exercise() {
    use ProtocolVersion::{TLSv1_2, TLSv1_3};

    let ca = Party::p256("authority");
    let leaf = Party::p256("server");
    let roots = ca.roots();
    for (version, policy, count) in [
        (TLSv1_2, ClientPolicy::public().versions(&[TLSv1_2]), 1),
        (
            TLSv1_3,
            ClientPolicy::public()
                .tls13_only()
                .key_exchange_groups(&[NamedGroup::X25519MlKem768])
                .cipher_suites(&[SupportedCipherSuite::Aes128GcmSha256]),
            5,
        ),
    ] {
        let log: Arc<Log> = Arc::default();
        let client = client(policy, &roots)
            .rng(straumr_base::entropy::SharedEntropy::new(CLIENT))
            .key_log(Arc::<Log>::clone(&log))
            .build()
            .unwrap();
        let server = server(ServerPolicy::public(), leaf.under(&ca))
            .rng(straumr_base::entropy::SharedEntropy::new(SERVER))
            .build()
            .unwrap();

        // Record markers before the search. Keep the replay's log alive
        // until after both connections have dropped and the search ends.
        let run = || {
            let (client, server) = connect(&client, &server);
            assert_eq!(client.negotiated_version(), Some(version));
            assert_eq!(server.negotiated_version(), Some(version));
            if version == TLSv1_3 {
                assert_eq!(client.negotiated_group(), Some(NamedGroup::X25519MlKem768));
                assert_eq!(
                    client.negotiated_cipher_suite(),
                    Some(SupportedCipherSuite::Aes128GcmSha256)
                );
            }
        };
        run();
        let logged = std::mem::take(&mut *log.0.lock().unwrap());
        assert_eq!(logged.len(), count);
        let mut markers = logged.clone();
        if version == TLSv1_3 {
            markers.push(handshake_secret());
        }
        assert_eq!(search(markers, run), None, "{version:?}");
        assert_eq!(*log.0.lock().unwrap(), logged);
    }

    // Check the actual public share too, so an unused reservation or a
    // change to the entropy draws cannot silently bypass this check.
    let seeds = KeySeeds::import(SeedMaterial { d: &D, z: &Z });
    for (policy, public) in [
        (
            ClientPolicy::public(),
            MlKem768DecapsKey::from_seeds(&seeds).1.to_bytes().to_vec(),
        ),
        (
            ClientPolicy::private(),
            MlKem1024DecapsKey::from_seeds(&seeds).1.to_bytes().to_vec(),
        ),
    ] {
        let config = client(policy, &roots)
            .rng(straumr_base::entropy::SharedEntropy::new(CLIENT))
            .build()
            .unwrap();
        let found = search(vec![D.to_vec(), Z.to_vec()], || {
            let hello = Connection::client(&config).unwrap().pop();
            assert!(
                hello
                    .windows(public.len())
                    .any(|part| part == public.as_slice())
            );
        });
        assert_eq!(found, None);
    }
}
