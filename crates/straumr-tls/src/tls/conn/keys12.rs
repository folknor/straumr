//! What a TLS 1.2 handshake derives from its hellos and its key exchange, the same at both
//! ends.

use crate::tls::Error;
use crate::tls::Role;
use crate::tls::codec::{ClientRandom, Finished, ServerRandom};
use crate::tls::crypto::aead12::{Pair12, RecordCrypter12};
use crate::tls::crypto::kex::ecdhe::Premaster;
use crate::tls::crypto::prf::{
    ExporterInput, Randoms, extended_master_secret, finished_verify_data, master_secret,
    tls12_exporter, verify_finished,
};
use crate::tls::crypto::{Suite12, Transcript};
use crate::tls::keylog::KeyLog;
use crate::tls::secret::MasterSecret;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// What the two hellos settle, set together: a suite never exists without
/// both randoms.
#[derive(Clone, Copy)]
pub(crate) struct Hello12 {
    pub(super) suite: Suite12,
    pub(super) client_random: ClientRandom,
    pub(super) server_random: ServerRandom,
    /// RFC 7627 §5.1: the client offered `extended_master_secret` and the server echoed it.
    pub(super) extended: bool,
}

/// The master secret with the hello it was derived under. Kept in a box and used where it is,
/// since a secret that is moved away stays behind as well.
pub(crate) struct Keys12 {
    pub(super) hello: Hello12,
    pub(super) master: MasterSecret,
}

impl Hello12 {
    pub(super) fn randoms(&self) -> Randoms<'_> {
        Randoms {
            client: &self.client_random,
            server: &self.server_random,
        }
    }
}

impl Keys12 {
    /// `transcript` goes as far as the ClientKeyExchange, for the `session_hash` of RFC 7627 §4
    /// is `Hash(CH..CKE)`.
    pub(super) fn derive(
        hello: Hello12,
        premaster: Premaster,
        transcript: &Transcript,
        key_log: Option<&Arc<dyn KeyLog>>,
    ) -> (Box<Self>, Pair12) {
        let (hash, aead) = (hello.suite.hash, hello.suite.aead);
        let randoms = hello.randoms();
        let master = if hello.extended {
            extended_master_secret(hash, &premaster, &transcript.current_hash())
        } else {
            master_secret(hash, &premaster, randoms)
        };
        // Nothing else needs it, so it is wiped before the caller's key log runs.
        drop(premaster);
        let keys = Box::new(Self { hello, master });
        if let Some(log) = key_log {
            log.log_master_secret(randoms.client, &keys.master);
        }
        // `key_block` is laid out per the suite's AEAD (RFC 5288 §3 / RFC 7905 §2).
        let pair = RecordCrypter12::derive_pair(hash, aead, &keys.master, randoms);
        (keys, pair)
    }

    /// The Finished message of the side that `label` names, behind `transcript`.
    pub(super) fn finished(&self, label: Role, transcript: &Transcript) -> Vec<u8> {
        let hash = transcript.current_hash();
        let suite = self.hello.suite.hash;
        let verify = finished_verify_data(suite, &self.master, label, &hash);
        Finished(&verify).encode()
    }

    /// Whether `body` is that of the Finished of the side that `label` names.
    pub(super) fn verify(
        &self,
        label: Role,
        transcript: &Transcript,
        body: &[u8; 12],
    ) -> Result<(), Error> {
        let hash = transcript.current_hash();
        let suite = self.hello.suite.hash;
        verify_finished(suite, &self.master, label, &hash, body)
    }

    /// RFC 5705 §4. A present empty context includes its two-byte length.
    pub(super) fn export(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        tls12_exporter(
            self.hello.suite.hash,
            &self.master,
            ExporterInput::new(label, context)?,
            self.hello.randoms(),
            out,
        );
        Ok(())
    }
}

/// Both derivations of the master secret against RFC 5246 section 5 written out: with the
/// extension it is bound to the transcript as far as here (RFC 7627 section 4), and without to
/// nothing but the randoms.
#[cfg(test)]
#[test]
fn the_master_secret_is_bound_to_what_was_negotiated() {
    use straumr_crypto::hash::{Hmac, HmacKey, Sha256, sha256};
    let prf = |seed: &[u8]| {
        let mac = |data: &[u8]| {
            Hmac::<Sha256>::mac(HmacKey::new(&[7; 32]), data)
                .into_secret()
                .to_vec()
        };
        let first = mac(seed);
        let second = mac(&first[..]);
        let both = [
            &mac(&[&first[..], seed].concat())[..],
            &mac(&[&second[..], seed].concat())[..],
        ];
        both.concat()[..48].to_vec()
    };
    let suite = crate::tls::SupportedCipherSuite::EcdheEcdsaAes128GcmSha256.params();
    let suite = suite.tls12().unwrap();
    let mut transcript = Transcript::new().with_alg(suite.hash);
    transcript.update(b"as far as the ClientKeyExchange");
    let session = sha256(b"as far as the ClientKeyExchange");
    for (extended, seed) in [
        (true, [&b"extended master secret"[..], &session].concat()),
        (false, [&b"master secret"[..], &[1; 32], &[2; 32]].concat()),
    ] {
        let hello = Hello12 {
            suite,
            client_random: ClientRandom([1; 32]),
            server_random: ServerRandom([2; 32]),
            extended,
        };
        let (keys, _) = Keys12::derive(hello, Premaster::fixture(&[7; 32]), &transcript, None);
        assert_eq!(keys.master.bytes()[..], prf(&seed), "{extended}");
    }
}
