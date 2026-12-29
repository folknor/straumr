//! What a TLS 1.2 handshake derives from its hellos and its key exchange, the same at both
//! ends.

use crate::tls::Error;
use crate::tls::codec::{Finished, Random};
use crate::tls::crypto::aead12::RecordCrypter12;
use crate::tls::crypto::prf::{
    ExporterInput, Label, extended_master_secret, finished_verify_data, master_secret,
    tls12_exporter, verify_finished,
};
use crate::tls::crypto::{SuiteParams, Transcript};
use crate::tls::keylog::KeyLog;
use crate::tls::secret::MasterSecret;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::Zeroizing;

/// What the two hellos settle, set together: a suite never exists without
/// both randoms.
#[derive(Clone, Copy)]
pub(crate) struct Hello12 {
    pub(super) suite: SuiteParams,
    pub(super) client_random: Random,
    pub(super) server_random: Random,
    /// RFC 7627 §5.1: the client offered `extended_master_secret` and the server echoed it.
    pub(super) extended: bool,
}

/// The master secret with the hello it was derived under. Kept in a box and used where it is,
/// since a secret that is moved away stays behind as well.
pub(crate) struct Keys12 {
    pub(super) hello: Hello12,
    pub(super) master: MasterSecret,
}

/// The record keys of the two directions (RFC 5246 §6.3).
pub(super) struct Pair12 {
    pub(super) client: Box<RecordCrypter12>,
    pub(super) server: Box<RecordCrypter12>,
}

impl Keys12 {
    /// `transcript` goes as far as the ClientKeyExchange, for the `session_hash` of RFC 7627 §4
    /// is `Hash(CH..CKE)`.
    pub(super) fn derive(
        hello: Hello12,
        premaster: Zeroizing<Vec<u8>>,
        transcript: &Transcript,
        key_log: Option<&Arc<dyn KeyLog>>,
    ) -> (Box<Self>, Pair12) {
        let (hash, aead) = (hello.suite.hash, hello.suite.aead);
        let (cr, sr) = (&hello.client_random, &hello.server_random);
        let master = if hello.extended {
            extended_master_secret(hash, &premaster, transcript.current_hash().as_slice())
        } else {
            master_secret(hash, &premaster, cr, sr)
        };
        // Nothing else needs it, so it is wiped before the caller's key log runs.
        drop(premaster);
        let keys = Box::new(Self { hello, master });
        if let Some(log) = key_log {
            log.log_master_secret(cr, keys.master.bytes());
        }
        // `key_block` is laid out per the suite's AEAD (RFC 5288 §3 / RFC 7905 §2).
        let writes = RecordCrypter12::derive_pair(
            hash,
            aead,
            keys.master.bytes(),
            crate::tls::crypto::prf::Randoms {
                server: sr,
                client: cr,
            },
        );
        let pair = Pair12 {
            client: writes.client.into(),
            server: writes.server.into(),
        };
        (keys, pair)
    }

    /// The Finished message of the side that `label` names, behind `transcript`.
    pub(super) fn finished(&self, label: Label, transcript: &Transcript) -> Vec<u8> {
        let hash = transcript.current_hash();
        let suite = self.hello.suite.hash;
        let verify = finished_verify_data(suite, self.master.bytes(), label, hash.as_slice());
        Finished(&verify).encode()
    }

    /// Whether `body` is that of the Finished of the side that `label` names.
    pub(super) fn verify(
        &self,
        label: Label,
        transcript: &Transcript,
        body: &[u8; 12],
    ) -> Result<(), Error> {
        let hash = transcript.current_hash();
        let suite = self.hello.suite.hash;
        verify_finished(suite, self.master.bytes(), label, hash.as_slice(), body)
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
            self.master.bytes(),
            ExporterInput::new(label, context)?,
            &self.hello.client_random,
            &self.hello.server_random,
            out,
        );
        Ok(())
    }
}
