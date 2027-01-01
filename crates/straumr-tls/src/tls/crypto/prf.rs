//! TLS 1.2 PRF (RFC 5246 §5).
//!
//! The TLS 1.2 PRF is built on HMAC of the negotiated handshake hash:
//!
//! ```text
//! P_hash(secret, seed) = HMAC(secret, A(1) || seed) ||
//!                        HMAC(secret, A(2) || seed) || ...
//! A(0) = seed
//! A(i) = HMAC(secret, A(i-1))
//!
//! PRF(secret, label, seed) = P_hash(secret, label || seed)
//! ```
//!
//! The hash is fixed by the cipher suite: SHA-256 for the AEAD-with-SHA256
//! suites and SHA-384 for the SHA384 ones. SHA-1 / MD5 PRFs from TLS 1.0/1.1
//! are not implemented - we only ever negotiate TLS 1.2 AEAD suites.
//!
//! This module is the building block for the TLS 1.2 handshake's master
//! secret derivation, `key_block` expansion (writing the read/write keys and
//! salts for `RecordCrypter12`), and Finished `verify_data`.

use super::schedule::{HashAlg, with_suite_hash};
use super::{TranscriptHash, kex::ecdhe::Premaster};
use crate::tls::Error;
use crate::tls::secret::MasterSecret;
use straumr_crypto::hash::{Digest, PreparedHmac};

/// Runs `P_hash` for one digest `D`, writing exactly `out.len()` bytes.
///
/// `P_hash(secret, seed) = HMAC(secret, A(1) || seed) || HMAC(secret,
/// A(2) || seed) || ...` where `A(0) = seed`, `A(i) = HMAC(secret, A(i-1))`.
fn p_hash_impl<D: Digest>(secret: &[u8], seed: &[u8], out: &mut [u8]) {
    let mac = PreparedHmac::<D>::new(straumr_crypto::hash::HmacKey::new(secret));
    let mut a = mac.mac_parts(&[seed]).into_secret();
    let mut chunks = out.chunks_mut(D::OUTPUT_LEN).peekable();
    while let Some(chunk) = chunks.next() {
        let block = mac.mac_parts(&[(*a).as_ref(), seed]).into_secret();
        chunk.copy_from_slice(&(*block).as_ref()[..chunk.len()]);
        if chunks.peek().is_some() {
            a = mac.mac_parts(&[(*a).as_ref()]).into_secret();
        }
    }
}

/// `P_hash(secret, seed)` dispatched on the negotiated hash, writing exactly
/// `out.len()` bytes.
pub(crate) fn p_hash(hash: HashAlg, secret: &[u8], seed: &[u8], out: &mut [u8]) {
    with_suite_hash!(hash, |D| p_hash_impl::<D>(secret, seed, out));
}

/// Every handshake label also reserves its bytes against exporter use.
#[derive(Clone, Copy)]
pub(crate) struct Label(&'static [u8]);

macro_rules! handshake_labels {
    ($($name:ident = $bytes:literal),+ $(,)?) => {
        impl Label {
            $(pub(crate) const $name: Self = Self($bytes);)+
            const RESERVED: &'static [&'static [u8]] = &[$(Self::$name.0,)+];
        }
    };
}

handshake_labels! {
    CLIENT_FINISHED = b"client finished",
    SERVER_FINISHED = b"server finished",
    MASTER_SECRET = b"master secret",
    EXTENDED_MASTER_SECRET = b"extended master secret",
    KEY_EXPANSION = b"key expansion",
}

pub(crate) type VerifyData = [u8; 12];

fn prf(hash: HashAlg, secret: &[u8], label: Label, seed: &[u8], out: &mut [u8]) {
    prf_bytes(hash, secret, label.0, seed, out);
}

/// `PRF(secret, label, seed) = P_hash(secret, label || seed)` (RFC 5246 §5).
///
/// `out.len()` bytes are written; callers size the buffer to what they need
/// (48 bytes for the master secret, the key-block size for key expansion,
/// 12 bytes for Finished verify_data).
fn prf_bytes(hash: HashAlg, secret: &[u8], label: &[u8], seed: &[u8], out: &mut [u8]) {
    // The handshake uses short labels and at most two randoms as the seed.
    // Exporters can also have a caller-supplied label and context.
    let mut combined = alloc::vec::Vec::with_capacity(label.len() + seed.len());
    combined.extend_from_slice(label);
    combined.extend_from_slice(seed);
    p_hash(hash, secret, &combined, out);
}

/// Derives the 48-byte `master_secret` (RFC 5246 §8.1):
///
/// ```text
/// master_secret = PRF(pre_master_secret, "master secret",
///                     client_random || server_random)[0..48]
/// ```
///
/// This is the classic derivation; extended master secret (RFC 7627) is a
/// separate computation in [`extended_master_secret`].
pub(crate) fn master_secret(
    hash: HashAlg,
    premaster: &Premaster,
    randoms: Randoms<'_>,
) -> MasterSecret {
    let seed = randoms.hello_order();
    MasterSecret::derive(|out| prf(hash, premaster.bytes(), Label::MASTER_SECRET, &seed, out))
}

/// RFC 7627 §4 - Extended Master Secret derivation.
///
/// ```text
/// master_secret = PRF(pre_master_secret, "extended master secret",
///                     session_hash)[0..48]
/// ```
///
/// where `session_hash = Hash(handshake_messages from ClientHello up to and
/// including ClientKeyExchange)` using the negotiated PRF hash. This binds
/// the master secret to the full handshake transcript, closing the Triple
/// Handshake attack class.
pub(crate) fn extended_master_secret(
    hash: HashAlg,
    premaster: &Premaster,
    session_hash: &TranscriptHash,
) -> MasterSecret {
    MasterSecret::derive(|out| {
        prf(
            hash,
            premaster.bytes(),
            Label::EXTENDED_MASTER_SECRET,
            session_hash.as_slice(),
            out,
        );
    })
}

/// The PRF owns serialization order for this pair.
#[derive(Clone, Copy)]
pub(crate) struct Randoms<'a> {
    pub(crate) client: &'a crate::tls::codec::ClientRandom,
    pub(crate) server: &'a crate::tls::codec::ServerRandom,
}

impl Randoms<'_> {
    pub(crate) fn hello_order(self) -> [u8; 64] {
        let mut seed = [0; 64];
        seed[..32].copy_from_slice(&self.client.0);
        seed[32..].copy_from_slice(&self.server.0);
        seed
    }
    fn expansion_order(self) -> [u8; 64] {
        let mut seed = [0; 64];
        seed[..32].copy_from_slice(&self.server.0);
        seed[32..].copy_from_slice(&self.client.0);
        seed
    }
}

/// Derives the `key_block` (RFC 5246 §6.3):
///
/// ```text
/// key_block = PRF(master_secret, "key expansion",
///                 server_random || client_random)
/// ```
///
/// Note the seed order is `server_random || client_random` - the opposite of
/// `master_secret`. `out.len()` is the total number of key-block bytes the
/// caller wants. Each direction takes a key and a fixed IV. The IV is
/// four bytes for AES-GCM and twelve for ChaCha20-Poly1305.
pub(crate) fn key_block(
    hash: HashAlg,
    master: &MasterSecret,
    randoms: Randoms<'_>,
    out: &mut [u8],
) {
    let seed = randoms.expansion_order();
    prf(hash, master.bytes(), Label::KEY_EXPANSION, &seed, out);
}

/// What an application exports under, which [`tls12_exporter`] can encode.
#[derive(Clone, Copy)]
pub(crate) struct ExporterInput<'a> {
    label: &'a [u8],
    /// With its length.
    context: Option<(u16, &'a [u8])>,
}

impl<'a> ExporterInput<'a> {
    /// [`Error::Exporter`] unless an application may export under `label` and `context`. The
    /// handshake derives its own values from the same secrets under labels that RFC 5705 §6
    /// and RFC 7627 reserve for it, and a context has a `uint16` for its length (RFC 5705 §4).
    pub(crate) fn new(label: &'a [u8], context: Option<&'a [u8]>) -> Result<Self, Error> {
        if Label::RESERVED.contains(&label) {
            return Err(Error::Exporter(crate::tls::ExporterFault::ReservedLabel));
        }
        let context = context
            .map(|c| u16::try_from(c.len()).map(|len| (len, c)))
            .transpose()
            .map_err(|_| Error::Exporter(crate::tls::ExporterFault::ContextLength))?;
        Ok(Self { label, context })
    }
}

/// RFC 5705 §4 - TLS 1.2 exporter: derives application-layer keying material
/// from the negotiated master secret.
///
/// ```text
///   without context: PRF(master_secret, label, client_random ‖ server_random)
///   with    context: PRF(master_secret, label, client_random ‖ server_random ‖
///                        uint16(len(context)) ‖ context)
/// ```
///
/// The two branches produce different outputs even when `context = Some(&[])`
/// - supplying an empty context is *not* equivalent to omitting it (RFC 5705
///   §4). `context = None` matches openssl's `SSL_export_keying_material` with
///   `use_context = 0`; `context = Some(_)` matches `use_context = 1`. Modern
///   over-TLS protocols (DTLS-SRTP, EAP-TLS, IEEE 802.1AR, ...) use the
///   with-context form.
pub(crate) fn tls12_exporter(
    hash: HashAlg,
    master: &MasterSecret,
    input: ExporterInput<'_>,
    randoms: Randoms<'_>,
    out: &mut [u8],
) {
    // seed = client_random ‖ server_random [‖ uint16(len(context)) ‖ context]
    let extra = input.context.map_or(0, |(_, context)| 2 + context.len());
    let mut seed = alloc::vec::Vec::with_capacity(64 + extra);
    seed.extend_from_slice(&randoms.hello_order());
    if let Some((len, context)) = input.context {
        seed.extend_from_slice(&len.to_be_bytes());
        seed.extend_from_slice(context);
    }
    prf_bytes(hash, master.bytes(), input.label, &seed, out);
}

use crate::tls::Role;

/// Computes a TLS 1.2 Finished `verify_data` (RFC 5246 §7.4.9):
///
/// ```text
/// verify_data = PRF(master_secret, finished_label,
///                   Hash(handshake_messages))[0..12]
/// ```
///
/// `label` is `"client finished"` for the client's Finished message and
/// `"server finished"` for the server's. The transcript hash is the full
/// concatenation of every handshake message exchanged up to (but not
/// including) the Finished being produced.
pub(crate) fn finished_verify_data(
    hash: HashAlg,
    master: &MasterSecret,
    label: Role,
    transcript_hash: &TranscriptHash,
) -> VerifyData {
    let mut out = VerifyData::default();
    prf(
        hash,
        master.bytes(),
        match label {
            Role::Client => Label::CLIENT_FINISHED,
            Role::Server => Label::SERVER_FINISHED,
        },
        transcript_hash.as_slice(),
        &mut out,
    );
    out
}

/// Compare the PRF output after the record engine checks framing and CCS.
pub(crate) fn verify_finished(
    hash: HashAlg,
    master: &MasterSecret,
    label: Role,
    transcript_hash: &TranscriptHash,
    body: &VerifyData,
) -> Result<(), Error> {
    use straumr_crypto::ct::ConstantTimeEq;
    let expected = finished_verify_data(hash, master, label, transcript_hash);
    if expected.as_slice().ct_eq(body).declassify() {
        Ok(())
    } else {
        // RFC 5246 §7.2.2.
        Err(Error::FinishedInvalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `master_secret` is deterministic, returns exactly 48 bytes, and a
    /// changed premaster shifts the output.
    #[test]
    fn master_secret_deterministic_and_48_bytes() {
        let premaster = Premaster::fixture(&[0x42u8; 48]);
        let cr = [0x11u8; 32];
        let sr = [0x22u8; 32];

        let ms1 = master_secret(
            HashAlg::Sha256,
            &premaster,
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
        );
        let ms2 = master_secret(
            HashAlg::Sha256,
            &premaster,
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
        );
        assert_eq!(
            ms1.bytes(),
            ms2.bytes(),
            "master_secret must be deterministic"
        );
        assert_eq!(ms1.bytes().len(), 48);

        // Different premaster -> different secret.
        let other_pm = Premaster::fixture(&[0x43u8; 48]);
        let ms3 = master_secret(
            HashAlg::Sha256,
            &other_pm,
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
        );
        assert_ne!(ms1.bytes(), ms3.bytes());

        // Swapping client_random and server_random changes the result (the
        // master-secret seed is cr||sr, so order matters).
        let ms4 = master_secret(
            HashAlg::Sha256,
            &premaster,
            Randoms {
                client: &crate::tls::codec::ClientRandom(sr),
                server: &crate::tls::codec::ServerRandom(cr),
            },
        );
        assert_ne!(ms1.bytes(), ms4.bytes());

        // SHA-384 dispatch gives a different (still 48-byte) value.
        let ms_sha384 = master_secret(
            HashAlg::Sha384,
            &premaster,
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
        );
        assert_ne!(ms1.bytes(), ms_sha384.bytes());
    }

    /// `extended_master_secret` is deterministic, 48 bytes, and differs from
    /// the legacy `master_secret` for the same premaster (RFC 7627 §4).
    #[test]
    fn extended_master_secret_differs_from_legacy() {
        let premaster = Premaster::fixture(&[0x42u8; 48]);
        // 32-byte SHA-256 session hash.
        let session_hash = [0xa5u8; 32];

        let ems1 = extended_master_secret(HashAlg::Sha256, &premaster, &session_hash.into());
        let ems2 = extended_master_secret(HashAlg::Sha256, &premaster, &session_hash.into());
        assert_eq!(ems1.bytes(), ems2.bytes(), "EMS must be deterministic");
        assert_eq!(ems1.bytes().len(), 48);

        // A different session_hash flips the output.
        let mut other = session_hash;
        other[0] ^= 1;
        let ems3 = extended_master_secret(HashAlg::Sha256, &premaster, &other.into());
        assert_ne!(ems1.bytes(), ems3.bytes());

        // Legacy and EMS derivations must differ for the same inputs that
        // happen to map onto each other (cr||sr = 64B; we just compare label
        // separation - the labels are different so the PRF streams diverge).
        let cr = [0x11u8; 32];
        let sr = [0x22u8; 32];
        let legacy = master_secret(
            HashAlg::Sha256,
            &premaster,
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
        );
        // Use a 48-byte SHA-384 session hash for a sanity check across hashes.
        let ems_sha384 = extended_master_secret(HashAlg::Sha384, &premaster, &[0xa5u8; 48].into());
        assert_ne!(ems1.bytes(), legacy.bytes());
        assert_ne!(ems1.bytes(), ems_sha384.bytes());
    }

    /// `finished_verify_data` is exactly 12 bytes and depends on its inputs.
    #[test]
    fn finished_verification_binds_role_and_transcript() {
        let master = MasterSecret::from([0x55; 48]);
        for hash in [HashAlg::Sha256, HashAlg::Sha384] {
            let transcript = hash.hash(b"handshake");
            let th = &transcript;
            let body = finished_verify_data(hash, &master, Role::Client, th);
            assert_eq!(
                verify_finished(hash, &master, Role::Client, th, &body),
                Ok(())
            );
            for (label, transcript) in [(Role::Server, th), (Role::Client, &hash.hash(b"other"))] {
                assert_eq!(
                    verify_finished(hash, &master, label, transcript, &body),
                    Err(Error::FinishedInvalid)
                );
            }
        }
    }

    #[test]
    fn finished_verify_data_is_12_bytes() {
        let master = MasterSecret::from([0x55u8; 48]);
        let transcript = [0xaau8; 32];

        let vd_client =
            finished_verify_data(HashAlg::Sha256, &master, Role::Client, &transcript.into());
        let vd_server =
            finished_verify_data(HashAlg::Sha256, &master, Role::Server, &transcript.into());
        assert_eq!(vd_client.len(), 12);
        assert_eq!(vd_server.len(), 12);
        // Different labels must produce different verify_data.
        assert_ne!(vd_client, vd_server);

        // Deterministic.
        let vd_client_again =
            finished_verify_data(HashAlg::Sha256, &master, Role::Client, &transcript.into());
        assert_eq!(vd_client, vd_client_again);

        // A changed transcript flips the output.
        let mut transcript2 = transcript;
        transcript2[0] ^= 1;
        let vd_other =
            finished_verify_data(HashAlg::Sha256, &master, Role::Client, &transcript2.into());
        assert_ne!(vd_client, vd_other);
    }

    /// `key_block` expands to the requested number of bytes deterministically,
    /// and the seed order is `server_random || client_random` (opposite of
    /// `master_secret`).
    #[test]
    fn key_block_expansion() {
        let master = MasterSecret::from([0x33u8; 48]);
        let cr = [0x77u8; 32];
        let sr = [0x88u8; 32];

        let mut kb1 = [0u8; 40];
        key_block(
            HashAlg::Sha256,
            &master,
            Randoms {
                server: &crate::tls::codec::ServerRandom(sr),
                client: &crate::tls::codec::ClientRandom(cr),
            },
            &mut kb1,
        );
        let mut kb2 = [0u8; 40];
        key_block(
            HashAlg::Sha256,
            &master,
            Randoms {
                server: &crate::tls::codec::ServerRandom(sr),
                client: &crate::tls::codec::ClientRandom(cr),
            },
            &mut kb2,
        );
        assert_eq!(kb1, kb2);

        // Swapping sr and cr changes the result.
        let mut kb3 = [0u8; 40];
        key_block(
            HashAlg::Sha256,
            &master,
            Randoms {
                server: &crate::tls::codec::ServerRandom(cr),
                client: &crate::tls::codec::ClientRandom(sr),
            },
            &mut kb3,
        );
        assert_ne!(kb1, kb3);

        // Longer expansion is a prefix-extension of the shorter call (since
        // both invocations start with the same A(1) chain).
        let mut kb_long = [0u8; 80];
        key_block(
            HashAlg::Sha256,
            &master,
            Randoms {
                server: &crate::tls::codec::ServerRandom(sr),
                client: &crate::tls::codec::ClientRandom(cr),
            },
            &mut kb_long,
        );
        assert_eq!(&kb_long[..40], &kb1[..]);

        // SHA-384 path produces a different stream.
        let mut kb_sha384 = [0u8; 40];
        key_block(
            HashAlg::Sha384,
            &master,
            Randoms {
                server: &crate::tls::codec::ServerRandom(sr),
                client: &crate::tls::codec::ClientRandom(cr),
            },
            &mut kb_sha384,
        );
        assert_ne!(kb1, kb_sha384);
    }

    /// RFC 5705 §4 - exporter output is deterministic, length-flexible, and
    /// the with-context / without-context branches produce distinct streams
    /// even for an empty context.
    #[test]
    fn tls12_exporter_branches_and_determinism() {
        let master = MasterSecret::from([0x42u8; 48]);
        let cr = [0x11u8; 32];
        let sr = [0x22u8; 32];

        let input = |label, context| ExporterInput::new(label, context).unwrap();

        // Determinism + length flexibility.
        let mut a = [0u8; 32];
        tls12_exporter(
            HashAlg::Sha256,
            &master,
            input(b"EXPERIMENTAL-test", None),
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
            &mut a,
        );
        let mut b = [0u8; 32];
        tls12_exporter(
            HashAlg::Sha256,
            &master,
            input(b"EXPERIMENTAL-test", None),
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
            &mut b,
        );
        assert_eq!(a, b);
        let mut long = [0u8; 80];
        tls12_exporter(
            HashAlg::Sha256,
            &master,
            input(b"EXPERIMENTAL-test", None),
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
            &mut long,
        );
        // Prefix-extension property of P_hash.
        assert_eq!(&long[..32], &a[..]);

        // Different labels diverge.
        let mut other_label = [0u8; 32];
        tls12_exporter(
            HashAlg::Sha256,
            &master,
            input(b"EXPERIMENTAL-other", None),
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
            &mut other_label,
        );
        assert_ne!(a, other_label);

        // RFC 5705 §4: `None` vs `Some(&[])` MUST differ (the latter adds the
        // 2-byte zero length to the seed).
        let mut no_ctx = [0u8; 32];
        let mut empty_ctx = [0u8; 32];
        tls12_exporter(
            HashAlg::Sha256,
            &master,
            input(b"EXPERIMENTAL-test", None),
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
            &mut no_ctx,
        );
        tls12_exporter(
            HashAlg::Sha256,
            &master,
            input(b"EXPERIMENTAL-test", Some(&[])),
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
            &mut empty_ctx,
        );
        assert_ne!(
            no_ctx, empty_ctx,
            "empty-context branch must differ from no-context branch"
        );

        // Distinct contexts diverge.
        let mut ctx1 = [0u8; 32];
        let mut ctx2 = [0u8; 32];
        tls12_exporter(
            HashAlg::Sha256,
            &master,
            input(b"EXPERIMENTAL-test", Some(b"alpha")),
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
            &mut ctx1,
        );
        tls12_exporter(
            HashAlg::Sha256,
            &master,
            input(b"EXPERIMENTAL-test", Some(b"beta")),
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
            &mut ctx2,
        );
        assert_ne!(ctx1, ctx2);

        // Hash dispatch covers SHA-384.
        let mut sha384 = [0u8; 32];
        tls12_exporter(
            HashAlg::Sha384,
            &master,
            input(b"EXPERIMENTAL-test", None),
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
            &mut sha384,
        );
        assert_ne!(a, sha384);
    }

    /// `P_hash` self-consistency: two calls with the same inputs match, and
    /// the output streams of two different output lengths share the prefix.
    #[test]
    fn p_hash_prefix_extension() {
        let secret = b"secret";
        let seed = b"seed-bytes";
        let mut short = [0u8; 16];
        let mut long = [0u8; 64];
        p_hash(HashAlg::Sha256, secret, seed, &mut short);
        p_hash(HashAlg::Sha256, secret, seed, &mut long);
        assert_eq!(&long[..16], &short[..]);

        let mut short_sha384 = [0u8; 16];
        p_hash(HashAlg::Sha384, secret, seed, &mut short_sha384);
        assert_ne!(short, short_sha384);
    }

    /// Cross-check: `prf(secret, label, seed)` is `p_hash(secret, label||seed)`.
    #[test]
    fn prf_equals_p_hash_of_label_concat_seed() {
        let secret = b"secret";
        let label = b"master secret";
        let seed = [0x99u8; 64];

        let mut via_prf = [0u8; 48];
        prf(
            HashAlg::Sha256,
            secret,
            Label::MASTER_SECRET,
            &seed,
            &mut via_prf,
        );

        let mut combined = alloc::vec::Vec::with_capacity(label.len() + seed.len());
        combined.extend_from_slice(label);
        combined.extend_from_slice(&seed);
        let mut via_p_hash = [0u8; 48];
        p_hash(HashAlg::Sha256, secret, &combined, &mut via_p_hash);

        assert_eq!(via_prf, via_p_hash);
    }
}
