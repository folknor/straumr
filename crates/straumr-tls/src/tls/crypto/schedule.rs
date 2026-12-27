//! The TLS 1.3 key schedule (RFC 8446 §7.1).
//!
//! The schedule is a chain of HKDF `Extract` and `Derive-Secret` steps:
//!
//! ```text
//!              0
//!              |
//!      0 ->  HKDF-Extract = Early Secret
//!              |  +-> Derive-Secret(., "derived", "")
//!              v
//!  (EC)DHE -> HKDF-Extract = Handshake Secret
//!              |  +-> Derive-Secret(., "c hs traffic", CH..SH)
//!              |  +-> Derive-Secret(., "s hs traffic", CH..SH)
//!              |  +-> Derive-Secret(., "derived", "")
//!              v
//!      0 -> HKDF-Extract = Master Secret
//!                 +-> Derive-Secret(., "c ap traffic", CH..server Finished)
//!                 +-> Derive-Secret(., "s ap traffic", CH..server Finished)
//! ```
//!
//! There is no pre-shared key, so the Early Secret is the same for every
//! connection of a hash.
//!
//! The negotiated cipher suite fixes the hash (SHA-256 or SHA-384), but that is
//! not known until the `ServerHello` is processed. The primitives below are
//! generic over [`Digest`]; the runtime [`KeySchedule`] dispatches to the right
//! monomorphization and stores secrets in a length-tagged [`Secret`] buffer so
//! a single type holds either a 32- or 48-byte secret.
//!
//! The client signer in `crypto/sign.rs` also uses a local personalization
//! string, `TLS client CertificateVerify`, followed by the wire version and
//! signature scheme. This personalizes the SHA-256 HMAC-DRBG for signing.

use super::suite::AeadAlg;
use crate::tls::Error;
use alloc::vec::Vec;
use straumr_crypto::cipher::AeadKey;
use straumr_crypto::hash::{Digest, HashId, Hmac, IdentifiedDigest};
use straumr_crypto::kdf::{Prk, hkdf_expand, hkdf_extract};

/// The largest secret the schedule holds: the 80-byte concatenated shared
/// secret of the SecP384r1MLKEM1024 hybrid (48 + 32, RFC 10024 §4.3). The
/// other (EC)DHE outputs are shorter - 66 bytes for secp521r1, 64 for the
/// ML-KEM-768 hybrids - and hash outputs and traffic secrets are at most a
/// SHA-384 (48-byte) value.
const MAX_SECRET: usize = 80;

const LABEL_PREFIX: &[u8] = b"tls13 ";

/// A short byte string held inline: a key-schedule secret, a transcript hash,
/// or a (possibly hybrid) (EC)DHE shared secret (≤ 80 bytes). Avoids heap
/// allocation.
///
/// Deliberately NOT `Copy`: the buffer is wiped on drop (the
/// volatile stores of [`Zeroizing`](straumr_crypto::Zeroizing)), so
/// long-lived holders - `KeySchedule.secret`, the `Option<Secret>`
/// traffic/exporter fields on the TLS 1.3
/// engines - do not retain key material after teardown. (Like every
/// drop-wipe, this scrubs the final resting place; intermediate moves can
/// still leave transient stack copies behind.)
#[derive(Clone)]
pub(crate) struct Secret {
    buf: straumr_crypto::Zeroizing<[u8; MAX_SECRET]>,
    len: u8,
}

impl Secret {
    /// Builds a secret from `bytes` (which must be ≤ [`MAX_SECRET`] bytes
    /// long).
    pub(crate) fn new(bytes: &[u8]) -> Self {
        debug_assert!(bytes.len() <= MAX_SECRET);
        let mut buf = straumr_crypto::Zeroizing::new([0u8; MAX_SECRET]);
        buf[..bytes.len()].copy_from_slice(bytes);
        Secret {
            buf,
            len: u8::try_from(bytes.len()).expect("secret fits the fixed buffer"),
        }
    }

    /// The secret as a byte slice.
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
}

/// The hash function fixed by the negotiated cipher suite.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum HashAlg {
    /// SHA-256 (for `TLS_AES_128_GCM_SHA256`).
    Sha256,
    /// SHA-384 (for `TLS_AES_256_GCM_SHA384`).
    Sha384,
}

// Keep the TLS suite hash set separate from the broader signature hash set.
macro_rules! with_suite_hash {
    ($alg:expr, |$digest:ident| $body:expr) => {
        match $alg {
            HashAlg::Sha256 => {
                type $digest = straumr_crypto::hash::Sha256;
                $body
            }
            HashAlg::Sha384 => {
                type $digest = straumr_crypto::hash::Sha384;
                $body
            }
        }
    };
}

pub(super) use with_suite_hash;

impl HashAlg {
    /// The SHA-2 registry identity of this suite hash.
    pub(crate) fn id(self) -> HashId {
        with_suite_hash!(self, |D| D::ID)
    }

    /// The digest output length in bytes.
    pub(crate) fn output_len(self) -> usize {
        self.id().output_len()
    }

    /// `Transcript-Hash(messages)` for the given bytes.
    pub(crate) fn hash(self, messages: &[u8]) -> Secret {
        self.hash_two(messages, &[])
    }

    /// The hash of `first` and `second` as one string.
    pub(crate) fn hash_two(self, first: &[u8], second: &[u8]) -> Secret {
        with_suite_hash!(self, |D| {
            let mut hash = D::new();
            hash.update(first);
            hash.update(second);
            Secret::new(hash.finalize().as_ref())
        })
    }

    /// Computes a handshake MAC with the negotiated digest.
    pub(crate) fn hmac(self, key: &[u8], message: &[u8]) -> Secret {
        with_suite_hash!(self, |D| {
            let tag = Hmac::<D>::mac(straumr_crypto::hash::HmacKey::new(key), message);
            Secret::new(&*straumr_crypto::Zeroizing::new(tag))
        })
    }
}

/// HKDF-Expand-Label (RFC 8446 §7.1), generic over the hash.
///
/// ```text
/// struct {
///   uint16 length = out.len();
///   opaque label<7..255> = "tls13 " + Label;
///   opaque context<0..255> = Context;
/// } HkdfLabel;
/// ```
fn expand_label<D: Digest>(secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    // RFC 8446 §7.1 gives HkdfLabel.length two bytes. The exporter
    // checks the caller's buffer length before reaching this point.
    // All other uses have fixed key, IV or digest lengths.
    let label_length = u16::try_from(out.len())
        .expect("HKDF output length must fit in u16 (RFC 8446 §7.1 HkdfLabel.length)");
    let prefixed_len = LABEL_PREFIX.len() + label.len();
    let mut info = Vec::with_capacity(4 + prefixed_len + context.len());
    info.extend_from_slice(&label_length.to_be_bytes());
    info.push(u8::try_from(prefixed_len).expect("prefixed TLS label length fits in one byte"));
    info.extend_from_slice(LABEL_PREFIX);
    info.extend_from_slice(label);
    info.push(u8::try_from(context.len()).expect("TLS label context fits in one byte"));
    info.extend_from_slice(context);

    let prk = Prk::<D>::from_secret(secret).expect("a secret of the schedule is one hash long");
    hkdf_expand::<D>(&prk, &info, out);
}

/// Runtime HKDF-Expand-Label dispatched on the negotiated hash, under the
/// TLS 1.3 label prefix.
pub(crate) fn expand_label_dyn(
    alg: HashAlg,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) {
    with_suite_hash!(alg, |D| expand_label::<D>(secret, label, context, out));
}

/// `Derive-Secret(secret, label, transcript_hash)` - an HKDF-Expand-Label whose
/// context is the transcript hash and whose output is one hash long.
pub(crate) fn derive_secret(
    alg: HashAlg,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Secret {
    let mut out = straumr_crypto::Zeroizing::new([0u8; MAX_SECRET]);
    let n = alg.output_len();
    expand_label_dyn(alg, secret, label, transcript_hash, &mut out[..n]);
    Secret::new(&out[..n])
}

/// `HKDF-Extract(salt, ikm)` dispatched on the negotiated hash.
pub(crate) fn extract(alg: HashAlg, salt: &[u8], ikm: &[u8]) -> Secret {
    with_suite_hash!(alg, |D| Secret::new(
        hkdf_extract::<D>(salt, ikm).as_bytes()
    ))
}

/// The TLS 1.3 key schedule, carried through the handshake.
///
/// Built at the `ServerHello` boundary (when the suite is known); each method
/// advances the secret chain or derives a leaf secret.
pub(crate) struct KeySchedule {
    alg: HashAlg,
    /// The current chaining secret (early → handshake → master).
    secret: Secret,
}

impl KeySchedule {
    /// Starts the schedule at the Early Secret, `HKDF-Extract(0, 0)`: with no
    /// PSK, RFC 8446 §7.1 has a string of `Hash.length` zeros in its place.
    pub(crate) fn new(alg: HashAlg) -> Self {
        let zeros = straumr_crypto::Zeroizing::new([0u8; MAX_SECRET]);
        let n = alg.output_len();
        let early = extract(alg, &[], &zeros[..n]);
        KeySchedule { alg, secret: early }
    }

    /// The current Early Secret (only meaningful right after `new`).
    #[cfg(test)]
    pub(crate) fn early_secret(&self) -> Secret {
        self.secret.clone()
    }

    /// Advances Early → Handshake Secret with the (EC)DHE shared secret.
    pub(crate) fn enter_handshake(&mut self, ecdhe: &[u8]) {
        let derived = self.derive_for_next();
        self.secret = extract(self.alg, derived.as_slice(), ecdhe);
    }

    /// Advances Handshake → Master Secret (extract with a zero IKM).
    pub(crate) fn enter_master(&mut self) {
        let derived = self.derive_for_next();
        let zeros = straumr_crypto::Zeroizing::new([0u8; MAX_SECRET]);
        let n = self.alg.output_len();
        self.secret = extract(self.alg, derived.as_slice(), &zeros[..n]);
    }

    /// `Derive-Secret(current, "derived", "")` - the chaining step between
    /// extracts.
    fn derive_for_next(&self) -> Secret {
        let empty = self.alg.hash(&[]);
        derive_secret(
            self.alg,
            self.secret.as_slice(),
            b"derived",
            empty.as_slice(),
        )
    }

    /// `client_handshake_traffic_secret` from `Hash(CH..SH)`.
    pub(crate) fn client_handshake_traffic_secret(&self, transcript: &[u8]) -> Secret {
        derive_secret(
            self.alg,
            self.secret.as_slice(),
            b"c hs traffic",
            transcript,
        )
    }

    /// `server_handshake_traffic_secret` from `Hash(CH..SH)`.
    pub(crate) fn server_handshake_traffic_secret(&self, transcript: &[u8]) -> Secret {
        derive_secret(
            self.alg,
            self.secret.as_slice(),
            b"s hs traffic",
            transcript,
        )
    }

    /// `client_application_traffic_secret_0` from `Hash(CH..server Finished)`.
    pub(crate) fn client_application_traffic_secret(&self, transcript: &[u8]) -> Secret {
        derive_secret(
            self.alg,
            self.secret.as_slice(),
            b"c ap traffic",
            transcript,
        )
    }

    /// `server_application_traffic_secret_0` from `Hash(CH..server Finished)`.
    pub(crate) fn server_application_traffic_secret(&self, transcript: &[u8]) -> Secret {
        derive_secret(
            self.alg,
            self.secret.as_slice(),
            b"s ap traffic",
            transcript,
        )
    }

    /// `exporter_master_secret` from `Hash(CH..server Finished)` - the seed
    /// for the application-layer [`tls_exporter`] (RFC 8446 §7.5).
    pub(crate) fn exporter_master_secret(&self, transcript: &[u8]) -> Secret {
        derive_secret(self.alg, self.secret.as_slice(), b"exp master", transcript)
    }
}

/// RFC 8446 §7.5 TLS-Exporter: derives application-layer keying material
/// from `exporter_master_secret`. Two-step HKDF: first an intermediate
/// `Secret_export`, then the caller-controlled output.
///
/// `out` and `label` are caller-supplied, so both bounds the wire format
/// imposes are checked here rather than left to the encoder:
///
/// * `out.len()` must fit HKDF-Expand's `255 * HashLen` ceiling and
///   `HkdfLabel.length`'s `u16` (the underlying `hkdf_expand` panics past
///   the first; `expand_label` past the second);
/// * A nonempty label must leave room for the `"tls13 "` prefix inside
///   `HkdfLabel.label`'s `u8` length - a longer label used to be truncated
///   silently by an `as u8` cast, producing a keystream that disagrees with
///   the peer's for no visible reason.
///
/// Either violation returns [`Error::Exporter`] with nothing
/// written.
pub(crate) fn tls_exporter(
    alg: HashAlg,
    exporter_master_secret: &Secret,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    if out.len() > 255 * alg.output_len() || out.len() > u16::MAX as usize {
        return Err(Error::Exporter(crate::tls::ExporterFault::OutputLength));
    }
    // RFC 8446 §7.1 counts the protocol prefix in opaque label<7..255>.
    if !(7..=255).contains(&(LABEL_PREFIX.len() + label.len())) {
        return Err(Error::Exporter(crate::tls::ExporterFault::LabelLength));
    }
    let empty_hash = alg.hash(&[]);
    // Secret_export = HKDF-Expand-Label(EMS, label, Hash(""), Hash.length)
    let mut export = straumr_crypto::Zeroizing::new([0u8; MAX_SECRET]);
    let n = alg.output_len();
    expand_label_dyn(
        alg,
        exporter_master_secret.as_slice(),
        label,
        empty_hash.as_slice(),
        &mut export[..n],
    );
    // Output = HKDF-Expand-Label(Secret_export, "exporter", Hash(context), L)
    let ctx_hash = alg.hash(context);
    expand_label_dyn(alg, &export[..n], b"exporter", ctx_hash.as_slice(), out);
    Ok(())
}

/// Derives `application_traffic_secret_{N+1}` from the previous-generation
/// traffic secret (RFC 8446 §7.2): `HKDF-Expand-Label(prev, "traffic upd",
/// "", Hash.length)`. Used by `KeyUpdate` re-keying.
pub(crate) fn next_traffic_secret(alg: HashAlg, prev: &Secret) -> Secret {
    let mut next = straumr_crypto::Zeroizing::new([0u8; MAX_SECRET]);
    let n = alg.output_len();
    expand_label_dyn(alg, prev.as_slice(), b"traffic upd", &[], &mut next[..n]);
    Secret::new(&next[..n])
}

/// Derives the AEAD write key and IV from a traffic secret (RFC 8446 §7.3).
pub(crate) fn traffic_key_iv(alg: HashAlg, secret: &Secret, aead: AeadAlg) -> (AeadKey, [u8; 12]) {
    let mut key = AeadKey::zeroed(aead.algorithm());
    expand_label_dyn(alg, secret.as_slice(), b"key", &[], key.bytes_mut());
    let mut iv = [0u8; 12];
    expand_label_dyn(alg, secret.as_slice(), b"iv", &[], &mut iv);
    (key, iv)
}

/// The `finished_key` for a traffic secret (RFC 8446 §4.4.4).
pub(crate) fn finished_key(alg: HashAlg, secret: &Secret) -> Secret {
    let mut out = straumr_crypto::Zeroizing::new([0u8; MAX_SECRET]);
    let n = alg.output_len();
    expand_label_dyn(alg, secret.as_slice(), b"finished", &[], &mut out[..n]);
    Secret::new(&out[..n])
}

/// The Finished message `verify_data`:
/// `HMAC(finished_key, Transcript-Hash(handshake))` (RFC 8446 §4.4.4).
pub(crate) fn finished_verify_data(
    alg: HashAlg,
    traffic_secret: &Secret,
    transcript_hash: &[u8],
) -> Secret {
    let fk = finished_key(alg, traffic_secret);
    alg.hmac(fk.as_slice(), transcript_hash)
}

/// Verifies a TLS 1.3 Finished MAC using the handshake traffic secret.
pub(crate) fn verify_finished(
    alg: HashAlg,
    traffic_secret: &Secret,
    transcript_hash: &[u8],
    presented: &[u8],
) -> Result<(), Error> {
    use straumr_crypto::ct::ConstantTimeEq;

    let expected = finished_verify_data(alg, traffic_secret, transcript_hash);
    if expected.as_slice().ct_eq(presented).declassify() {
        Ok(())
    } else {
        Err(Error::FinishedInvalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_crypto::cipher::AeadAlgorithm;
    use straumr_test_support::from_hex;

    #[test]
    fn finished_rejects_wrong_contents_and_length() {
        for alg in [HashAlg::Sha256, HashAlg::Sha384] {
            let traffic_secret = alg.hash(b"handshake traffic");
            let transcript = alg.hash(b"handshake transcript");
            let transcript = transcript.as_slice();
            let expected = finished_verify_data(alg, &traffic_secret, transcript);
            let expected = expected.as_slice();

            assert!(verify_finished(alg, &traffic_secret, transcript, expected).is_ok());
            assert!(matches!(
                verify_finished(
                    alg,
                    &traffic_secret,
                    transcript,
                    &expected[..expected.len() - 1]
                ),
                Err(Error::FinishedInvalid)
            ));
            let mut altered = expected.to_vec();
            altered[0] ^= 1;
            assert!(matches!(
                verify_finished(alg, &traffic_secret, transcript, &altered),
                Err(Error::FinishedInvalid)
            ));
        }
    }

    // RFC 8448 §3 "Simple 1-RTT Handshake" key-schedule trace (SHA-256 /
    // TLS_AES_128_GCM_SHA256).
    #[test]
    fn rfc8448_key_schedule() {
        let alg = HashAlg::Sha256;
        let ecdhe =
            from_hex::<32>("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let transcript_ch_sh =
            from_hex::<32>("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");

        let mut ks = KeySchedule::new(alg);

        // Early Secret.
        assert_eq!(
            ks.early_secret().as_slice(),
            &from_hex::<32>("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")[..]
        );

        // Handshake Secret (after the "derived" step + Extract(ECDHE)).
        ks.enter_handshake(&ecdhe);
        assert_eq!(
            ks.secret.as_slice(),
            &from_hex::<32>("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")[..]
        );

        // Handshake traffic secrets.
        let chts = ks.client_handshake_traffic_secret(&transcript_ch_sh);
        let shts = ks.server_handshake_traffic_secret(&transcript_ch_sh);
        assert_eq!(
            chts.as_slice(),
            &from_hex::<32>("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")[..]
        );
        assert_eq!(
            shts.as_slice(),
            &from_hex::<32>("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")[..]
        );

        // Server handshake key/iv (AES-128 → 16-byte key).
        let (mut skey, siv) = traffic_key_iv(alg, &shts, AeadAlg::Aes128Gcm);
        assert_eq!(skey.algorithm(), AeadAlgorithm::Aes128Gcm);
        assert_eq!(
            skey.bytes_mut(),
            from_hex::<16>("3fce516009c21727d0f2e4e86ee403bc")
        );
        assert_eq!(siv, from_hex::<12>("5d313eb2671276ee13000b30"));

        // Client handshake key/iv.
        let (mut ckey, civ) = traffic_key_iv(alg, &chts, AeadAlg::Aes128Gcm);
        assert_eq!(ckey.algorithm(), AeadAlgorithm::Aes128Gcm);
        assert_eq!(
            ckey.bytes_mut(),
            from_hex::<16>("dbfaa693d1762c5b666af5d950258d01")
        );
        assert_eq!(civ, from_hex::<12>("5bd3c71b836e0b76bb73265f"));

        // Server finished_key.
        let sfin = finished_key(alg, &shts);
        assert_eq!(
            sfin.as_slice(),
            &from_hex::<32>("008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8")[..]
        );

        // Master Secret.
        ks.enter_master();
        assert_eq!(
            ks.secret.as_slice(),
            &from_hex::<32>("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919")[..]
        );
    }

    /// RFC 8446 §7.5: the exporter's `out` and `label` are caller-supplied.
    /// An output past HKDF's `255 * HashLen` ceiling used to panic inside
    /// `hkdf_expand`, and a label longer than 249 bytes was silently
    /// truncated by an `as u8` cast (producing a keystream no peer could
    /// reproduce). Both must be refused instead.
    #[test]
    fn tls_exporter_rejects_out_of_range_output_and_label() {
        for alg in [HashAlg::Sha256, HashAlg::Sha384] {
            let ems = Secret::new(&alloc::vec![0x42u8; alg.output_len()]);
            let hash_len = alg.output_len();

            // Largest legal output still works.
            let mut ok = alloc::vec![0u8; 255 * hash_len];
            assert!(tls_exporter(alg, &ems, b"EXPORTER-test", b"ctx", &mut ok).is_ok());
            assert!(ok.iter().any(|b| *b != 0));

            // One byte past the HKDF ceiling.
            let mut too_long = alloc::vec![0u8; 255 * hash_len + 1];
            assert!(matches!(
                tls_exporter(alg, &ems, b"EXPORTER-test", b"ctx", &mut too_long),
                Err(Error::Exporter(crate::tls::ExporterFault::OutputLength))
            ));
            assert!(too_long.iter().all(|b| *b == 0), "nothing may be written");

            // The six-byte prefix leaves room for 1 to 249 caller bytes.
            let mut out = [0u8; 32];
            assert_eq!(
                tls_exporter(alg, &ems, b"", b"ctx", &mut out),
                Err(Error::Exporter(crate::tls::ExporterFault::LabelLength))
            );
            assert_eq!(out, [0; 32]);
            assert!(tls_exporter(alg, &ems, b"x", b"", &mut out).is_ok());
            assert!(tls_exporter(alg, &ems, &alloc::vec![b'x'; 249], b"", &mut out).is_ok());
            assert!(matches!(
                tls_exporter(alg, &ems, &alloc::vec![b'x'; 250], b"", &mut out),
                Err(Error::Exporter(crate::tls::ExporterFault::LabelLength))
            ));
            assert_eq!(
                tls_exporter(alg, &ems, b"", b"", &mut too_long),
                Err(Error::Exporter(crate::tls::ExporterFault::OutputLength))
            );
            assert!(too_long.iter().all(|&b| b == 0));
        }
    }
}
