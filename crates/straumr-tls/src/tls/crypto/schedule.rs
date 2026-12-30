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
//! not known until the `ServerHello` is processed. A [`Secret`] is one output of
//! either hash and knows which. A [`TrafficSecret`] also knows the AEAD that its keys
//! are for, and only the [`KeySchedule`] of a suite makes one. So nobody passes a hash or a
//! suite beside a secret, and no length is left to check at run time but those that an
//! application gives an exporter.

use super::aead::RecordCrypter;
use super::suite::Suite13;
use crate::tls::{Error, ExporterFault};
use alloc::vec::Vec;
use straumr_crypto::Zeroizing;
use straumr_crypto::cipher::{AeadAlgorithm, AeadKey};
use straumr_crypto::hash::{Digest, HashId, Hmac, HmacKey, IdentifiedDigest};
use straumr_crypto::kdf::{Prk, Salt, hkdf_expand, hkdf_extract};

/// A public digest used as a derivation context or signed transcript.
#[derive(Clone, Copy)]
pub(crate) enum TranscriptHash {
    Sha256([u8; 32]),
    Sha384([u8; 48]),
}
impl From<[u8; 32]> for TranscriptHash {
    fn from(bytes: [u8; 32]) -> Self {
        Self::Sha256(bytes)
    }
}
impl From<[u8; 48]> for TranscriptHash {
    fn from(bytes: [u8; 48]) -> Self {
        Self::Sha384(bytes)
    }
}
impl TranscriptHash {
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Sha256(bytes) => bytes,
            Self::Sha384(bytes) => bytes,
        }
    }
    fn len(&self) -> u8 {
        match self {
            Self::Sha256(_) => 32,
            Self::Sha384(_) => 48,
        }
    }
}

pub(crate) struct ExporterSecret(Secret);
impl ExporterSecret {
    pub(crate) fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
    #[cfg(test)]
    pub(crate) fn fixture(bytes: [u8; 32]) -> Self {
        Self(Secret::from(bytes))
    }
}

/// A secret of the key schedule, held inline.
///
/// Deliberately NOT `Copy`: the buffer is wiped on drop (by
/// [`Zeroizing`]), so long-lived holders do not retain key material after teardown. (Like
/// every drop-wipe, this scrubs the final resting place; intermediate moves can still leave
/// transient stack copies behind.)
#[derive(Clone)]
pub(crate) enum Secret {
    Sha256(Zeroizing<[u8; 32]>),
    Sha384(Zeroizing<[u8; 48]>),
}

/// Runs `$body` with the digest of a [`Secret`] as `$digest` and its bytes as `$bytes`.
macro_rules! with_secret {
    ($secret:expr, |$digest:ident, $bytes:ident| $body:expr) => {
        match $secret {
            Secret::Sha256($bytes) => {
                type $digest = straumr_crypto::hash::Sha256;
                $body
            }
            Secret::Sha384($bytes) => {
                type $digest = straumr_crypto::hash::Sha384;
                $body
            }
        }
    };
}

impl From<Zeroizing<[u8; 32]>> for Secret {
    fn from(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self::Sha256(bytes)
    }
}

impl From<Zeroizing<[u8; 48]>> for Secret {
    fn from(bytes: Zeroizing<[u8; 48]>) -> Self {
        Self::Sha384(bytes)
    }
}

impl From<[u8; 32]> for Secret {
    fn from(bytes: [u8; 32]) -> Self {
        Self::Sha256(bytes.into())
    }
}

impl From<[u8; 48]> for Secret {
    fn from(bytes: [u8; 48]) -> Self {
        Self::Sha384(bytes.into())
    }
}

impl Secret {
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Sha256(bytes) => &bytes[..],
            Self::Sha384(bytes) => &bytes[..],
        }
    }

    /// `Derive-Secret(self, label, context)`, or with `None` HKDF-Expand-Label with an empty
    /// context: one more output of the same hash. An empty context is not the hash of
    /// nothing, which is a context too.
    fn derive(&self, label: Label<'_>, context: Option<&TranscriptHash>) -> Self {
        with_secret!(self, |D, secret| {
            Self::from(expand_label::<D, { D::OUTPUT_LEN }>(secret, label, context))
        })
    }

    /// The MAC of `message` under this secret.
    fn hmac(&self, message: &[u8]) -> Self {
        with_secret!(self, |D, secret| {
            Self::from(Hmac::<D>::mac(HmacKey::new(&secret[..]), message).into_bytes())
        })
    }

    /// HKDF-Extract with this as the salt.
    fn extract(&self, ikm: &[u8]) -> Self {
        with_secret!(self, |D, salt| {
            Self::from(hkdf_extract::<D>(Salt(&salt[..]), ikm).into_output())
        })
    }

    /// HKDF-Extract with this as the salt, of as many zeros as the hash has bytes, which RFC
    /// 8446 §7.1 puts where there is no input.
    fn extract_nothing(&self) -> Self {
        with_secret!(self, |D, salt| {
            Self::from(hkdf_extract::<D>(Salt(&salt[..]), &[0; D::OUTPUT_LEN]).into_output())
        })
    }
}

/// The label of an HKDF-Expand-Label, whose length with the prefix is known to fit its octet.
#[derive(Clone, Copy)]
struct Label<'a> {
    text: &'a [u8],
    /// Of the prefix and the text.
    len: u8,
}

macro_rules! schedule_labels {
    ($($name:ident = $text:literal),+ $(,)?) => {
        impl Label<'static> {
            $(const $name: Self = match Label::checked($text) {
                Some(label) => label,
                None => panic!("a label of the schedule is empty or too long"),
            };)+
        }
    };
}

schedule_labels! {
    DERIVED = b"derived",
    CLIENT_HANDSHAKE = b"c hs traffic",
    SERVER_HANDSHAKE = b"s hs traffic",
    CLIENT_APPLICATION = b"c ap traffic",
    SERVER_APPLICATION = b"s ap traffic",
    EXPORTER_MASTER = b"exp master",
    EXPORTER = b"exporter",
    UPDATE = b"traffic upd",
    KEY = b"key",
    IV = b"iv",
    FINISHED = b"finished",
}

// HKDF limits the number of blocks independently of the negotiated digest.
pub(in crate::tls) const EXPORTER_BLOCKS: usize = {
    use straumr_crypto::hash::Sha256;
    Prk::<Sha256>::MAX_OUTPUT_LEN / Sha256::OUTPUT_LEN
};
pub(in crate::tls) const EXPORTER_LABEL_BYTES: usize = u8::MAX as usize - Label::PREFIX.len();

impl<'a> Label<'a> {
    const PREFIX: &'static [u8] = b"tls13 ";

    /// RFC 8446 §7.1 counts the prefix in `opaque label<7..255>`.
    const fn checked(text: &'a [u8]) -> Option<Self> {
        if text.is_empty() || text.len() > EXPORTER_LABEL_BYTES {
            return None;
        }
        let [.., len] = (Self::PREFIX.len() + text.len()).to_be_bytes();
        Some(Self { text, len })
    }

    /// The `HkdfLabel` of RFC 8446 §7.1:
    ///
    /// ```text
    /// struct {
    ///   uint16 length = Length;
    ///   opaque label<7..255> = "tls13 " + Label;
    ///   opaque context<0..255> = Context;
    /// } HkdfLabel;
    /// ```
    fn info(self, length: [u8; 2], context: Option<&TranscriptHash>) -> Vec<u8> {
        let hash = context.map_or(&[][..], TranscriptHash::as_slice);
        let mut info = Vec::with_capacity(4 + usize::from(self.len) + hash.len());
        info.extend_from_slice(&length);
        info.push(self.len);
        info.extend_from_slice(Self::PREFIX);
        info.extend_from_slice(self.text);
        info.push(context.map_or(0, TranscriptHash::len));
        info.extend_from_slice(hash);
        info
    }
}

/// HKDF-Expand-Label (RFC 8446 §7.1) to a length that is known here, which has to be one that
/// HKDF can give and that `HkdfLabel.length` can say.
fn expand_label<D: Digest, const N: usize>(
    secret: &Zeroizing<D::Output>,
    label: Label<'_>,
    context: Option<&TranscriptHash>,
) -> Zeroizing<[u8; N]> {
    const {
        assert!(N <= Prk::<D>::MAX_OUTPUT_LEN && N <= 0xffff);
    }
    let [.., high, low] = N.to_be_bytes();
    Prk::<D>::from_output(secret.clone()).expand_array(&label.info([high, low], context))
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
    pub(crate) fn hash(self, messages: &[u8]) -> TranscriptHash {
        self.hash_two(messages, &[])
    }

    /// The hash of `first` and `second` as one string.
    pub(crate) fn hash_two(self, first: &[u8], second: &[u8]) -> TranscriptHash {
        with_suite_hash!(self, |D| {
            let mut hash = D::new();
            hash.update(first);
            hash.update(second);
            TranscriptHash::from(hash.finalize())
        })
    }

    /// The Early Secret, `HKDF-Extract(0, 0)`: with no PSK, RFC 8446 §7.1 has a string of
    /// `Hash.length` zeros in its place.
    fn early_secret(self) -> Secret {
        // As the salt, zeros are what HKDF takes for none.
        match self {
            Self::Sha256 => Secret::from([0; 32]),
            Self::Sha384 => Secret::from([0; 48]),
        }
        .extract_nothing()
    }
}

/// A secret that record keys come from, with the AEAD that they are for. Both are of the
/// suite that the [`KeySchedule`] was made for, and stay together through every key update.
#[derive(Clone)]
pub(crate) struct TrafficSecret {
    secret: Secret,
    aead: AeadAlgorithm,
}

impl TrafficSecret {
    #[cfg(test)]
    pub(crate) fn of(aead: AeadAlgorithm, secret: impl Into<Secret>) -> Self {
        let secret = secret.into();
        Self { secret, aead }
    }

    /// For TLS_AES_128_GCM_SHA256.
    #[cfg(test)]
    pub(crate) fn aes128(secret: [u8; 32]) -> Self {
        Self::of(AeadAlgorithm::Aes128Gcm, secret)
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        self.secret.as_slice()
    }

    pub(crate) fn aead(&self) -> AeadAlgorithm {
        self.aead
    }

    /// The record protection under this secret, from its first record.
    pub(crate) fn crypter(&self) -> RecordCrypter {
        RecordCrypter::new(self)
    }

    /// `application_traffic_secret_{N+1}` from the one before it (RFC 8446 §7.2):
    /// `HKDF-Expand-Label(prev, "traffic upd", "", Hash.length)`, for a `KeyUpdate`.
    pub(crate) fn next(&self) -> Self {
        Self {
            secret: self.secret.derive(Label::UPDATE, None),
            aead: self.aead,
        }
    }

    /// The AEAD key and the IV (RFC 8446 §7.3).
    pub(super) fn key_iv(&self) -> (AeadKey, Zeroizing<[u8; 12]>) {
        with_secret!(&self.secret, |D, secret| {
            let key = match self.aead {
                AeadAlgorithm::Aes128Gcm => {
                    AeadKey::aes_128_gcm(expand_label::<D, _>(secret, Label::KEY, None))
                }
                AeadAlgorithm::Aes256Gcm => {
                    AeadKey::aes_256_gcm(expand_label::<D, _>(secret, Label::KEY, None))
                }
                AeadAlgorithm::ChaCha20Poly1305 => {
                    AeadKey::chacha20_poly1305(expand_label::<D, _>(secret, Label::KEY, None))
                }
            };
            (key, expand_label::<D, 12>(secret, Label::IV, None))
        })
    }

    /// The `finished_key` (RFC 8446 §4.4.4).
    fn finished_key(&self) -> Secret {
        self.secret.derive(Label::FINISHED, None)
    }

    /// The Finished message `verify_data`:
    /// `HMAC(finished_key, Transcript-Hash(handshake))` (RFC 8446 §4.4.4).
    pub(crate) fn finished_verify_data(&self, transcript: &TranscriptHash) -> Secret {
        self.finished_key().hmac(transcript.as_slice())
    }

    /// Verifies the Finished MAC of the side whose handshake traffic secret this is.
    pub(crate) fn verify_finished(
        &self,
        transcript: &TranscriptHash,
        presented: &[u8],
    ) -> Result<(), Error> {
        use straumr_crypto::ct::ConstantTimeEq;

        let expected = self.finished_verify_data(transcript);
        if expected.as_slice().ct_eq(presented).declassify() {
            Ok(())
        } else {
            Err(Error::FinishedInvalid)
        }
    }
}

/// Only the handshake stage crosses the ServerHello boundary. Borrow it
/// for the master stage so the flight's box wipes the handshake secret
/// in place when dropped. Moving it out could leave a copy in freed memory.
pub(crate) struct KeySchedule(Chain);

pub(crate) struct HandshakeSecrets {
    pub(crate) client: TrafficSecret,
    pub(crate) server: TrafficSecret,
}

pub(crate) struct ApplicationSecrets {
    pub(crate) client: TrafficSecret,
    pub(crate) server: TrafficSecret,
    pub(crate) exporter: ExporterSecret,
}

impl KeySchedule {
    pub(crate) fn handshake(
        suite: Suite13,
        shared: super::kex::tls13::Shared,
        transcript: &TranscriptHash,
    ) -> (Self, HandshakeSecrets) {
        let mut chain = Chain::new(suite);
        chain.enter_handshake(shared.bytes());
        drop(shared);
        let secrets = HandshakeSecrets {
            client: chain.client_handshake_traffic_secret(transcript),
            server: chain.server_handshake_traffic_secret(transcript),
        };
        (Self(chain), secrets)
    }

    pub(crate) fn application(&self, transcript: &TranscriptHash) -> ApplicationSecrets {
        let master = self.0.master();
        ApplicationSecrets {
            client: master.client_application_traffic_secret(transcript),
            server: master.server_application_traffic_secret(transcript),
            exporter: master.exporter_master_secret(transcript),
        }
    }
}

struct Chain {
    aead: AeadAlgorithm,
    secret: Secret,
}

impl Chain {
    /// Starts the schedule of a suite at the Early Secret.
    fn new(suite: Suite13) -> Self {
        Self {
            aead: suite.aead,
            secret: suite.hash.early_secret(),
        }
    }

    /// Advances Early → Handshake Secret with the (EC)DHE shared secret.
    fn enter_handshake(&mut self, ecdhe: &[u8]) {
        self.secret = self.salt_for_next().extract(ecdhe);
    }

    /// Advances Handshake → Master Secret (extract with a zero IKM).
    fn master(&self) -> Self {
        Self {
            aead: self.aead,
            secret: self.salt_for_next().extract_nothing(),
        }
    }

    /// `Derive-Secret(current, "derived", "")` - the chaining step between
    /// extracts.
    fn salt_for_next(&self) -> Secret {
        let empty = with_secret!(&self.secret, |D, _secret| TranscriptHash::from(D::digest(
            &[]
        )));
        self.secret.derive(Label::DERIVED, Some(&empty))
    }

    fn traffic(&self, label: Label<'_>, transcript: &TranscriptHash) -> TrafficSecret {
        TrafficSecret {
            secret: self.secret.derive(label, Some(transcript)),
            aead: self.aead,
        }
    }

    /// `client_handshake_traffic_secret` from `Hash(CH..SH)`.
    fn client_handshake_traffic_secret(&self, transcript: &TranscriptHash) -> TrafficSecret {
        self.traffic(Label::CLIENT_HANDSHAKE, transcript)
    }

    /// `server_handshake_traffic_secret` from `Hash(CH..SH)`.
    fn server_handshake_traffic_secret(&self, transcript: &TranscriptHash) -> TrafficSecret {
        self.traffic(Label::SERVER_HANDSHAKE, transcript)
    }

    /// `client_application_traffic_secret_0` from `Hash(CH..server Finished)`.
    fn client_application_traffic_secret(&self, transcript: &TranscriptHash) -> TrafficSecret {
        self.traffic(Label::CLIENT_APPLICATION, transcript)
    }

    /// `server_application_traffic_secret_0` from `Hash(CH..server Finished)`.
    fn server_application_traffic_secret(&self, transcript: &TranscriptHash) -> TrafficSecret {
        self.traffic(Label::SERVER_APPLICATION, transcript)
    }

    /// `exporter_master_secret` from `Hash(CH..server Finished)` - the seed
    /// for the application-layer [`tls_exporter`] (RFC 8446 §7.5).
    fn exporter_master_secret(&self, transcript: &TranscriptHash) -> ExporterSecret {
        ExporterSecret(self.secret.derive(Label::EXPORTER_MASTER, Some(transcript)))
    }
}

/// RFC 8446 §7.5 TLS-Exporter: derives application-layer keying material
/// from `exporter_master_secret`. Two-step HKDF: first an intermediate
/// `Secret_export`, then the caller-controlled output.
///
/// `out` and `label` are caller-supplied, so both bounds of the wire format are checked here:
///
/// * `out.len()` must fit HKDF-Expand's `255 * HashLen` ceiling, which is below what
///   `HkdfLabel.length` can say;
/// * a nonempty label must leave room for the `"tls13 "` prefix inside
///   `HkdfLabel.label`'s `u8` length.
///
/// Either violation returns [`Error::Exporter`] with nothing
/// written. The length comes first.
pub(crate) fn tls_exporter(
    exporter_master_secret: &ExporterSecret,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    const TOO_LONG: Error = Error::Exporter(ExporterFault::OutputLength);
    let length = u16::try_from(out.len()).map_err(|_| TOO_LONG)?;
    with_secret!(&exporter_master_secret.0, |D, secret| {
        if out.len() > Prk::<D>::MAX_OUTPUT_LEN {
            return Err(TOO_LONG);
        }
        let label = Label::checked(label).ok_or(Error::Exporter(ExporterFault::LabelLength))?;
        // Secret_export = HKDF-Expand-Label(EMS, label, Hash(""), Hash.length)
        let nothing = TranscriptHash::from(D::digest(&[]));
        let export = expand_label::<D, { D::OUTPUT_LEN }>(secret, label, Some(&nothing));
        // Output = HKDF-Expand-Label(Secret_export, "exporter", Hash(context), L)
        let context = TranscriptHash::from(D::digest(context));
        let info = Label::EXPORTER.info(length.to_be_bytes(), Some(&context));
        hkdf_expand::<D>(&Prk::from_output(export), &info, out).map_err(|_| TOO_LONG)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_test_support::from_hex;

    #[test]
    fn finished_rejects_wrong_contents_and_length() {
        for alg in [HashAlg::Sha256, HashAlg::Sha384] {
            let secret = alg.early_secret();
            let traffic_secret = TrafficSecret::of(AeadAlgorithm::Aes128Gcm, secret);
            let transcript = alg.hash(b"handshake transcript");
            let expected = traffic_secret.finished_verify_data(&transcript);
            let expected = expected.as_slice();
            assert_eq!(expected.len(), alg.output_len());

            let verify = |presented: &[u8]| traffic_secret.verify_finished(&transcript, presented);
            assert_eq!(verify(expected), Ok(()));
            for wrong in [&expected[..expected.len() - 1], &[]] {
                assert_eq!(verify(wrong), Err(Error::FinishedInvalid));
            }
            let mut altered = expected.to_vec();
            altered[0] ^= 1;
            assert_eq!(verify(&altered), Err(Error::FinishedInvalid));
        }
    }

    // RFC 8448 §3 "Simple 1-RTT Handshake" key-schedule trace (SHA-256 /
    // TLS_AES_128_GCM_SHA256).
    #[test]
    fn rfc8448_key_schedule() {
        let ecdhe =
            from_hex::<32>("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let transcript_ch_sh = TranscriptHash::from(from_hex::<32>(
            "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8",
        ));

        let mut ks = Chain::new(
            crate::tls::SupportedCipherSuite::Aes128GcmSha256
                .params()
                .tls13()
                .unwrap(),
        );

        // Early Secret.
        assert_eq!(
            ks.secret.as_slice(),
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
        let (skey, siv) = shts.key_iv();
        assert_eq!(skey.algorithm(), AeadAlgorithm::Aes128Gcm);
        assert_eq!(
            skey.as_bytes(),
            from_hex::<16>("3fce516009c21727d0f2e4e86ee403bc")
        );
        assert_eq!(*siv, from_hex::<12>("5d313eb2671276ee13000b30"));

        // Client handshake key/iv.
        let (ckey, civ) = chts.key_iv();
        assert_eq!(ckey.algorithm(), AeadAlgorithm::Aes128Gcm);
        assert_eq!(
            ckey.as_bytes(),
            from_hex::<16>("dbfaa693d1762c5b666af5d950258d01")
        );
        assert_eq!(*civ, from_hex::<12>("5bd3c71b836e0b76bb73265f"));

        // Server finished_key.
        let sfin = shts.finished_key();
        assert_eq!(
            sfin.as_slice(),
            &from_hex::<32>("008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8")[..]
        );

        // Master Secret.
        let ks = ks.master();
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
            let ems = ExporterSecret(alg.early_secret());
            let hash_len = alg.output_len();

            // Largest legal output still works.
            let mut ok = alloc::vec![0u8; 255 * hash_len];
            assert!(tls_exporter(&ems, b"EXPORTER-test", b"ctx", &mut ok).is_ok());
            assert!(ok.iter().any(|b| *b != 0));

            // One byte past the HKDF ceiling.
            let mut too_long = alloc::vec![0u8; 255 * hash_len + 1];
            assert!(matches!(
                tls_exporter(&ems, b"EXPORTER-test", b"ctx", &mut too_long),
                Err(Error::Exporter(ExporterFault::OutputLength))
            ));
            assert!(too_long.iter().all(|b| *b == 0), "nothing may be written");

            // The six-byte prefix leaves room for 1 to 249 caller bytes.
            let mut out = [0u8; 32];
            assert_eq!(
                tls_exporter(&ems, b"", b"ctx", &mut out),
                Err(Error::Exporter(ExporterFault::LabelLength))
            );
            assert_eq!(out, [0; 32]);
            assert!(tls_exporter(&ems, b"x", b"", &mut out).is_ok());
            assert!(tls_exporter(&ems, &alloc::vec![b'x'; 249], b"", &mut out).is_ok());
            assert!(matches!(
                tls_exporter(&ems, &alloc::vec![b'x'; 250], b"", &mut out),
                Err(Error::Exporter(ExporterFault::LabelLength))
            ));
            assert_eq!(
                tls_exporter(&ems, b"", b"", &mut too_long),
                Err(Error::Exporter(ExporterFault::OutputLength))
            );
            assert!(too_long.iter().all(|&b| b == 0));
        }
    }
}
