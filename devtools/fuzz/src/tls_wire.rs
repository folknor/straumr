//! TLS records, key schedules and proofs, read and written from the RFCs and not with the code of
//! straumr-tls, whose bytes are judged by this. The primitives are those of straumr-crypto.
//!
//! The secrets come from a key log. So this shows that a conversation is consistent with them,
//! and not that they are right. That is known only where the scripted server of
//! [`tls_handshake`](crate::tls_handshake) exchanged the keys, which works them out by itself. For
//! the other groups it is for the test vectors and the OpenSSL peers in the tests of straumr-tls.

use crate::tls_peers::Endpoint;
use straumr_tls::tls::ProtocolVersion;

use std::cell::RefCell;

use straumr_crypto::{
    cipher::{Aead, AeadAlgorithm, AeadTag, Nonce96},
    ec::{CurveId, EcdsaPrivateKey, EcdsaSignature},
    hash::{Digest, HmacKey, HmacSha256, Sha256, Sha384, Sha512},
    keys::AnyPublicKey,
    mldsa,
    rsa::{DigestPss, RsaPrivateKey},
};
use straumr_tls::tls::KeyLog;

use straumr_test_crypto::FixtureDrbg;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ContentType(pub u8);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageKind(pub u8);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extension(pub u16);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scheme(pub [u8; 2]);
/// The extension with which a client asks for an OCSP response.
pub const STATUS_REQUEST: Extension = Extension(5);
pub const ALPN: Extension = Extension(16);
pub const EXTENDED_MASTER_SECRET: Extension = Extension(23);
pub const SUPPORTED_VERSIONS: Extension = Extension(43);
pub const KEY_SHARE: Extension = Extension(51);

pub const CHANGE_CIPHER_SPEC: ContentType = ContentType(20);
pub const ALERT: ContentType = ContentType(21);
pub const HANDSHAKE: ContentType = ContentType(22);
pub const APPLICATION_DATA: ContentType = ContentType(23);

pub mod kind {
    use super::MessageKind;
    pub const HELLO_REQUEST: MessageKind = MessageKind(0);
    pub const CLIENT_HELLO: MessageKind = MessageKind(1);
    pub const SERVER_HELLO: MessageKind = MessageKind(2);
    pub const ENCRYPTED_EXTENSIONS: MessageKind = MessageKind(8);
    pub const CERTIFICATE: MessageKind = MessageKind(11);
    pub const SERVER_KEY_EXCHANGE: MessageKind = MessageKind(12);
    pub const CERTIFICATE_REQUEST: MessageKind = MessageKind(13);
    pub const SERVER_HELLO_DONE: MessageKind = MessageKind(14);
    pub const CERTIFICATE_VERIFY: MessageKind = MessageKind(15);
    pub const CLIENT_KEY_EXCHANGE: MessageKind = MessageKind(16);
    pub const FINISHED: MessageKind = MessageKind(20);
    pub const CERTIFICATE_STATUS: MessageKind = MessageKind(22);
    pub const KEY_UPDATE: MessageKind = MessageKind(24);
    pub const MESSAGE_HASH: MessageKind = MessageKind(254);
}

/// RFC 8446 section 4.1.3.
pub const RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

pub const MASTER: &str = "CLIENT_RANDOM";
pub const CLIENT_HANDSHAKE: &str = "CLIENT_HANDSHAKE_TRAFFIC_SECRET";
pub const SERVER_HANDSHAKE: &str = "SERVER_HANDSHAKE_TRAFFIC_SECRET";
pub const CLIENT_APPLICATION: &str = "CLIENT_TRAFFIC_SECRET_0";
pub const SERVER_APPLICATION: &str = "SERVER_TRAFFIC_SECRET_0";
pub const EXPORTER: &str = "EXPORTER_SECRET";

/// The key log of the conversation in this thread.
pub struct Secrets;

thread_local! {
    static LOG: RefCell<Vec<(String, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
}

impl KeyLog for Secrets {
    fn log(&self, record: straumr_tls::tls::KeyLogRecord<'_>) {
        let label = record.label();
        let secret = record.secret();
        LOG.with_borrow_mut(|log| log.push((label.to_owned(), secret.to_vec())));
    }
}

impl Secrets {
    pub fn forget() {
        LOG.with_borrow_mut(Vec::clear);
    }

    pub fn get(label: &str) -> Option<Vec<u8>> {
        LOG.with_borrow(|log| {
            let found = log.iter().find(|(name, _)| name == label);
            found.map(|(_, secret)| secret.clone())
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    pub fn of(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(bytes).to_vec(),
            Self::Sha384 => Sha384::digest(bytes).to_vec(),
        }
    }

    fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn mac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Sha256 => HmacSha256::new(HmacKey::new(key))
                .mac_parts(parts)
                .as_ref()
                .to_vec(),
            Self::Sha384 => straumr_crypto::hash::Hmac::<Sha384>::new(HmacKey::new(key))
                .mac_parts(parts)
                .as_ref()
                .to_vec(),
        }
    }

    /// HKDF-Expand-Label (RFC 8446 section 7.1) with an empty context.
    fn expand_label(self, secret: &[u8], label: &str, len: usize) -> Vec<u8> {
        self.expand_label_for(secret, label, &[], len)
    }

    fn expand_label_for(self, secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
        let label = [b"tls13 ", label.as_bytes()].concat();
        let info = [
            &u16::try_from(len).unwrap().to_be_bytes()[..],
            &[u8::try_from(label.len()).unwrap()],
            &label,
            &[u8::try_from(context.len()).unwrap()],
            context,
        ]
        .concat();
        // Nothing here is longer than one block of it.
        assert!(len <= self.len());
        let mut out = self.mac(secret, &[&info, &[1]]);
        out.truncate(len);
        out
    }

    /// The PRF of TLS 1.2 (RFC 5246 section 5).
    fn prf(self, secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut a = self.mac(secret, &[label, seed]);
        while out.len() < len {
            straumr_fuzz_engine::turn();
            out.extend(self.mac(secret, &[&a, label, seed]));
            a = self.mac(secret, &[&a]);
        }
        out.truncate(len);
        out
    }

    /// The secrets of TLS 1.3 without a key from before (RFC 8446 section 7.1), by their names in
    /// a key log. `hello` and `finished` are the hashes of the transcript through that message of
    /// the server. Without the second there are only those of the handshake.
    pub fn schedule13(
        self,
        shared: &[u8],
        hello: &[u8],
        finished: Option<&[u8]>,
    ) -> Vec<(&'static str, Vec<u8>)> {
        let derive = |secret: &[u8], label, transcript: &[u8]| {
            self.expand_label_for(secret, label, transcript, self.len())
        };
        let (none, zeros) = (self.of(&[]), vec![0; self.len()]);
        let early = self.mac(&zeros, &[&zeros]);
        let handshake = self.mac(&derive(&early, "derived", &none), &[shared]);
        let mut out = vec![
            (CLIENT_HANDSHAKE, derive(&handshake, "c hs traffic", hello)),
            (SERVER_HANDSHAKE, derive(&handshake, "s hs traffic", hello)),
        ];
        if let Some(finished) = finished {
            let master = self.mac(&derive(&handshake, "derived", &none), &[&zeros]);
            out.extend([
                (
                    CLIENT_APPLICATION,
                    derive(&master, "c ap traffic", finished),
                ),
                (
                    SERVER_APPLICATION,
                    derive(&master, "s ap traffic", finished),
                ),
                (EXPORTER, derive(&master, "exp master", finished)),
            ]);
        }
        out
    }

    /// The master secret of TLS 1.2 that is bound to the messages through the key exchange of the
    /// client, whose hash is `session` (RFC 7627 section 4).
    pub fn master12(self, shared: &[u8], session: &[u8]) -> Vec<u8> {
        self.prf(shared, b"extended master secret", session, 48)
    }

    /// 32 bytes for `label` without a context (RFC 8446 section 7.5).
    pub fn exported13(self, exporter: &[u8], label: &str) -> Vec<u8> {
        let none = self.of(&[]);
        let secret = self.expand_label_for(exporter, label, &none, self.len());
        self.expand_label_for(&secret, "exporter", &none, 32)
    }

    /// The same for TLS 1.2 (RFC 5705 section 4).
    pub fn exported12(self, master: &[u8], label: &str, randoms: &Randoms) -> Vec<u8> {
        let seed = [randoms.client, randoms.server].concat();
        self.prf(master, label.as_bytes(), &seed, 32)
    }

    /// The secret that a KeyUpdate leads to.
    pub fn next_secret(self, secret: &[u8]) -> Vec<u8> {
        self.expand_label(secret, "traffic upd", self.len())
    }

    /// What a Finished of TLS 1.3 says of a `transcript` that is hashed already.
    pub fn finished13(self, secret: &[u8], transcript: &[u8]) -> Vec<u8> {
        self.mac(
            &self.expand_label(secret, "finished", self.len()),
            &[transcript],
        )
    }

    /// The same for TLS 1.2.
    pub fn finished12(self, master: &[u8], role: Endpoint, transcript: &[u8]) -> Vec<u8> {
        let label: &[u8] = if role == Endpoint::Client {
            b"client finished"
        } else {
            b"server finished"
        };
        self.prf(master, label, transcript, 12)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Suite {
    pub version: ProtocolVersion,
    pub hash: Hash,
    aead: AeadAlgorithm,
}

impl Suite {
    /// All that straumr-tls has.
    pub fn of(codepoint: u16) -> Option<Self> {
        use AeadAlgorithm::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
        let (version, hash, aead) = match codepoint {
            0x1301 => (ProtocolVersion::TLSv1_3, Hash::Sha256, Aes128Gcm),
            0x1302 => (ProtocolVersion::TLSv1_3, Hash::Sha384, Aes256Gcm),
            0x1303 => (ProtocolVersion::TLSv1_3, Hash::Sha256, ChaCha20Poly1305),
            // With ECDSA, and with RSA.
            0xC02B | 0xC02F => (ProtocolVersion::TLSv1_2, Hash::Sha256, Aes128Gcm),
            0xC02C | 0xC030 => (ProtocolVersion::TLSv1_2, Hash::Sha384, Aes256Gcm),
            0xCCA9 | 0xCCA8 => (ProtocolVersion::TLSv1_2, Hash::Sha256, ChaCha20Poly1305),
            _ => return None,
        };
        Some(Self {
            version,
            hash,
            aead,
        })
    }
}

#[derive(Clone, Copy)]
struct RecordNumber(u64);
/// The key of one direction, with the number of the next record.
pub struct RecordKey {
    aead: Aead,
    iv: Vec<u8>,
    version: ProtocolVersion,
    number: RecordNumber,
}

impl RecordKey {
    fn new(suite: Suite, key: &[u8], iv: &[u8]) -> Self {
        let expanded = suite.aead.import_key(key).unwrap();
        Self {
            aead: Aead::new(&expanded),
            iv: iv.to_vec(),
            version: suite.version,
            number: RecordNumber(0),
        }
    }

    pub fn tls13(suite: Suite, secret: &[u8]) -> Self {
        let key = suite.hash.expand_label(secret, "key", suite.aead.key_len());
        Self::new(suite, &key, &suite.hash.expand_label(secret, "iv", 12))
    }

    /// Of the client or of the server, by the key block of RFC 5246 section 6.3.
    pub fn tls12(suite: Suite, master: &[u8], randoms: &Randoms, role: Endpoint) -> Self {
        let key = suite.aead.key_len();
        // RFC 5288 has the rest of the nonce in the record, RFC 7905 has none there.
        let iv = if suite.aead == AeadAlgorithm::ChaCha20Poly1305 {
            12
        } else {
            4
        };
        let seed = [randoms.server, randoms.client].concat();
        let block = suite
            .hash
            .prf(master, b"key expansion", &seed, 2 * (key + iv));
        let side = usize::from(role == Endpoint::Server);
        let iv_at = 2 * key + side * iv;
        Self::new(
            suite,
            &block[side * key..][..key],
            &block[iv_at..iv_at + iv],
        )
    }

    fn has_explicit_nonce(&self) -> bool {
        self.iv.len() == 4
    }

    fn nonce(&self) -> Nonce96 {
        let number = self.number.0.to_be_bytes();
        let mut nonce = [0; 12];
        nonce[..self.iv.len()].copy_from_slice(&self.iv);
        if self.has_explicit_nonce() {
            nonce[4..].copy_from_slice(&number);
        } else {
            for (byte, number) in nonce[4..].iter_mut().zip(number) {
                *byte ^= number;
            }
        }
        Nonce96(nonce)
    }

    fn data12(&self, content: ContentType, version: [u8; 2], len: usize) -> Vec<u8> {
        let len = u16::try_from(len).unwrap().to_be_bytes();
        [
            &self.number.0.to_be_bytes()[..],
            &[content.0],
            &version,
            &len,
        ]
        .concat()
    }

    /// The next record, with `padding` zeros if the version has room for them.
    pub fn seal(
        &mut self,
        content: ContentType,
        version: [u8; 2],
        body: &[u8],
        padding: usize,
    ) -> Vec<u8> {
        let nonce = self.nonce();
        let mut text = body.to_vec();
        let (header, explicit) = if self.version == ProtocolVersion::TLSv1_3 {
            text.push(content.0);
            text.resize(text.len() + padding, 0);
            let header = header(APPLICATION_DATA, version, text.len() + AeadTag::LEN);
            (header.clone(), Vec::new())
        } else {
            let explicit = if self.has_explicit_nonce() {
                self.number.0.to_be_bytes().to_vec()
            } else {
                Vec::new()
            };
            let len = explicit.len() + text.len() + AeadTag::LEN;
            (header(content, version, len), explicit)
        };
        let associated = if self.version == ProtocolVersion::TLSv1_3 {
            header.clone()
        } else {
            self.data12(content, version, body.len())
        };
        let tag = self
            .aead
            .seal_with_nonce(
                straumr_crypto::cipher::SealNonce(nonce.0),
                &associated,
                &mut text,
            )
            .unwrap();
        self.number.0 += 1;
        [&header[..], &explicit, &text, &tag.0].concat()
    }

    /// What is in the next record, with its real type, if it is under this key.
    pub fn open(&mut self, record: &Record<'_>) -> Option<(ContentType, Vec<u8>)> {
        let mut nonce = self.nonce();
        let mut text = record.body;
        if self.has_explicit_nonce() {
            let (explicit, rest) = text.split_first_chunk::<8>()?;
            nonce.0[4..].copy_from_slice(explicit);
            text = rest;
        }
        let (text, tag) = text.split_last_chunk::<{ AeadTag::LEN }>()?;
        let associated = if self.version == ProtocolVersion::TLSv1_3 {
            header(record.content, record.version, record.body.len())
        } else {
            self.data12(record.content, record.version, text.len())
        };
        let mut text = text.to_vec();
        self.aead
            .open(nonce, &associated, &mut text, &AeadTag(*tag))
            .ok()?;
        self.number.0 += 1;
        if self.version == ProtocolVersion::TLSv1_2 {
            return Some((record.content, text));
        }
        let (content, body) = inner(ContentType(0), &text);
        let end = body.len();
        text.truncate(end);
        Some((content, text))
    }
}

/// What a protected record of TLS 1.3 says that was made from `content` and `body`. The last byte
/// that is not zero is the type (RFC 8446 section 5.4), so a type of zero is padding.
pub fn inner(content: ContentType, body: &[u8]) -> (ContentType, &[u8]) {
    if content.0 != 0 {
        return (content, body);
    }
    match body.iter().rposition(|&byte| byte != 0) {
        Some(end) => (ContentType(body[end]), &body[..end]),
        None => (ContentType(0), &[]),
    }
}

fn header(content: ContentType, version: [u8; 2], len: usize) -> Vec<u8> {
    let len = u16::try_from(len).unwrap().to_be_bytes();
    [&[content.0][..], &version, &len].concat()
}

/// A record without protection.
pub fn plain(content: ContentType, version: [u8; 2], body: &[u8]) -> Vec<u8> {
    [&header(content, version, body.len())[..], body].concat()
}

pub struct Record<'a> {
    pub content: ContentType,
    pub version: [u8; 2],
    pub body: &'a [u8],
}

/// Whole records and nothing else.
pub fn records(mut wire: &[u8]) -> Vec<Record<'_>> {
    let mut out = Vec::new();
    while !wire.is_empty() {
        straumr_fuzz_engine::turn();
        let ([content, major, minor, high, low], rest) =
            wire.split_first_chunk().expect("the header of a record");
        let len = usize::from(u16::from_be_bytes([*high, *low]));
        let (body, rest) = rest.split_at_checked(len).expect("a whole record");
        out.push(Record {
            content: ContentType(*content),
            version: [*major, *minor],
            body,
        });
        wire = rest;
    }
    out
}

/// The handshake messages in what the records of one end say, however they are cut.
#[derive(Default)]
pub struct Messages(Vec<u8>);

impl Messages {
    pub fn push(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The type and the length with the header, of what comes next.
    pub fn announced(&self) -> Option<(MessageKind, usize)> {
        let [kind, high, middle, low] = *self.0.first_chunk()?;
        let len = u32::from_be_bytes([0, high, middle, low]);
        Some((MessageKind(kind), 4 + usize::try_from(len).unwrap()))
    }

    pub fn next(&mut self) -> Option<Vec<u8>> {
        let (_, len) = self.announced()?;
        if self.0.len() < len {
            return None;
        }
        let rest = self.0.split_off(len);
        Some(std::mem::replace(&mut self.0, rest))
    }
}

/// A message of `kind` around `body`.
pub fn message(MessageKind(kind): MessageKind, body: &[u8]) -> Vec<u8> {
    [&[kind][..], &length24(body.len()), body].concat()
}

pub fn length24(len: usize) -> [u8; 3] {
    let [_, bytes @ ..] = u32::try_from(len).unwrap().to_be_bytes();
    bytes
}

#[derive(Default, Clone, Copy)]
pub struct Randoms {
    pub client: [u8; 32],
    pub server: [u8; 32],
}

/// The fields of a hello that something here asks for.
pub struct Hello<'a> {
    pub random: [u8; 32],
    pub session: &'a [u8],
    /// All that a client offers, or the one that a server chose.
    pub suites: Vec<u16>,
    extensions: Extensions<'a>,
}

type Extensions<'a> = Vec<(usize, &'a [u8])>;

/// The extensions in `list`, if there are only whole ones and each at most once.
pub(crate) fn extensions(mut list: &[u8]) -> Option<Extensions<'_>> {
    let mut out = Extensions::new();
    while !list.is_empty() {
        straumr_fuzz_engine::turn();
        let kind = number(&mut list, 2)?;
        let body = vector(&mut list, 2)?;
        if out.iter().any(|&(known, _)| known == kind) {
            return None;
        }
        out.push((kind, body));
    }
    Some(out)
}

fn extension<'a>(list: &Extensions<'a>, wanted: Extension) -> Option<&'a [u8]> {
    let found = list
        .iter()
        .find(|&&(kind, _)| kind == usize::from(wanted.0));
    found.map(|&(_, body)| body)
}

/// The body of an extension of a hello or an EncryptedExtensions.
pub fn extension_of(raw: &[u8], wanted: Extension) -> Option<&[u8]> {
    if raw.first().copied().map(MessageKind) == Some(kind::ENCRYPTED_EXTENSIONS) {
        let mut rest = raw.get(4..)?;
        let list = vector(&mut rest, 2)?;
        return extension(&extensions(list)?, wanted);
    }
    Hello::read(raw)?.extension(wanted)
}

/// The key share of a client for `group`.
pub fn share_of(raw: &[u8], group: u16) -> Option<&[u8]> {
    let mut rest = extension_of(raw, KEY_SHARE)?;
    let mut list = vector(&mut rest, 2)?;
    while !list.is_empty() {
        straumr_fuzz_engine::turn();
        let of = number(&mut list, 2)?;
        let share = vector(&mut list, 2)?;
        if of == usize::from(group) {
            return Some(share);
        }
    }
    None
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (taken, behind) = rest.split_at_checked(n)?;
    *rest = behind;
    Some(taken)
}

fn number(rest: &mut &[u8], bytes: usize) -> Option<usize> {
    let digits = take(rest, bytes)?;
    Some(digits.iter().fold(0, |n, &d| n << 8 | usize::from(d)))
}

pub(crate) fn vector<'a>(rest: &mut &'a [u8], bytes: usize) -> Option<&'a [u8]> {
    let n = number(rest, bytes)?;
    take(rest, n)
}

impl<'a> Hello<'a> {
    /// Of a message that is a hello and a well-formed one.
    pub fn read(raw: &'a [u8]) -> Option<Self> {
        let (header, mut rest) = raw.split_first_chunk::<4>()?;
        if header[1..] != length24(rest.len()) {
            return None;
        }
        let _version = take(&mut rest, 2)?;
        let random = *take(&mut rest, 32)?.first_chunk()?;
        let session = vector(&mut rest, 1)?;
        let suites = match MessageKind(header[0]) {
            kind::CLIENT_HELLO => {
                let suites = vector(&mut rest, 2)?;
                if !vector(&mut rest, 1)?.contains(&0) {
                    return None;
                }
                suites
            }
            kind::SERVER_HELLO => {
                let suite = take(&mut rest, 2)?;
                if take(&mut rest, 1)? != [0] {
                    return None;
                }
                suite
            }
            _ => return None,
        };
        let (suites, []) = suites.as_chunks::<2>() else {
            return None;
        };
        if suites.is_empty() || session.len() > 32 {
            return None;
        }
        let list = if rest.is_empty() {
            rest
        } else {
            vector(&mut rest, 2)?
        };
        if !rest.is_empty() {
            return None;
        }
        Some(Self {
            random,
            session,
            suites: suites
                .iter()
                .map(|&suite| u16::from_be_bytes(suite))
                .collect(),
            extensions: extensions(list)?,
        })
    }

    pub fn extension(&self, wanted: Extension) -> Option<&'a [u8]> {
        extension(&self.extensions, wanted)
    }

    pub fn is_retry(&self) -> bool {
        self.random == RETRY_RANDOM
    }
}

/// Where the list of extensions begins that ends a message of `kind`, at its length.
pub fn extensions_at(raw: &[u8]) -> Option<usize> {
    let mut rest = raw.get(4..)?;
    match MessageKind(raw[0]) {
        kind::CLIENT_HELLO => {
            take(&mut rest, 34)?;
            vector(&mut rest, 1)?;
            vector(&mut rest, 2)?;
            vector(&mut rest, 1)?;
        }
        kind::SERVER_HELLO => {
            take(&mut rest, 34)?;
            vector(&mut rest, 1)?;
            take(&mut rest, 3)?;
        }
        kind::ENCRYPTED_EXTENSIONS => {}
        // Only that of TLS 1.3 begins with an empty context.
        kind::CERTIFICATE_REQUEST if rest.first() == Some(&0) => {
            take(&mut rest, 1)?;
        }
        _ => return None,
    }
    let at = raw.len() - rest.len();
    let list = vector(&mut rest, 2)?;
    (rest.is_empty() && at + 2 + list.len() == raw.len()).then_some(at)
}

/// The certificates in a Certificate message.
pub fn certificates(raw: &[u8], version: Option<ProtocolVersion>) -> Option<Vec<&[u8]>> {
    let mut rest = raw.get(4..)?;
    if version == Some(ProtocolVersion::TLSv1_3) {
        let _context = vector(&mut rest, 1)?;
    }
    let mut list = vector(&mut rest, 3)?;
    let mut out = Vec::new();
    while !list.is_empty() {
        straumr_fuzz_engine::turn();
        out.push(vector(&mut list, 3)?);
        if version == Some(ProtocolVersion::TLSv1_3) {
            let _extensions = vector(&mut list, 2)?;
        }
    }
    rest.is_empty().then_some(out)
}

/// The OCSP response for the leaf in a Certificate of TLS 1.3 or a CertificateStatus of TLS 1.2.
pub fn staple(raw: &[u8], version: Option<ProtocolVersion>) -> Option<&[u8]> {
    let mut rest = raw.get(4..)?;
    let status = match (
        MessageKind(raw[0]),
        version == Some(ProtocolVersion::TLSv1_3),
    ) {
        (kind::CERTIFICATE, true) => {
            let _context = vector(&mut rest, 1)?;
            let mut list = vector(&mut rest, 3)?;
            let _leaf = vector(&mut list, 3)?;
            extension(&extensions(vector(&mut list, 2)?)?, STATUS_REQUEST)?
        }
        (kind::CERTIFICATE_STATUS, false) => rest,
        _ => return None,
    };
    // The type of an OCSP response, and its length.
    let mut rest = status.strip_prefix(&[1])?;
    let response = vector(&mut rest, 3)?;
    rest.is_empty().then_some(response)
}

/// A Certificate message without extensions.
pub fn certificate_message(chain: &[&[u8]], version: ProtocolVersion) -> Vec<u8> {
    let mut list = Vec::new();
    for certificate in chain {
        list.extend(length24(certificate.len()));
        list.extend_from_slice(certificate);
        if version == ProtocolVersion::TLSv1_3 {
            list.extend([0, 0]);
        }
    }
    let context: &[u8] = if version == ProtocolVersion::TLSv1_3 {
        &[0]
    } else {
        &[]
    };
    let body = [context, &length24(list.len()), &list].concat();
    message(kind::CERTIFICATE, &body)
}

/// What the transcript of TLS 1.3 has for `messages`: a retry puts a hash in place of the first
/// hello (RFC 8446 section 4.4.1).
pub fn transcript13<'a>(hash: Hash, messages: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    for raw in messages {
        let retry = raw.first().copied().map(MessageKind) == Some(kind::SERVER_HELLO)
            && Hello::read(raw).is_some_and(|hello| hello.is_retry());
        if retry {
            out = message(kind::MESSAGE_HASH, &hash.of(&out));
        }
        out.extend_from_slice(raw);
    }
    out
}

/// What a CertificateVerify of TLS 1.3 signs.
pub fn verify_content(role: Endpoint, transcript: &[u8]) -> Vec<u8> {
    let context: &[u8] = if role == Endpoint::Server {
        b"TLS 1.3, server CertificateVerify\0"
    } else {
        b"TLS 1.3, client CertificateVerify\0"
    };
    [&[0x20; 64][..], context, transcript].concat()
}

/// The parameters in a ServerKeyExchange, and the signature with its scheme behind them.
pub fn key_exchange_parts(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let point = usize::from(*body.get(3)?);
    body.split_at_checked(4 + point)
}

/// What one end of a connection signs with.
pub enum Key {
    /// On P-256.
    Ecdsa(EcdsaPrivateKey),
    Rsa(Box<RsaPrivateKey>),
    MlDsa(mldsa::MlDsaPrivateKey),
}

impl Key {
    pub fn public(&self) -> AnyPublicKey {
        match self {
            Self::Ecdsa(key) => AnyPublicKey::Ecdsa(key.public_key()),
            Self::Rsa(key) => AnyPublicKey::Rsa(key.public_key().clone()),
            Self::MlDsa(key) => AnyPublicKey::MlDsa(key.public_key().clone()),
        }
    }

    /// A signature of `content` by `scheme`, or by one that this key has if that is for others. It is the
    /// same each time.
    pub fn sign(&self, Scheme(scheme): Scheme, content: &[u8]) -> Vec<u8> {
        let mut rng = FixtureDrbg::<Sha256>::new(b"fuzz proofs", b"fixture").unwrap();
        let rng = &mut rng;
        match self {
            Self::Ecdsa(key) => key.sign_natural(content).unwrap().to_der(),
            Self::Rsa(key) => match scheme {
                [4, 1] => key.sign_pkcs1v15_with_rng::<Sha256, _>(content, rng),
                [5, 1] => key.sign_pkcs1v15_with_rng::<Sha384, _>(content, rng),
                [6, 1] => key.sign_pkcs1v15_with_rng::<Sha512, _>(content, rng),
                [8, 5] => DigestPss::<Sha384>::SPEC.sign(key, content, rng),
                [8, 6] => DigestPss::<Sha512>::SPEC.sign(key, content, rng),
                _ => DigestPss::<Sha256>::SPEC.sign(key, content, rng),
            }
            .unwrap(),
            Self::MlDsa(key) => key.try_sign(rng, content).unwrap().into_bytes(),
        }
    }

    /// Whether `signature` is one of `content` by this key and `scheme`, which that version of TLS has
    /// for such a key (RFC 8446 section 4.2.3, and the ML-DSA draft for TLS).
    fn has_signed(
        &self,
        Scheme(scheme): Scheme,
        version: Option<ProtocolVersion>,
        content: &[u8],
        signature: straumr_crypto::signature::Signature<'_>,
    ) -> bool {
        match (self, scheme) {
            (Self::Ecdsa(key), [4, 3]) => EcdsaSignature::from_der(signature.0, CurveId::P256)
                .is_ok_and(|signature| {
                    let key = key.public_key();
                    key.verify::<Sha256>(content, &signature).is_ok()
                }),
            (Self::Rsa(key), scheme) => {
                let key = key.public_key();
                match scheme {
                    [4, 1] if version != Some(ProtocolVersion::TLSv1_3) => {
                        key.verify_pkcs1v15::<Sha256>(content, signature)
                    }
                    [5, 1] if version != Some(ProtocolVersion::TLSv1_3) => {
                        key.verify_pkcs1v15::<Sha384>(content, signature)
                    }
                    [6, 1] if version != Some(ProtocolVersion::TLSv1_3) => {
                        key.verify_pkcs1v15::<Sha512>(content, signature)
                    }
                    [8, 4] => DigestPss::<Sha256>::SPEC.verify(key, content, signature),
                    [8, 5] => DigestPss::<Sha384>::SPEC.verify(key, content, signature),
                    [8, 6] => DigestPss::<Sha512>::SPEC.verify(key, content, signature),
                    _ => return false,
                }
                .is_ok()
            }
            (Self::MlDsa(key), [9, set]) => {
                use mldsa::ParameterSet::{MlDsa44, MlDsa65, MlDsa87};
                let own = match key.parameter_set() {
                    MlDsa44 => 4,
                    MlDsa65 => 5,
                    MlDsa87 => 6,
                };
                let read = mldsa::MlDsaSignature::from_bytes(key.parameter_set(), signature.0);
                let right = |read| key.public_key().verify(content, &read).is_ok();
                version == Some(ProtocolVersion::TLSv1_3) && set == own && read.is_ok_and(right)
            }
            _ => false,
        }
    }
}

/// A signature of `content` by `key`, in a message that says it is by `scheme`.
pub fn signed(Scheme(scheme): Scheme, key: &Key, content: &[u8]) -> Vec<u8> {
    let signature = key.sign(Scheme(scheme), content);
    let len = u16::try_from(signature.len()).unwrap().to_be_bytes();
    [&scheme[..], &len, &signature].concat()
}

/// Whether `signed` is by `key` over `content`, as it says it is, and nothing else.
pub fn is_signed(
    signed: &[u8],
    key: &Key,
    version: Option<ProtocolVersion>,
    content: &[u8],
) -> bool {
    let Some(([first, second, high, low], signature)) = signed.split_first_chunk() else {
        return false;
    };
    usize::from(u16::from_be_bytes([*high, *low])) == signature.len()
        && key.has_signed(
            Scheme([*first, *second]),
            version,
            content,
            straumr_crypto::signature::Signature(signature),
        )
}
