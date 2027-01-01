//! TLS 1.3 key shares. RFC 10024 §§4.1-4.3 puts ML-KEM first in
//! X25519MLKEM768 and P-384 first in SecP384r1MLKEM1024. The same
//! order applies to both shares and the input to HKDF-Extract.

use super::ecdhe::{Curve, EcdheKey};
use crate::tls::codec::{RawExtension, extension};
use crate::tls::{Error, HandshakeMessage, InternalFault, KeyShareRule, ProtocolFault};
use crate::tls::{NamedGroup as Group, groups::Exchange};
use alloc::vec::Vec;
use straumr_base::wipe::Zeroizing;
use straumr_crypto::SharedSecret;
use straumr_crypto::ec::CurveId;
use straumr_crypto::mlkem::{
    KeySeeds, MlKem768Ciphertext, MlKem768DecapsKey, MlKem768EncapsKey, MlKem1024Ciphertext,
    MlKem1024DecapsKey, MlKem1024EncapsKey,
};
use straumr_crypto::rng::CryptoRng;

/// One independent scalar per offered group, even when two use the
/// same curve. Draw all entropy before CH1 so a retry needs no RNG.
// Move only handles between vectors. Consuming an iterator does not wipe
// its old slots.
enum Material<X, P> {
    Ecdhe(EcdheKey),
    X25519MlKem768(EcdheKey, X),
    P384MlKem1024(EcdheKey, P),
}
type Reserved = Material<KeySeeds, KeySeeds>;
type Sent = Material<MlKem768DecapsKey, MlKem1024DecapsKey>;
struct Entry<K> {
    group: Group,
    key: K,
}

pub(crate) struct Shared(EcdheSecret);
impl Shared {
    pub(in crate::tls::crypto) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The input to HKDF-Extract that a group makes.
type EcdheSecret = Zeroizing<Vec<u8>>;

const P384: Curve = Curve::Nist(CurveId::P384);

/// Both shares and the input to HKDF use the same component order.
#[derive(Clone, Copy)]
enum Layout {
    X768,
    P1024,
}
impl Layout {
    fn ordered<'a>(self, dh: &'a [u8], kem: &'a [u8]) -> [&'a [u8]; 2] {
        match self {
            Self::X768 => [kem, dh],
            Self::P1024 => [dh, kem],
        }
    }
    fn split<const D: usize, const K: usize>(
        self,
        peer: &[u8],
        message: HandshakeMessage,
    ) -> Result<([u8; D], [u8; K]), Error> {
        match self {
            Self::X768 => split::<K, D>(peer, message).map(|(k, d)| (d, k)),
            Self::P1024 => split(peer, message),
        }
    }
    fn combine(self, dh: &[u8], kem: &[u8]) -> EcdheSecret {
        let [first, second] = self.ordered(dh, kem);
        joined(first, second)
    }
}

impl Reserved {
    fn new(group: Group, rng: &mut impl CryptoRng) -> Result<Self, Error> {
        Ok(match group.exchange() {
            Exchange::Classical(curve) => Self::Ecdhe(EcdheKey::generate(curve, rng)?),
            Exchange::Kem768ThenX => Self::X25519MlKem768(
                EcdheKey::generate(Curve::X25519, rng)?,
                KeySeeds::reserve(rng).map_err(Error::Entropy)?,
            ),
            Exchange::P384ThenKem1024 => Self::P384MlKem1024(
                EcdheKey::generate(P384, rng)?,
                KeySeeds::reserve(rng).map_err(Error::Entropy)?,
            ),
        })
    }

    fn share(self) -> (Vec<u8>, Sent) {
        match self {
            Self::Ecdhe(key) => (key.share(), Sent::Ecdhe(key)),
            Self::X25519MlKem768(key, seed) => {
                let (dk, ek) = MlKem768DecapsKey::from_seeds(&seed);
                let share = Layout::X768.ordered(&key.share(), &ek.to_bytes()).concat();
                (share, Sent::X25519MlKem768(key, dk))
            }
            Self::P384MlKem1024(key, seed) => {
                let (dk, ek) = MlKem1024DecapsKey::from_seeds(&seed);
                let share = Layout::P1024.ordered(&key.share(), &ek.to_bytes()).concat();
                (share, Sent::P384MlKem1024(key, dk))
            }
        }
    }
}

/// Only these keys can answer a ServerHello. The encoded extension
/// travels with them to replay the identical bytes on a cookie-only HRR.
pub(crate) struct Shares {
    keys: Vec<Entry<Sent>>,
    extension: RawExtension,
}

impl Shares {
    fn new(entries: impl ExactSizeIterator<Item = Entry<Reserved>>) -> Self {
        let mut shares = Vec::with_capacity(entries.len());
        let mut keys = Vec::with_capacity(entries.len());
        for Entry {
            group,
            key: reservation,
        } in entries
        {
            let (share, key) = reservation.share();
            shares.push((group, share));
            keys.push(Entry { group, key });
        }
        Self {
            keys,
            extension: extension::client_key_shares(&shares),
        }
    }
}

pub(crate) struct ClientExchange {
    reserved: Vec<Entry<Reserved>>,
    sent: Shares,
}

impl ClientExchange {
    pub(crate) fn new(
        groups: &[Group],
        first: &[Group],
        rng: &mut impl CryptoRng,
    ) -> Result<Self, Error> {
        let mut reserved = Vec::with_capacity(groups.len().saturating_sub(first.len()));
        let mut send = Vec::with_capacity(first.len());
        for &group in groups {
            let entry = Entry {
                group,
                key: Reserved::new(group, rng)?,
            };
            if first.contains(&group) {
                send.push(entry);
            } else {
                reserved.push(entry);
            }
        }
        if !send.iter().map(|e| e.group).eq(first.iter().copied()) {
            return Err(InternalFault::FirstShares.into());
        }
        Ok(Self {
            reserved,
            sent: Shares::new(send.into_iter()),
        })
    }

    pub(crate) fn extension(&self) -> RawExtension {
        self.sent.extension.clone()
    }

    /// RFC 9846 §§4.2.4 and 4.3.8. Only an offered group without a share can be
    /// requested. No second retry is possible, even after just a cookie.
    pub(crate) fn retry(mut self, group: Option<Group>) -> Result<Shares, Error> {
        let unused = self.reserved;
        if let Some(group) = group {
            let selected = unused
                .into_iter()
                .find(|key| key.group == group)
                .ok_or_else(|| {
                    if self.sent.keys.iter().any(|key| key.group == group) {
                        ProtocolFault::RetryShared
                    } else {
                        ProtocolFault::RetryUnoffered
                    }
                })?;
            self.sent = Shares::new(core::iter::once(selected));
        }
        Ok(self.sent)
    }
    pub(crate) fn sent(self) -> Shares {
        self.sent
    }
}
impl Shares {
    pub(crate) fn extension(&self) -> RawExtension {
        self.extension.clone()
    }
    pub(crate) fn agree(self, share: extension::ServerShare<'_>) -> Result<Shared, Error> {
        self.secret(share.group, share.bytes).map(Shared)
    }
    fn secret(&self, group: Group, peer: &[u8]) -> Result<EcdheSecret, Error> {
        const FROM: HandshakeMessage = HandshakeMessage::ServerHello;
        let key = self
            .keys
            .iter()
            .find(|key| key.group == group)
            .ok_or(ProtocolFault::UnsharedGroup)?;
        match &key.key {
            Sent::Ecdhe(key) => key.agree(peer, FROM),
            Sent::X25519MlKem768(key, dk) => {
                let (x, ct) =
                    Layout::X768.split::<32, { MlKem768Ciphertext::BYTES }>(peer, FROM)?;
                let dh = key.agree_x25519(&x, FROM)?;
                let kem = dk.decapsulate(&MlKem768Ciphertext::from_bytes(ct));
                Ok(x_combined(&dh, &kem))
            }
            Sent::P384MlKem1024(key, dk) => {
                let (p, ct) = Layout::P1024
                    .split::<P384_POINT, { MlKem1024Ciphertext::BYTES }>(peer, FROM)?;
                let dh = key.agree_p384(&p, FROM)?;
                // Fixed-length decapsulation is infallible, including implicit rejection.
                let kem = dk.decapsulate(&MlKem1024Ciphertext::from_bytes(ct));
                Ok(p_combined(&dh, &kem))
            }
        }
    }
}

/// The share and the secret of a server, for the share `peer` of the ClientHello.
pub(crate) struct Answer {
    pub(crate) share: RawExtension,
    pub(crate) shared: Shared,
}
pub(crate) fn server(
    share: crate::tls::codec::offer::ClientShare<'_>,
    rng: &mut impl CryptoRng,
) -> Result<Answer, Error> {
    let group = share.group;
    let (bytes, secret) = answer(group, share.bytes, rng)?;
    Ok(Answer {
        share: extension::server_key_share(group, &bytes),
        shared: Shared(secret),
    })
}

fn answer(
    group: Group,
    peer: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<(Vec<u8>, EcdheSecret), Error> {
    const FROM: HandshakeMessage = HandshakeMessage::ClientHello;
    let bad_key = || ProtocolFault::KeyShare(FROM, KeyShareRule::EncapsulationKey);
    match group.exchange() {
        Exchange::Classical(curve) => {
            let key = EcdheKey::generate(curve, rng)?;
            let dh = key.agree(peer, FROM)?;
            Ok((key.share(), dh))
        }
        Exchange::Kem768ThenX => {
            let (x, ek) = Layout::X768.split::<32, { MlKem768EncapsKey::BYTES }>(peer, FROM)?;
            let ek = MlKem768EncapsKey::from_bytes_validated(ek).map_err(|_| bad_key())?;
            let key = EcdheKey::generate(Curve::X25519, rng)?;
            let dh = key.agree_x25519(&x, FROM)?;
            let (ct, kem) = ek.try_encapsulate(rng).map_err(Error::Entropy)?;
            let share = Layout::X768.ordered(&key.share(), &ct.to_bytes()).concat();
            Ok((share, x_combined(&dh, &kem)))
        }
        Exchange::P384ThenKem1024 => {
            let (p, ek) =
                Layout::P1024.split::<P384_POINT, { MlKem1024EncapsKey::BYTES }>(peer, FROM)?;
            // RFC 10024 §4.2 requires the FIPS 203 §7.2 encapsulation key check.
            let ek = MlKem1024EncapsKey::from_bytes_validated(ek).map_err(|_| bad_key())?;
            let key = EcdheKey::generate(P384, rng)?;
            let dh = key.agree_p384(&p, FROM)?;
            let (ct, kem) = ek.try_encapsulate(rng).map_err(Error::Entropy)?;
            let share = Layout::P1024.ordered(&key.share(), &ct.to_bytes()).concat();
            Ok((share, p_combined(&dh, &kem)))
        }
    }
}

const P384_POINT: usize = CurveId::P384.uncompressed_point_len();

/// The TLS vector was framed correctly. A wrong component length is
/// illegal_parameter for the selected hybrid (RFC 10024 §4.2).
fn split<const A: usize, const B: usize>(
    peer: &[u8],
    message: HandshakeMessage,
) -> Result<([u8; A], [u8; B]), Error> {
    peer.split_first_chunk::<A>()
        .and_then(|(first, rest)| Some((*first, rest.try_into().ok()?)))
        .ok_or(ProtocolFault::KeyShare(message, KeyShareRule::Length).into())
}

fn x_combined(
    dh: &SharedSecret<straumr_crypto::ec::X25519PublicKey, 32>,
    kem: &SharedSecret<MlKem768EncapsKey, 32>,
) -> EcdheSecret {
    Layout::X768.combine(dh, &kem[..])
}

fn p_combined(
    dh: &super::ecdhe::P384Secret,
    kem: &SharedSecret<MlKem1024EncapsKey, 32>,
) -> EcdheSecret {
    Layout::P1024.combine(dh.as_bytes(), &kem[..])
}

fn joined(first: &[u8], second: &[u8]) -> EcdheSecret {
    // Room for all of it at once: a buffer that grows leaves a copy behind.
    let mut both = Zeroizing::new(Vec::with_capacity(first.len() + second.len()));
    both.extend_from_slice(first);
    both.extend_from_slice(second);
    both
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A retry sends a key that was not sent before, and only that one can answer: also where
    /// both groups have a share of X25519 in them, whichever of them came first.
    #[test]
    fn a_retry_has_a_key_of_its_own() {
        let mut rng = crate::test_util::drbg(b"retry", b"nonce");
        let only = |(ty, body): RawExtension| {
            assert_eq!(ty, crate::tls::codec::ExtensionType::KEY_SHARE);
            let shares = extension::parse_client_key_shares(&body).unwrap();
            let [(group, bytes)] = &shares[..] else {
                panic!("one share and not {}", shares.len());
            };
            // X25519 is behind ML-KEM in the hybrid.
            (*group, bytes.clone(), bytes[bytes.len() - 32..].to_vec())
        };
        for (sent, asked) in [
            (Group::X25519, Group::X25519MlKem768),
            (Group::X25519MlKem768, Group::X25519),
        ] {
            let exchange = ClientExchange::new(&[sent, asked], &[sent], &mut rng).unwrap();
            let first = only(exchange.extension());
            assert_eq!(first.0, sent.to_wire());
            let shares = exchange.retry(Some(asked)).unwrap();
            let second = only(shares.extension());
            assert_eq!(second.0, asked.to_wire());
            assert_ne!(first.2, second.2, "the key of {sent:?} was sent again");

            let share = crate::tls::codec::offer::ClientShare {
                group: asked,
                bytes: &second.1,
            };
            let answer = server(share, &mut rng).unwrap();
            let share = extension::parse_server_key_share(&answer.share.1).unwrap();
            let agreed = shares.agree(share).unwrap();
            assert_eq!(agreed.bytes(), answer.shared.bytes());
        }
    }

    #[test]
    fn unknown_groups_cannot_enter_the_exchange() {
        assert_eq!(Group::from_codepoint(0x0a0a), None);
    }

    #[test]
    fn first_shares_follow_the_order_of_the_offer() {
        let (x, p) = (Group::X25519, Group::Secp256r1);
        let mut rng = crate::test_util::drbg(b"first shares", b"nonce");
        let mut first = |shares: &[Group]| ClientExchange::new(&[x, p], shares, &mut rng).err();
        assert_eq!(first(&[x, p]), None);
        for shares in [&[p, x][..], &[Group::Secp384r1]] {
            assert_eq!(first(shares), Some(InternalFault::FirstShares.into()));
        }
    }
}
