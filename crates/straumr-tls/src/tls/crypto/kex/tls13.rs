//! TLS 1.3 key shares. RFC 10024 §§4.1-4.3 puts ML-KEM first in
//! X25519MLKEM768 and P-384 first in SecP384r1MLKEM1024. The same
//! order applies to both shares and the input to HKDF-Extract.

use super::peer_point;
use crate::ec::x25519::{X25519PrivateKey, X25519PublicKey};
use crate::ec::{BoxedEcdhPrivateKey, CurveId};
use crate::mlkem::{
    MlKem768Ciphertext, MlKem768DecapsKey, MlKem768EncapsKey, MlKem1024Ciphertext,
    MlKem1024DecapsKey, MlKem1024EncapsKey,
};
use crate::rng::{CryptoRng, RngCore};
use crate::tls::Error;
use crate::tls::codec::{NamedGroup as Group, RawExtension, extension};
use crate::tls::crypto::Secret;
use crate::{SharedSecret, Zeroizing};
use alloc::{boxed::Box, vec::Vec};

/// One independent scalar per offered group, even when two use the
/// same curve. Draw all entropy before CH1 so a retry needs no RNG.
// Move only handles between vectors. Consuming an iterator does not wipe
// its old slots. NIST scalars already own a separate limb allocation.
enum Reserved {
    X25519(Box<X25519PrivateKey>),
    Nist(CurveId, BoxedEcdhPrivateKey),
    X25519MlKem768(Box<X25519PrivateKey>, Seeds),
    P384MlKem1024(BoxedEcdhPrivateKey, Seeds),
}

type Seeds = Box<Zeroizing<[[u8; 32]; 2]>>;

/// Expand only keys that go on the wire. A reservation is consumed in
/// doing so and its seeds are wiped. The expanded keys wipe on drop.
enum Sent {
    X25519(Box<X25519PrivateKey>),
    Nist(CurveId, BoxedEcdhPrivateKey),
    X25519MlKem768(Box<X25519PrivateKey>, Box<MlKem768DecapsKey>),
    P384MlKem1024(BoxedEcdhPrivateKey, Box<MlKem1024DecapsKey>),
}

fn seeds(rng: &mut impl RngCore) -> Result<Seeds, Error> {
    let mut bytes = Box::new(Zeroizing::new([[0; 32]; 2]));
    rng.try_fill_bytes(bytes.as_flattened_mut())
        .map_err(Error::Entropy)?;
    Ok(bytes)
}

fn x25519(rng: &mut (impl RngCore + CryptoRng)) -> Result<X25519PrivateKey, Error> {
    X25519PrivateKey::try_generate(rng).map_err(Error::Entropy)
}

fn nist(
    curve: CurveId,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<BoxedEcdhPrivateKey, Error> {
    BoxedEcdhPrivateKey::try_generate(curve, rng).map_err(Error::Entropy)
}

impl Reserved {
    fn new(group: Group, rng: &mut (impl RngCore + CryptoRng)) -> Result<Self, Error> {
        Ok(match group {
            Group::X25519 => Self::X25519(Box::new(x25519(rng)?)),
            Group::SECP256R1 => Self::Nist(CurveId::P256, nist(CurveId::P256, rng)?),
            Group::SECP384R1 => Self::Nist(CurveId::P384, nist(CurveId::P384, rng)?),
            Group::X25519MLKEM768 => Self::X25519MlKem768(Box::new(x25519(rng)?), seeds(rng)?),
            Group::SECP384R1MLKEM1024 => {
                Self::P384MlKem1024(nist(CurveId::P384, rng)?, seeds(rng)?)
            }
            _ => return Err(Error::HandshakeFailure),
        })
    }

    fn share(self) -> (Vec<u8>, Sent) {
        match self {
            Self::X25519(key) => (key.public_key().as_bytes().to_vec(), Sent::X25519(key)),
            Self::Nist(curve, key) => (key.public_key().to_sec1(), Sent::Nist(curve, key)),
            Self::X25519MlKem768(key, seed) => {
                let [d, z] = &**seed;
                let (dk, ek) = MlKem768DecapsKey::from_seeds(d, z);
                let share = x_share(&key, &ek.to_bytes());
                (share, Sent::X25519MlKem768(key, Box::new(dk)))
            }
            Self::P384MlKem1024(key, seed) => {
                let [d, z] = &**seed;
                let (dk, ek) = MlKem1024DecapsKey::from_seeds(d, z);
                let share = p_share(&key, &ek.to_bytes());
                (share, Sent::P384MlKem1024(key, Box::new(dk)))
            }
        }
    }
}

/// Only these keys can answer a ServerHello. The encoded extension
/// travels with them to replay the identical bytes on a cookie-only HRR.
struct Shares {
    keys: Vec<(Group, Sent)>,
    extension: RawExtension,
}

impl Shares {
    fn new(entries: impl ExactSizeIterator<Item = (Group, Reserved)>) -> Self {
        let mut shares = Vec::with_capacity(entries.len());
        let mut keys = Vec::with_capacity(entries.len());
        for (group, reservation) in entries {
            let (share, key) = reservation.share();
            shares.push((group, share));
            keys.push((group, key));
        }
        Self {
            keys,
            extension: extension::client_key_shares(&shares),
        }
    }
}

pub(crate) struct ClientExchange {
    reserved: Vec<(Group, Reserved)>,
    sent: Shares,
}

impl ClientExchange {
    pub(crate) fn new(
        groups: &[Group],
        first: &[Group],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, Error> {
        let mut reserved = Vec::with_capacity(groups.len().saturating_sub(first.len()));
        let mut send = Vec::with_capacity(first.len());
        for &group in groups {
            let entry = (group, Reserved::new(group, rng)?);
            if first.contains(&group) {
                send.push(entry);
            } else {
                reserved.push(entry);
            }
        }
        if !send.iter().map(|entry| entry.0).eq(first.iter().copied()) {
            return Err(Error::InappropriateState);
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
    pub(crate) fn retry(&mut self, group: Option<Group>) -> Result<(), Error> {
        let unused = core::mem::take(&mut self.reserved);
        if let Some(group) = group {
            let selected = unused
                .into_iter()
                .find(|(g, _)| *g == group)
                .ok_or(Error::IllegalParameter)?;
            self.sent = Shares::new(core::iter::once(selected));
        }
        Ok(())
    }

    pub(crate) fn agree(&self, group: Group, peer: &[u8]) -> Result<Secret, Error> {
        let (_, key) = self
            .sent
            .keys
            .iter()
            .find(|(g, _)| *g == group)
            .ok_or(Error::IllegalParameter)?;
        match key {
            Sent::X25519(key) => {
                let public = peer.try_into().map_err(|_| Error::Decode)?;
                Ok(Secret::new(&x_secret(key, public)?[..]))
            }
            Sent::Nist(curve, key) => Ok(Secret::new(&ec_secret(*curve, key, peer)?)),
            Sent::X25519MlKem768(key, dk) => {
                let (ct, x) = split::<{ MlKem768Ciphertext::BYTES }, 32>(peer)?;
                let dh = x_secret(key, x)?;
                let kem = dk.decapsulate(&MlKem768Ciphertext::from_bytes(ct));
                Ok(x_combined(&dh, &kem))
            }
            Sent::P384MlKem1024(key, dk) => {
                let (p, ct) = split::<P384_POINT, { MlKem1024Ciphertext::BYTES }>(peer)?;
                let dh = ec_secret(CurveId::P384, key, &p)?;
                // Fixed-length decapsulation is infallible, including implicit rejection.
                let kem = dk.decapsulate(&MlKem1024Ciphertext::from_bytes(ct));
                Ok(p_combined(&dh, &kem))
            }
        }
    }
}

pub(crate) fn server(
    group: Group,
    peer: &[u8],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(Vec<u8>, Secret), Error> {
    match group {
        Group::X25519 => {
            let public = peer.try_into().map_err(|_| Error::Decode)?;
            let key = x25519(rng)?;
            let dh = x_secret(&key, public)?;
            Ok((key.public_key().as_bytes().to_vec(), Secret::new(&dh)))
        }
        Group::SECP256R1 | Group::SECP384R1 => {
            let curve = if group == Group::SECP256R1 {
                CurveId::P256
            } else {
                CurveId::P384
            };
            let key = nist(curve, rng)?;
            let dh = ec_secret(curve, &key, peer)?;
            Ok((key.public_key().to_sec1(), Secret::new(&dh)))
        }
        Group::X25519MLKEM768 => {
            let (ek, x) = split::<{ MlKem768EncapsKey::BYTES }, 32>(peer)?;
            let ek =
                MlKem768EncapsKey::from_bytes_validated(ek).map_err(|_| Error::IllegalParameter)?;
            let key = x25519(rng)?;
            let dh = x_secret(&key, x)?;
            let (ct, kem) = ek.try_encapsulate(rng).map_err(Error::Entropy)?;
            Ok((x_share(&key, &ct.to_bytes()), x_combined(&dh, &kem)))
        }
        Group::SECP384R1MLKEM1024 => {
            let (p, ek) = split::<P384_POINT, { MlKem1024EncapsKey::BYTES }>(peer)?;
            // RFC 10024 §4.2 requires the FIPS 203 §7.2 encapsulation key check.
            let ek = MlKem1024EncapsKey::from_bytes_validated(ek)
                .map_err(|_| Error::IllegalParameter)?;
            let key = nist(CurveId::P384, rng)?;
            let dh = ec_secret(CurveId::P384, &key, &p)?;
            let (ct, kem) = ek.try_encapsulate(rng).map_err(Error::Entropy)?;
            Ok((p_share(&key, &ct.to_bytes()), p_combined(&dh, &kem)))
        }
        _ => Err(Error::HandshakeFailure),
    }
}

const P384_POINT: usize = 1 + 2 * CurveId::P384.field_len();

/// The TLS vector was framed correctly. A wrong component length is
/// illegal_parameter for the selected hybrid (RFC 10024 §4.2).
fn split<const A: usize, const B: usize>(peer: &[u8]) -> Result<([u8; A], [u8; B]), Error> {
    let (first, rest) = peer
        .split_first_chunk::<A>()
        .ok_or(Error::IllegalParameter)?;
    Ok((
        *first,
        rest.try_into().map_err(|_| Error::IllegalParameter)?,
    ))
}

fn ec_secret(
    curve: CurveId,
    key: &BoxedEcdhPrivateKey,
    peer: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let point = peer_point(curve, peer)?;
    key.diffie_hellman(&point)
        .map_err(|_| Error::IllegalParameter)
}

fn x_secret(key: &X25519PrivateKey, peer: [u8; 32]) -> Result<SharedSecret<32>, Error> {
    key.diffie_hellman(&X25519PublicKey::from_bytes(peer))
        .map_err(|_| Error::IllegalParameter)
}

fn x_share(key: &X25519PrivateKey, kem: &[u8]) -> Vec<u8> {
    [kem, key.public_key().as_bytes()].concat()
}

fn p_share(key: &BoxedEcdhPrivateKey, kem: &[u8]) -> Vec<u8> {
    let mut share = key.public_key().to_sec1();
    share.extend_from_slice(kem);
    share
}

fn x_combined(dh: &SharedSecret<32>, kem: &SharedSecret<32>) -> Secret {
    let mut combined = Zeroizing::new([0; 64]);
    combined[..32].copy_from_slice(kem);
    combined[32..].copy_from_slice(dh);
    Secret::new(&combined[..])
}

fn p_combined(dh: &[u8], kem: &SharedSecret<32>) -> Secret {
    let mut combined = Zeroizing::new([0; 80]);
    combined[..48].copy_from_slice(dh);
    combined[48..].copy_from_slice(kem);
    Secret::new(&combined[..])
}
