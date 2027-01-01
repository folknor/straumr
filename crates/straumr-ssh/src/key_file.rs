//! One armored openssh-key-v1 identity. Accept nistp384 and two-prime RSA
//! (3072 through 16384 bits), plain or bcrypt with aes256-ctr. CTR does
//! not authenticate the file. In particular the comment cannot be trusted
//! and is discarded. Protect the file against replacement.
//!
//! Decode locally, outside the connection pump. The caller owns and wipes
//! the original bytes. bcrypt uses secret-dependent table lookups.
use crate::{
    settings::Passphrase,
    wire::{self, Reader},
};
use std::{fmt, num::NonZeroU32};
use straumr_base::wipe::Zeroizing;
use straumr_crypto::{SecretBytes, der::PemLabel};
use straumr_crypto::{
    cipher::aes256_ctr,
    ec::{CurveId, EcdsaPrivateKey},
    kdf::{Password, Salt, bcrypt_pbkdf},
    rsa::{BoxedUint, Factors, ModulusSizes, PrivateComponents, RsaPrivateKey, SecretInt},
};

const MAGIC: &[u8] = b"openssh-key-v1\0";
const MAX_FILE: usize = 256 * 1024;
const MAX_ROUNDS: u32 = 256;
const MAX_SALT: usize = 64;

pub enum PrivateKey {
    P384(Box<EcdsaPrivateKey>),
    Rsa(Box<RsaPrivateKey>),
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey([redacted])")
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    PassphraseRequired,
    UnsupportedCipher,
    UnsupportedKdf,
    UnsupportedKey,
    CostLimit,
    MalformedKey,
    WrongPassphraseOrCorruptKey,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PassphraseRequired => "OpenSSH key requires a passphrase",
            Self::UnsupportedCipher => "unsupported OpenSSH key cipher",
            Self::UnsupportedKdf => "unsupported OpenSSH key derivation",
            Self::UnsupportedKey => "unsupported OpenSSH key type",
            Self::CostLimit => "OpenSSH key exceeds the work limit",
            Self::MalformedKey => "malformed OpenSSH key",
            Self::WrongPassphraseOrCorruptKey => "wrong passphrase or corrupt OpenSSH key",
        })
    }
}
impl std::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Error {}

fn unarmor(file: &[u8]) -> Result<SecretBytes, Error> {
    if file.len() > MAX_FILE {
        return Err(Error::CostLimit);
    }
    PemLabel::OpensshPrivateKey
        .decode_secret_document(str::from_utf8(file).map_err(|_| Error::MalformedKey)?)
        .map_err(|_| Error::MalformedKey)
}

enum Protection<'a> {
    Plain,
    Bcrypt(&'a [u8], NonZeroU32),
}
impl<'a> Protection<'a> {
    fn parse(cipher: &str, kdf: &str, options: &'a [u8]) -> Result<Self, Error> {
        match cipher {
            "none" if kdf != "none" => Err(Error::UnsupportedKdf),
            "none" if options.is_empty() => Ok(Self::Plain),
            "none" => Err(Error::MalformedKey),
            "aes256-ctr" if kdf != "bcrypt" => Err(Error::UnsupportedKdf),
            "aes256-ctr" => {
                let (salt, n) = wire::decode(options, |r| Ok((r.string()?, r.uint32()?)))
                    .map_err(|_| Error::MalformedKey)?;
                if n > MAX_ROUNDS || salt.len() > MAX_SALT {
                    return Err(Error::CostLimit);
                }
                if salt.is_empty() {
                    return Err(Error::MalformedKey);
                }
                Ok(Self::Bcrypt(
                    salt,
                    NonZeroU32::new(n).ok_or(Error::MalformedKey)?,
                ))
            }
            _ => Err(Error::UnsupportedCipher),
        }
    }
}

/// Consume a local passphrase if supplied. Files through 256 KiB, salt
/// lengths 1..=64 and round counts 1..=256 are accepted.
pub fn decode(file: &[u8], passphrase: Option<Passphrase>) -> Result<PrivateKey, Error> {
    let raw = unarmor(file)?;
    let (cipher, kdf, opts, public, body) =
        wire::decode(raw.strip_prefix(MAGIC).ok_or(Error::MalformedKey)?, |r| {
            let header = (r.name()?, r.name()?, r.string()?);
            if r.uint32()? != 1 {
                return Err(wire::Error::Invalid);
            }
            Ok((header.0, header.1, header.2, r.string()?, r.string()?))
        })
        .map_err(|_| Error::MalformedKey)?;
    let protection = Protection::parse(cipher, kdf, opts)?;
    let block = match protection {
        Protection::Plain => 8,
        Protection::Bcrypt(..) => 16,
    };
    if body.is_empty() || !body.len().is_multiple_of(block) {
        return Err(Error::MalformedKey);
    }
    let public = outer(public)?;
    match protection {
        Protection::Plain => private(body, public, block).map_err(|_| Error::MalformedKey),
        Protection::Bcrypt(salt, rounds) => {
            let pass = passphrase.ok_or(Error::PassphraseRequired)?;
            let material = bcrypt_pbkdf::<48>(Password(&pass.0), Salt(salt), rounds)
                .ok_or(Error::WrongPassphraseOrCorruptKey)?;
            let mut key = Zeroizing::new([0; 32]);
            key.copy_from_slice(&material[..32]);
            let mut plain = Zeroizing::new(body.to_vec());
            aes256_ctr(&key, material.last_chunk().expect("48 bytes"), &mut plain);
            private(&plain, public, block).map_err(|_| Error::WrongPassphraseOrCorruptKey)
        }
    }
}

enum Outer<'a> {
    Point(&'a [u8]),
    Rsa { n: &'a [u8], e: &'a [u8] },
}
const P384: &str = "ecdsa-sha2-nistp384";
fn outer(blob: &[u8]) -> Result<Outer<'_>, Error> {
    wire::decode(blob, |r| match r.name()? {
        P384 if r.name()? == "nistp384" => {
            let point = r.string()?;
            if !matches!(point, [4, ..]) || point.len() != 97 {
                return Err(wire::Error::Invalid);
            }
            Ok(Outer::Point(point))
        }
        P384 => Err(wire::Error::Invalid),
        "ssh-rsa" => {
            let e = r.positive()?;
            let n = r.positive()?;
            if e.len() > 32 || n.len() > 2048 || n.len() < 384 || (n.len() == 384 && n[0] < 128) {
                return Err(wire::Error::Invalid);
            }
            Ok(Outer::Rsa { n, e })
        }
        _ => Err(wire::Error::Name),
    })
    .map_err(|err| {
        if err == wire::Error::Name {
            Error::UnsupportedKey
        } else {
            Error::MalformedKey
        }
    })
}

fn secret(r: &mut Reader<'_>, max: usize) -> wire::Result<SecretInt> {
    let bytes = r.positive()?;
    if bytes.len() > max {
        return Err(wire::Error::Length);
    }
    Ok(SecretInt::from_be_bytes(bytes))
}

fn private(body: &[u8], public: Outer<'_>, block: usize) -> wire::Result<PrivateKey> {
    use wire::Error::Invalid;
    wire::decode(body, |r| {
        if r.uint32()? != r.uint32()? {
            return Err(Invalid);
        }
        let key = match (r.name()?, public) {
            (P384, Outer::Point(point)) => {
                if r.name()? != "nistp384" || r.string()? != point {
                    return Err(Invalid);
                }
                let scalar = r.positive()?;
                if scalar.len() > 48 {
                    return Err(Invalid);
                }
                let key =
                    EcdsaPrivateKey::from_bytes(CurveId::P384, scalar).map_err(|_| Invalid)?;
                if key.public_key().to_sec1() != point {
                    return Err(Invalid);
                }
                PrivateKey::P384(Box::new(key))
            }
            ("ssh-rsa", Outer::Rsa { n, e }) => {
                if r.positive()? != n || r.positive()? != e {
                    return Err(Invalid);
                }
                let d = secret(r, n.len())?;
                let iqmp = secret(r, n.len())?;
                let p = secret(r, n.len())?;
                let q = secret(r, n.len())?;
                let parts = PrivateComponents {
                    n: BoxedUint::from_be_bytes(n),
                    e: BoxedUint::from_be_bytes(e),
                    d,
                    factors: Factors {
                        p,
                        q,
                        others: Vec::new(),
                    },
                };
                let sizes = ModulusSizes::DEFAULT
                    .at_least(3072)
                    .expect("supported RSA size");
                PrivateKey::Rsa(Box::new(
                    RsaPrivateKey::from_openssh_components(parts, iqmp, sizes)
                        .map_err(|_| Invalid)?,
                ))
            }
            _ => return Err(Invalid),
        };
        if r.string()?.contains(&0) {
            return Err(Invalid);
        }
        for expected in 1u8.. {
            if r.is_empty() {
                break;
            }
            if usize::from(expected) >= block || r.byte()? != expected {
                return Err(Invalid);
            }
        }
        Ok(key)
    })
}

#[cfg(test)]
mod tests;
