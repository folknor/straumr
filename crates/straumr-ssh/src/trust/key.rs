//! Public identities only. Reading a certificate here confers no authority.
use super::*;
use crate::wire::{self, Error, Reader, Result, Writer};
use straumr_crypto::{
    ec::{CurveId, EcPublicKey},
    rsa::{BoxedUint, ModulusSizes, RsaPublicKey},
};

const P384: &str = "ecdsa-sha2-nistp384";

/// Canonical plain key. Only these two families can justify an offer.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PublicKey(Kind, Vec<u8>);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    P384,
    Rsa,
}

impl PublicKey {
    pub fn parse(blob: &[u8]) -> Result<Self> {
        let parsed = parse(blob, Purpose::Strict)?;
        if parsed.certificate {
            return Err(Error::Invalid);
        }
        parsed.key.ok_or(Error::Invalid)
    }
    pub fn name(&self) -> &'static str {
        match self.0 {
            Kind::P384 => P384,
            Kind::Rsa => "ssh-rsa",
        }
    }
    pub fn blob(&self) -> &[u8] {
        &self.1
    }
    pub(super) fn supports(&self, scheme: Scheme) -> bool {
        matches!(
            (self.0, scheme),
            (Kind::P384, Scheme::P384) | (Kind::Rsa, Scheme::RsaSha512 | Scheme::RsaSha256)
        )
    }
}

pub(super) struct Parsed<'a> {
    pub name: &'a str,
    pub certificate: bool,
    pub key: Option<PublicKey>,
}
pub(super) enum Purpose {
    Strict,
    AllowOpaque,
}

pub(super) fn parse(blob: &[u8], purpose: Purpose) -> Result<Parsed<'_>> {
    if blob.len() > limits::HOST_BLOB {
        return Err(Error::Length);
    }
    wire::decode(blob, |r| {
        let name = r.name()?;
        let plain = match name {
            "sk-ssh-ed25519-cert-v01@openssh.com" => Some("sk-ssh-ed25519@openssh.com"),
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com" => {
                Some("sk-ecdsa-sha2-nistp256@openssh.com")
            }
            "ssh-mldsa44-ed25519-cert" => Some("ssh-mldsa44-ed25519"),
            "ssh-mldsa87-p384-cert" => Some("ssh-mldsa87-p384"),
            "ssh-rsa-cert-v01@openssh.com"
            | "ssh-ed25519-cert-v01@openssh.com"
            | "ssh-dss-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp256-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp384-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp521-cert-v01@openssh.com" => {
                name.strip_suffix("-cert-v01@openssh.com")
            }
            _ => None,
        };
        if plain.is_some() {
            r.string()?;
        }
        // Only a top-level, non-revoking file entry can have an opaque body.
        // The name string has consumed its four-byte length and the name itself.
        let opaque = match (purpose, plain) {
            (Purpose::AllowOpaque, None) => Some(blob.len() - 4 - name.len()),
            _ => None,
        };
        let key = fields(plain.unwrap_or(name), r, opaque)?;
        if plain.is_some() {
            certificate_tail(r)?;
        }
        Ok(Parsed {
            name,
            certificate: plain.is_some(),
            key,
        })
    })
}

fn point(r: &mut Reader<'_>, id: &str, curve: CurveId) -> Result<EcPublicKey> {
    if r.name()? != id {
        return Err(Error::Invalid);
    }
    EcPublicKey::from_sec1(curve, r.string()?).map_err(|_| Error::Invalid)
}

fn fields(name: &str, r: &mut Reader<'_>, opaque: Option<usize>) -> Result<Option<PublicKey>> {
    match name {
        "ssh-rsa" => {
            let e = r.positive()?;
            let n = r.positive()?;
            if e.len() > 32 || n.len() > 2048 {
                return Err(Error::Length);
            }
            let rsa = RsaPublicKey::try_new_with_sizes(
                BoxedUint::from_be_bytes(n),
                BoxedUint::from_be_bytes(e),
                ModulusSizes::SUPPORTED,
            )
            .map_err(|_| Error::Invalid)?;
            if rsa.modulus_bits() < 3072 {
                return Ok(None);
            }
            let mut w = Writer::new(n.len() + e.len() + 21)?;
            w.name(name)?;
            w.positive(e)?;
            w.positive(n)?;
            return Ok(Some(PublicKey(Kind::Rsa, w.finish().to_vec())));
        }
        P384 => {
            let key = point(r, "nistp384", CurveId::P384)?;
            let mut w = Writer::new(140)?;
            w.name(name)?;
            w.name("nistp384")?;
            w.string(&key.to_sec1())?;
            return Ok(Some(PublicKey(Kind::P384, w.finish().to_vec())));
        }
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => {
            point(r, "nistp256", CurveId::P256)?;
            if name.starts_with("sk-") {
                r.string()?;
            }
        }
        "ecdsa-sha2-nistp521" => {
            point(r, "nistp521", CurveId::P521)?;
        }
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => {
            if r.string()?.len() != 32 {
                return Err(Error::Length);
            }
            if name.starts_with("sk-") {
                r.string()?;
            }
        }
        "ssh-dss" => {
            for _ in 0..4 {
                r.positive()?;
            }
        }
        "ssh-mldsa44-ed25519" => {
            if r.string()?.len() != 1312 + 32 {
                return Err(Error::Length);
            }
        }
        "ssh-mldsa87-p384" if opaque.is_none() => r.nested(|r| {
            r.take(2592)?;
            EcPublicKey::from_sec1(CurveId::P384, r.string()?).map_err(|_| Error::Invalid)?;
            Ok(())
        })?,
        // Until we implement ssh-mldsa87-p384, an ordinary line for it
        // gets the same envelope checks as an unknown kind.
        _ => {
            r.take(opaque.ok_or(Error::Invalid)?)?;
        }
    }
    Ok(None)
}

fn certificate_tail(r: &mut Reader<'_>) -> Result<()> {
    r.uint64()?;
    if !matches!(r.uint32()?, 1 | 2) {
        return Err(Error::Invalid);
    }
    r.string()?;
    r.nested(|r| {
        while !r.is_empty() {
            r.string()?;
        }
        Ok(())
    })?;
    r.uint64()?;
    r.uint64()?;
    for _ in 0..2 {
        r.nested(|r| {
            while !r.is_empty() {
                r.name()?;
                r.string()?;
            }
            Ok(())
        })?;
    }
    r.string()?;
    // No recursion or CA trust. Even an expired or incorrectly signed certificate
    // revokes its subject. Only check the framing of the signature.
    r.nested(|r| {
        let name = r.name()?;
        fields(name, r, None)?;
        Ok(())
    })?;
    r.nested(|r| {
        r.name()?;
        if r.string()?.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(())
    })
}
