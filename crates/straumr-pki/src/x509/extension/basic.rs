//! `basicConstraints` (RFC 5280 §4.2.1.9).
use super::{CertificateCount, Extension, Kind, read_default_false_boolean};
use crate::x509::{Error, Fault};
use alloc::vec::Vec;
use straumr_crypto::der::{OidBuf, Reader, encode_boolean, encode_integer, encode_sequence, tag};

/// The role granted by an issuer. An end entity has no path length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclaredRole {
    EndEntity,
    Ca { path_len: Option<CertificateCount> },
}

/// A critical basicConstraints extension.
pub fn basic_constraints(role: DeclaredRole) -> Extension {
    let mut body = Vec::new();
    if let DeclaredRole::Ca { path_len } = role {
        body.extend_from_slice(&encode_boolean(true));
        if let Some(n) = path_len {
            // pathLenConstraint is INTEGER. Encode as the minimal big-endian
            // unsigned magnitude; encode_integer adds a leading 0x00 if the
            // high bit would otherwise be set.
            let be = n.0.to_be_bytes();
            body.extend_from_slice(&encode_integer(&be));
        }
    }
    Extension {
        oid: OidBuf::from_static(Kind::Basic.oid()),
        critical: Kind::Basic.write_critical(),
        value: encode_sequence(&body),
    }
}

/// Reads the value of `basicConstraints`. What a certificate without the extension says of its
/// holder depends on its version, see [`CaStatus`](crate::x509::CaStatus).
pub(crate) fn parse_basic_constraints(value: &[u8]) -> Result<DeclaredRole, Error> {
    let mut seq = Reader::only_sequence(value)?;
    // `cA BOOLEAN DEFAULT FALSE`: an explicit FALSE is not DER.
    let is_ca = read_default_false_boolean(&mut seq, Fault::CaFalse)?;
    let path_len = if !seq.is_empty() {
        Some(CertificateCount::read(seq.read_tlv(tag::INTEGER)?)?)
    } else {
        None
    };
    let role = declared_role(is_ca, path_len)?;
    seq.finish()?;
    Ok(role)
}

pub(super) fn declared_role(
    is_ca: bool,
    path_len: Option<CertificateCount>,
) -> Result<DeclaredRole, Error> {
    if !is_ca && path_len.is_some() {
        return Err(Error::Malformed(Fault::PathLengthWithoutCa));
    }
    Ok(if is_ca {
        DeclaredRole::Ca { path_len }
    } else {
        DeclaredRole::EndEntity
    })
}
