//! Name-constraint subtrees and DER decoding.

use alloc::string::String;
use alloc::vec::Vec;

use super::{DistinguishedName, Error};
use crate::der::{Reader, tag};

/// Parsed `nameConstraints` extension (RFC 5280 §4.2.1.10).
///
/// Every subtree form the chain validator evaluates - dNSName, iPAddress,
/// rfc822Name, uniformResourceIdentifier and directoryName - is surfaced in
/// its own list of [`NameSubtrees`]. The remaining `GeneralName` forms
/// (otherName, x400Address, ediPartyName, registeredID) cannot be matched
/// by this crate; a subtree of such a form is recorded in
/// [`NameSubtrees::unsupported_forms`] so the validator can fail closed
/// exactly when a subordinate certificate presents a name of that form,
/// and stay silent otherwise (a name form with no name in the certificate
/// has nothing to constrain).
///
/// Per RFC 5280 §6.1.4, the constraints apply regardless of whether the
/// extension was marked critical.
#[derive(Clone, Debug, Default)]
pub struct NameConstraints {
    /// `permittedSubtrees`: for every name form with at least one entry
    /// here, each name of that form in a subordinate certificate must fall
    /// within one of the entries. A form with no entry is unrestricted.
    pub permitted: NameSubtrees,
    /// `excludedSubtrees`: a name matching any entry is refused.
    pub excluded: NameSubtrees,
}

impl NameConstraints {
    /// Bitmask (`1 << choice`) of the `GeneralName` CHOICE alternatives that
    /// appear in either subtree list but cannot be evaluated by this crate.
    /// See [`NameSubtrees::unsupported_forms`].
    pub fn unsupported_forms(&self) -> u16 {
        self.permitted.unsupported_forms | self.excluded.unsupported_forms
    }
}

/// One `GeneralSubtrees` list of a [`NameConstraints`] extension, split by
/// `GeneralName` form.
#[derive(Clone, Debug, Default)]
pub struct NameSubtrees {
    /// dNSName subtrees. `".example.com"` covers any host ending with
    /// `.example.com`; `"example.com"` covers that exact name plus any
    /// subdomain; `""` covers every host.
    pub dns: Vec<String>,
    /// iPAddress subtrees as `(address_octets, mask_octets)`: 4 + 4 bytes
    /// for IPv4, 16 + 16 for IPv6, the mask always in CIDR form.
    pub ip: Vec<(Vec<u8>, Vec<u8>)>,
    /// rfc822Name subtrees, verbatim: a full mailbox (`user@example.com`),
    /// a host (`example.com`: every mailbox at exactly that host) or a
    /// leading-dot domain (`.example.com`: every mailbox at any subdomain,
    /// not the domain itself).
    pub email: Vec<String>,
    /// uniformResourceIdentifier subtrees, verbatim. They constrain the
    /// host component of a URI and take the host / leading-dot domain forms
    /// of [`NameSubtrees::email`].
    pub uri: Vec<String>,
    /// directoryName subtrees as the raw DER `Name` TLV. A subtree matches
    /// a distinguished name when its RDN sequence is a prefix of the name's
    /// (RFC 5280 §7.1, each RDN compared byte-for-byte, as the crate does
    /// for issuer/subject chaining). An empty `Name` is a prefix of every
    /// name.
    pub directory: Vec<Vec<u8>>,
    /// Bitmask of the `GeneralName` CHOICE alternatives this list mentions
    /// that the crate cannot evaluate: bit `n` is set for `[n]`, so
    /// `otherName` is `1 << 0`, `x400Address` `1 << 3`, `ediPartyName`
    /// `1 << 5` and `registeredID` `1 << 8`. Every bit outside that set is
    /// always clear.
    pub unsupported_forms: u16,
}

/// Parses a `nameConstraints` extension body (the inner SEQUENCE of
/// `permittedSubtrees [0] OPTIONAL` and `excludedSubtrees [1] OPTIONAL`).
pub(super) fn parse_name_constraints(value: &[u8]) -> Result<NameConstraints, Error> {
    let mut out = NameConstraints::default();
    let mut r = Reader::new(value);
    let mut seq = r.read_sequence()?;
    let mut any_subtrees = false;
    // permittedSubtrees [0] IMPLICIT GeneralSubtrees → constructed tag 0xA0.
    if seq.peek_tag() == Some(tag::context(0)) {
        any_subtrees = true;
        let body = seq.read_tlv(tag::context(0))?;
        parse_subtrees(body, &mut out.permitted)?;
    }
    if seq.peek_tag() == Some(tag::context(1)) {
        any_subtrees = true;
        let body = seq.read_tlv(tag::context(1))?;
        parse_subtrees(body, &mut out.excluded)?;
    }
    seq.finish()?;
    r.finish()?;
    // RFC 5280 §4.2.1.10: "Conforming CAs MUST NOT issue certificates where
    // name constraints is an empty sequence. That is, either the
    // permittedSubtrees field or the excludedSubtrees MUST be present."
    if !any_subtrees {
        return Err(Error::Malformed);
    }
    Ok(out)
}

/// True if `mask` is a valid CIDR (contiguous) subnet mask: zero or more
/// high-order 1-bits followed by zero or more low-order 0-bits, big-endian.
/// `0.0.0.0`, `255.255.255.255`, and every `/n` in between (0..=len*8) pass;
/// `0xff00ff00`, `0x80800000`, or any inverted / interleaved pattern fails.
pub(super) fn is_contiguous_cidr_mask(mask: &[u8]) -> bool {
    // Treat the mask as a big-endian unsigned integer m. Then m is contiguous
    // iff `m & (m + 1) == 0` after byte-wise NOT-folding into a u128, which we
    // do per-octet to stay length-agnostic.
    let mut seen_zero = false;
    for &b in mask {
        if seen_zero && b != 0 {
            return false;
        }
        match b {
            0x00 => seen_zero = true,
            0xff => {}
            // Within a single byte the bits must be a high-run of 1s, so
            // !b + 1 must be a power of two (or zero).
            other => {
                seen_zero = true;
                let inv = !other;
                if inv & (inv.wrapping_add(1)) != 0 {
                    return false;
                }
            }
        }
    }
    true
}

/// Validates an IA5String body carrying a name (a dNSName, rfc822Name or
/// uniformResourceIdentifier): every byte must be printable ASCII
/// (`0x20..=0x7E`). Control characters (NUL, newline, ...) and DEL have no
/// place in a name and can confuse a downstream matcher or log sink; a byte
/// above `0x7E` is not IA5 at all.
pub(super) fn ia5_name(value: &[u8]) -> Result<&str, Error> {
    if value.iter().any(|b| !(0x20..=0x7E).contains(b)) {
        return Err(Error::Malformed);
    }
    // Every byte is 0x20..=0x7E, so this is valid UTF-8.
    core::str::from_utf8(value).map_err(|_| Error::Malformed)
}

/// Validates the body of an EXPLICIT `[4] directoryName` - it must be exactly
/// one well-formed `Name` TLV - and returns that TLV.
pub(super) fn directory_name_tlv(value: &[u8]) -> Result<&[u8], Error> {
    let mut r = Reader::new(value);
    let name = r.read_element()?;
    r.finish()?;
    let mut nr = Reader::new(name);
    DistinguishedName::decode(&mut nr)?;
    nr.finish()?;
    Ok(name)
}

/// Parses a `GeneralSubtrees` (`SEQUENCE OF GeneralSubtree`) body into `out`.
/// `GeneralSubtree ::= SEQUENCE { base GeneralName, minimum [0] DEFAULT 0,
/// maximum [1] OPTIONAL }`. RFC 5280 §4.2.1.10 forbids both `minimum` (when
/// not zero) and `maximum` - we refuse anything non-default.
pub(super) fn parse_subtrees(body: &[u8], out: &mut NameSubtrees) -> Result<(), Error> {
    let mut r = Reader::new(body);
    // RFC 5280 §4.2.1.10: `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF
    // GeneralSubtree`. A present-but-empty permittedSubtrees would otherwise
    // parse as "no permitted subtree declared" - i.e. unconstrained - when
    // the only sane reading of an empty permitted set is that nothing is
    // permitted. Refuse the malformed encoding outright.
    if r.is_empty() {
        return Err(Error::Malformed);
    }
    while !r.is_empty() {
        let mut subtree = r.read_sequence()?;
        let (t, value) = subtree.read_any()?;
        match t {
            // rfc822Name [1] IMPLICIT IA5String → primitive context 0x81.
            // Kept verbatim; the three constraint shapes (mailbox, host,
            // leading-dot domain) are told apart at match time.
            0x81 => out.email.push(String::from(ia5_name(value)?)),
            // dNSName [2] IMPLICIT IA5String → primitive context 0x82.
            0x82 => {
                // Mirror the SAN dNSName validation in `parse_dns_names` for
                // the byte repertoire: any byte outside printable ASCII
                // (control chars, NUL, DEL) is rejected - an embedded NUL or
                // newline in a constraint string can confuse a downstream name
                // matcher or log sink just as it can in a SAN.
                //
                // Unlike a SAN entry, an EMPTY dNSName is legal here and
                // meaningful: RFC 5280 §4.2.1.10 matches a dNSName constraint
                // against any name obtained by adding labels to its left, and
                // the empty string is a suffix of every name. CA/Browser Forum
                // technically-constrained sub-CAs use `excluded: dNSName ""`
                // to forbid DNS names entirely (and a permitted `""` allows
                // them all). It is accepted with exactly those semantics
                // rather than making the certificate Malformed.
                out.dns.push(String::from(ia5_name(value)?));
            }
            // directoryName [4] EXPLICIT Name → constructed context 0xA4
            // wrapping the `Name` SEQUENCE. The Name must decode as an
            // RDNSequence so the RDN-prefix matcher never meets bytes it
            // cannot split; an empty Name is legal (it is a prefix of every
            // name, so it permits / excludes all distinguished names).
            0xA4 => out.directory.push(directory_name_tlv(value)?.to_vec()),
            // uniformResourceIdentifier [6] IMPLICIT IA5String → primitive
            // context 0x86. Constrains the host part of a URI (RFC 5280
            // §4.2.1.10); kept verbatim.
            0x86 => out.uri.push(String::from(ia5_name(value)?)),
            // iPAddress [7] IMPLICIT OCTET STRING → primitive context 0x87.
            // RFC 5280 §4.2.1.10: constraint is `address || mask`,
            // 8 bytes for IPv4 (4+4) or 32 bytes for IPv6 (16+16). The mask
            // MUST be in CIDR form - contiguous high-order 1-bits followed
            // by contiguous low-order 0-bits (RFC 5280 §4.2.1.10 cites
            // RFC 4632 for the CIDR notation). A non-contiguous mask such
            // as 0xff00ff00 is rejected; otherwise an issuing CA could
            // smuggle a constraint that matches in mask-space but rules
            // out hosts the operator never intended to forbid (or vice
            // versa).
            0x87 => match value.len() {
                8 | 32 => {
                    let half = value.len() / 2;
                    let mask = &value[half..];
                    if !is_contiguous_cidr_mask(mask) {
                        return Err(Error::Malformed);
                    }
                    out.ip.push((value[..half].to_vec(), mask.to_vec()));
                }
                _ => return Err(Error::Malformed),
            },
            // otherName [0], x400Address [3], ediPartyName [5] (all
            // constructed) and registeredID [8] (primitive OID): forms this
            // crate cannot match. Record the form; the validator rejects a
            // subordinate certificate that presents a name of that form
            // (which it could neither admit nor refuse correctly) and
            // ignores the subtree otherwise.
            0xA0 | 0xA3 | 0xA5 | 0x88 => out.unsupported_forms |= 1 << (t & 0x1f),
            // Not a GeneralName encoding (wrong constructed bit, or a
            // choice index above [8]).
            _ => return Err(Error::Malformed),
        }
        // RFC 5280 §4.2.1.10: minimum MUST be 0 (the DEFAULT, which DER
        // never encodes explicitly); maximum MUST be absent. Anything else is
        // non-conformant.
        if !subtree.is_empty() {
            return Err(Error::Malformed);
        }
    }
    Ok(())
}
