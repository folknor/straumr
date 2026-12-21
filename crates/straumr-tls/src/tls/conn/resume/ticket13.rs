//! TLS 1.3 ticket encoding, sealing and expiry.

use super::server::SKEW_SECS;
use crate::rng::RngCore;
use crate::tls::Error;
use crate::tls::SupportedCipherSuite;
use crate::tls::codec::CipherSuite;
use alloc::vec::Vec;

/// Associated data every TLS 1.3 ticket is sealed under. Distinct from the
/// TLS 1.2 value (`ticket12::TICKET12_AAD`) so the two formats are
/// cryptographically domain-separated even though `Config::ticket_key`
/// feeds both engines: a ticket minted by one can never authenticate under
/// the other, regardless of how the plaintext happens to parse.
/// The label's text names the library this crate was cut from. It stays:
/// it is only a domain separator, and a new spelling would make every
/// ticket already issued unreadable to the next build.
pub(crate) const TICKET13_AAD: &[u8] = b"purecrypto tls13 ticket v1";
/// Leading byte of the TLS 1.3 ticket plaintext: format/version tag.
/// `0x13` is the original layout; `0x14` adds the issuing `cipher_suite`
/// right after `ticket_age_add` (RFC 8446 §4.6.1: 0-RTT is keyed under the
/// suite the ticket was issued with, so a ticket that does not name one
/// cannot be used for early data).
pub(crate) const TICKET13_FORMAT: u8 = 0x13;
/// Like [`TICKET13_FORMAT`] plus `cipher_suite u16`.
pub(crate) const TICKET13_FORMAT_SUITE: u8 = 0x14;
/// Like [`TICKET13_FORMAT_SUITE`] plus, after the
/// client leaf, the time that leaf was actually authenticated
/// (`client_auth_time u64`). A ticket issued after a PSK-resumed handshake
/// re-embeds the leaf the *previous* ticket carried; without this field the
/// leaf would be re-stamped with each ticket's fresh `creation_time` and the
/// chain of resumptions would never re-check the identity again.
pub(crate) const TICKET13_FORMAT_AUTH: u8 = 0x15;
/// Like [`TICKET13_FORMAT_AUTH`] plus, at the very end, the transport
/// address the ticket was issued to (`peer_addr_len u8 ‖ peer_addr`). The
/// TLS engines record no address; the codec keeps the layout readable.
pub(crate) const TICKET13_FORMAT_ADDR: u8 = 0x16;
/// Issuing handshake negotiated a record size limit. The address vector
/// is empty when no transport address was recorded.
const TICKET13_FORMAT_LIMIT: u8 = 0x17;

/// Decoded ticket payload: the original PSK plus the ALPN protocol that was
/// negotiated on the connection that issued the ticket (empty when none was),
/// the issuance timestamp, the `ticket_age_add` obfuscator - the latter two
/// feed the RFC 8446 §8.2 ticket-age freshness check on 0-RTT - and the
/// client leaf certificate when the issuing handshake authenticated the
/// client, with the time of that authentication.
///
/// Plaintext layout (v1):
///
/// ```text
/// format          u8      // see the TICKET13_FORMAT constants
/// creation_time   u64     // unix seconds (server clock at issuance)
/// ticket_age_add  u32
/// cipher_suite    u16     // present iff format >= TICKET13_FORMAT_SUITE
/// psk_len         u8
/// psk             psk_len bytes
/// alpn_len        u8
/// alpn            alpn_len bytes
/// client_auth     u8      // 1 if the issuing handshake authenticated the client
/// leaf_len        u16     // present iff client_auth == 1
/// leaf            leaf_len bytes (DER)
/// client_auth_time u64    // present iff client_auth == 1 and
///                         // format >= TICKET13_FORMAT_AUTH; unix seconds of
///                         // the full handshake that verified `leaf`
/// peer_addr_len   u8      // present iff format >= TICKET13_FORMAT_ADDR
/// peer_addr       peer_addr_len bytes (the client's transport address)
/// record_limit    u16     // present iff format == TICKET13_FORMAT_LIMIT
/// ```
pub(crate) struct TicketPlaintext {
    /// The resumption PSK the ticket carries, wiped on drop.
    pub(crate) psk: crate::zeroize::Zeroizing<Vec<u8>>,
    pub(crate) alpn: Vec<u8>,
    pub(crate) creation_secs: u64,
    pub(crate) age_add: u32,
    /// The cipher suite of the handshake that issued this ticket. `None` for
    /// a legacy (`TICKET13_FORMAT`) ticket, which still resumes but is never
    /// eligible for 0-RTT - early data is keyed under the issuing suite and
    /// we cannot tell what it was.
    pub(crate) suite: Option<SupportedCipherSuite>,
    pub(crate) client_leaf: Option<Vec<u8>>,
    /// When `client_leaf` is `Some`: the unix time of the full handshake that
    /// verified it - carried unchanged across every ticket issued down a
    /// chain of resumptions, so the whole chain expires `ticket_lifetime`
    /// after that one verification. Older formats did not record it and are
    /// treated as authenticated at `creation_secs`. Meaningless (and equal
    /// to `creation_secs`) without a leaf.
    pub(crate) client_auth_secs: u64,
    /// The transport address the ticket was issued to, when the issuing
    /// engine records one (see [`TICKET13_FORMAT_ADDR`]).
    pub(crate) peer_addr: Option<Vec<u8>>,
    /// Server receive limit for records under this ticket's early key.
    pub(crate) record_limit: Option<u16>,
}

impl TicketPlaintext {
    /// Serialises the layout documented on the type, in the newest format
    /// the fields call for (limit, address, or authentication). A leaf, an ALPN name
    /// or an address too long for its length field is left out (the ticket
    /// then records no identity / protocol / address, which only ever
    /// narrows what it can be used for). The returned buffer holds the PSK
    /// and wipes itself on drop.
    pub(crate) fn encode(&self) -> crate::zeroize::Zeroizing<Vec<u8>> {
        let leaf = self
            .client_leaf
            .as_deref()
            .filter(|l| l.len() <= u16::MAX as usize);
        let addr = self
            .peer_addr
            .as_deref()
            .filter(|a| a.len() <= u8::MAX as usize);
        let alpn: &[u8] = if self.alpn.len() <= u8::MAX as usize {
            &self.alpn
        } else {
            &[]
        };
        // Every ticket this crate issues carries a hash-sized PSK (32 / 48).
        let psk = &self.psk[..self.psk.len().min(u8::MAX as usize)];
        let mut plain = crate::zeroize::Zeroizing::new(Vec::with_capacity(
            1 + 8
                + 4
                + 2
                + 1
                + psk.len()
                + 1
                + alpn.len()
                + 1
                + 2
                + leaf.map_or(0, <[u8]>::len)
                + 8
                + 1
                + addr.map_or(0, <[u8]>::len)
                + 2,
        ));
        plain.push(if self.record_limit.is_some() {
            TICKET13_FORMAT_LIMIT
        } else if addr.is_some() {
            TICKET13_FORMAT_ADDR
        } else {
            TICKET13_FORMAT_AUTH
        });
        plain.extend_from_slice(&self.creation_secs.to_be_bytes());
        plain.extend_from_slice(&self.age_add.to_be_bytes());
        plain.extend_from_slice(
            &self
                .suite
                .map(SupportedCipherSuite::codepoint)
                .unwrap_or(0)
                .to_be_bytes(),
        );
        plain.push(u8::try_from(psk.len()).expect("PSK is clamped to 255 bytes"));
        plain.extend_from_slice(psk);
        plain.push(u8::try_from(alpn.len()).expect("ALPN is at most 255 bytes"));
        plain.extend_from_slice(alpn);
        match leaf {
            Some(leaf) => {
                plain.push(1);
                plain.extend_from_slice(
                    &u16::try_from(leaf.len())
                        .expect("oversized client leaves are omitted")
                        .to_be_bytes(),
                );
                plain.extend_from_slice(leaf);
                plain.extend_from_slice(&self.client_auth_secs.to_be_bytes());
            }
            None => plain.push(0),
        }
        if let Some(addr) = addr {
            plain.push(u8::try_from(addr.len()).expect("oversized address contexts are omitted"));
            plain.extend_from_slice(addr);
        } else if self.record_limit.is_some() {
            plain.push(0);
        }
        if let Some(limit) = self.record_limit {
            plain.extend_from_slice(&limit.to_be_bytes());
        }
        plain
    }
}

/// Seals a ticket plaintext under `key`: `nonce(12) ‖ AES-256-GCM(key,
/// nonce, plain) ‖ tag(16)`, bound to the TLS 1.3 domain and SNI,
/// so a ticket minted for one format never opens as another even though
/// `Config::ticket_key` feeds them all. The serialised plaintext (which holds
/// the PSK) wipes itself on the way out.
///
/// Random 96-bit nonces bound the key's lifetime: the caller must rotate
/// `key` well before 2^32 tickets have been sealed under it (NIST SP
/// 800-38D §8.3).
pub(crate) fn seal_ticket13<R: RngCore>(
    rng: &mut R,
    key: &[u8; 32],
    sni: Option<&str>,
    plain: &TicketPlaintext,
) -> Result<Vec<u8>, Error> {
    super::server::seal(rng, key, &ticket13_aad(sni), plain.encode())
}

/// Decrypts a ticket bound to `key`. The wire layout is `nonce(12) ‖
/// ciphertext ‖ tag(16)` sealed under [`TICKET13_AAD`], with the cleartext
/// described on [`TicketPlaintext`]. Returns `None` on any structural or
/// authentication failure.
///
/// RFC 8446 §4.6.1 + §8.1: the embedded `creation_unix_time_u64` is enforced
/// against `ticket_lifetime_secs` (with a ±60 s clock-skew tolerance). A
/// ticket older than `ticket_lifetime_secs + 60`, one minted more than 60 s
/// in the future, or one carrying no timestamp at all (`creation_time == 0`)
/// is rejected with silent fallback to a fresh 1-RTT handshake. A recorded client authentication is bounded
/// the same way: a ticket whose `client_auth_time` is more than
/// `ticket_lifetime_secs + 60` in the past is rejected however fresh the
/// ticket itself is, so re-issuing tickets across resumed handshakes cannot
/// extend an identity indefinitely. Only `ticket_lifetime_secs == 0`
/// (lifetime enforcement explicitly disabled) skips both comparisons; the
/// caller is responsible for supplying a real `now_secs`.
///
/// `sni` is the server name of the resuming ClientHello: the ticket only
/// opens when it matches the one it was issued under (see
/// [`ticket13_aad`]).
pub(crate) fn decrypt_ticket(
    key: &[u8; 32],
    sni: Option<&str>,
    ticket: &[u8],
    now_secs: u64,
    ticket_lifetime_secs: u32,
) -> Option<TicketPlaintext> {
    let buf = super::server::open(key, &ticket13_aad(sni), ticket)?;
    // Parse the plaintext (layout on `TicketPlaintext`).
    let mut c = crate::tls::codec::ReadCursor::new(&buf);
    let format = c.u8().ok()?;
    if format != TICKET13_FORMAT
        && format != TICKET13_FORMAT_SUITE
        && format != TICKET13_FORMAT_AUTH
        && format != TICKET13_FORMAT_ADDR
        && format != TICKET13_FORMAT_LIMIT
    {
        return None;
    }
    let creation_secs = c.u64().ok()?;
    let age_add = c.u32().ok()?;
    let suite = if format != TICKET13_FORMAT {
        crate::tls::crypto::lookup_suite(CipherSuite(c.u16().ok()?)).map(|s| s.id)
    } else {
        None
    };
    // Every ticket this engine issues carries a real timestamp (we refuse to
    // issue without a clock), so a zero `creation_time` - what a clock-less
    // build used to mint, and what could never be expired - is itself a
    // reason to refuse.
    if creation_secs == 0 {
        return None;
    }
    // RFC 8446 §4.6.1 + §8.1: enforce ticket age. The caller always supplies
    // a real clock (`try_accept_psk` bails out without one); the check is
    // skipped only when the lifetime is explicitly zeroed.
    if ticket_lifetime_secs != 0 {
        // Past: now - creation must not exceed lifetime + skew.
        if now_secs.saturating_sub(creation_secs) > ticket_lifetime_secs as u64 + SKEW_SECS {
            return None;
        }
        // Future: a ticket minted more than `SKEW_SECS` ahead of our clock
        // is implausible (clock smear or attacker-forged plaintext under a
        // compromised ticket key).
        if creation_secs > now_secs.saturating_add(SKEW_SECS) {
            return None;
        }
    }
    let psk = crate::zeroize::Zeroizing::new(c.vec_u8().ok()?.to_vec());
    let alpn = c.vec_u8().ok()?.to_vec();
    let client_leaf = match c.u8().ok()? {
        0 => None,
        1 => Some(c.vec_u16().ok()?.to_vec()),
        _ => return None,
    };
    let client_auth_secs = match (&client_leaf, format) {
        (Some(_), TICKET13_FORMAT_AUTH | TICKET13_FORMAT_ADDR | TICKET13_FORMAT_LIMIT) => {
            c.u64().ok()?
        }
        // Older formats stamped no authentication time: they were only
        // ever issued by a full handshake at `creation_secs`.
        _ => creation_secs,
    };
    let peer_addr = if format >= TICKET13_FORMAT_ADDR {
        let addr = c.vec_u8().ok()?;
        (!addr.is_empty()).then(|| addr.to_vec())
    } else {
        None
    };
    let record_limit = if format == TICKET13_FORMAT_LIMIT {
        let bytes = c.u16().ok()?.to_be_bytes();
        Some(crate::tls::codec::extension::parse_record_size_limit(&bytes).ok()?)
    } else {
        None
    };
    c.expect_empty().ok()?;
    if client_leaf.is_some() {
        // A recorded identity is only as old as the handshake that verified
        // it. A chain of PSK-resumed handshakes re-issues tickets that carry
        // the leaf forward, each with a fresh `creation_secs`; the
        // authentication time is what keeps that chain from outliving the
        // lifetime a single ticket would have had. Zero (never stamped) and
        // "authenticated after issuance" are both impossible for a ticket
        // this engine minted.
        if client_auth_secs == 0 || client_auth_secs > creation_secs {
            return None;
        }
        if ticket_lifetime_secs != 0
            && now_secs.saturating_sub(client_auth_secs) > ticket_lifetime_secs as u64 + SKEW_SECS
        {
            return None;
        }
    }
    Some(TicketPlaintext {
        psk,
        alpn,
        creation_secs,
        age_add,
        suite,
        client_leaf,
        client_auth_secs,
        peer_addr,
        record_limit,
    })
}

/// The associated data a TLS 1.3 ticket is sealed under: [`TICKET13_AAD`],
/// extended with the SNI `host_name` of the issuing handshake (ASCII
/// case-folded) when it carried one. A session is bound to the server name
/// it was established for (RFC 8446 §4.6.1, RFC 6066 §3): a ClientHello
/// presenting the ticket under a different name - or with/without SNI when
/// the issuing one was the other way - fails to open it and simply runs a
/// full handshake. Binding the name into the AEAD instead of the plaintext
/// leaves the plaintext layout untouched; tickets sealed before
/// the binding (under the bare AAD) still resume only when no SNI was sent.
pub(crate) fn ticket13_aad(sni: Option<&str>) -> Vec<u8> {
    let mut aad = TICKET13_AAD.to_vec();
    if let Some(name) = sni {
        // NUL never occurs in `TICKET13_AAD`, so the extension is
        // unambiguous.
        aad.extend_from_slice(b"\0sni\0");
        aad.extend(name.bytes().map(|b| b.to_ascii_lowercase()));
    }
    aad
}
