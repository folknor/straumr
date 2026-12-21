//! Server ticket policy. The engine projects the listener configuration
//! here and retains the protocol-specific handshake checks (EMS, PSK modes).

use crate::cipher::{AeadTag, Aes256, Gcm, Nonce96};
use crate::hash::{Hmac, Sha256};
use crate::rng::RngCore;
use crate::tls::Clock;
#[cfg(test)]
use crate::tls::RootCertStore;
use crate::tls::pki::CrlStore;
use crate::x509::{Certificate, Time};
use crate::zeroize::Zeroizing;
use alloc::vec::Vec;

/// Maximum clock skew between ticket issuer and redeemer, in seconds.
pub(in crate::tls::conn) const SKEW_SECS: u64 = 60;

/// TLS 1.2 binds SNI in the HMAC. TLS 1.3 binds it in the ticket AAD.
pub(crate) enum TicketDomain<'a> {
    Tls12(Option<&'a str>),
    Tls13,
}

pub(crate) struct TicketPolicy<'a> {
    pub domain: TicketDomain<'a>,
    pub key: Option<&'a [u8; 32]>,
    pub client_auth: Option<&'a crate::tls::ClientAuth>,
    pub crls: &'a CrlStore,
    pub raw_keys: &'a [Vec<u8>],
    pub verification_time: Option<&'a Time>,
    pub clock: &'a dyn Clock,
}

/// One reading per ticket operation. A pinned certificate time disables
/// early data but never substitutes for wall time when aging tickets.
pub(crate) struct TicketClock {
    pub now: u64,
    pinned: bool,
}

impl TicketClock {
    pub fn early_data_limit(
        &self,
        max_size: Option<core::num::NonZeroU32>,
    ) -> Option<core::num::NonZeroU32> {
        max_size.filter(|_| !self.pinned)
    }
}

impl TicketPolicy<'_> {
    /// Without a key and a nonzero issuance time we cannot issue or
    /// redeem tickets. Both ticket formats reserve zero for missing time.
    pub fn clock(&self) -> Option<TicketClock> {
        self.key?;
        let now = self.clock.unix_seconds().filter(|&t| t != 0)?;
        Some(TicketClock {
            now,
            pinned: self.verification_time.is_some(),
        })
    }

    /// Bind the key to every trust input skipped by a resumed handshake.
    /// Listeners sharing key material but trusting different roots must
    /// fall back to a full handshake. Keep the original domain separators.
    pub fn seal_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        let mut mac = Hmac::<Sha256>::new(crate::hash::HmacKey::new(self.key?));
        mac.update(match self.domain {
            TicketDomain::Tls12(_) => b"purecrypto tls12 ticket client-auth binding v1",
            TicketDomain::Tls13 => b"purecrypto tls13 ticket client-auth binding v1",
        });
        match self.client_auth {
            None => mac.update(&[0u8]),
            Some(policy) => {
                mac.update(&[1u8, u8::from(policy.required)]);
                for (subject, spki) in policy.roots.anchor_identities() {
                    mac.update(&u32::try_from(subject.len()).ok()?.to_be_bytes());
                    mac.update(subject);
                    mac.update(&u32::try_from(spki.len()).ok()?.to_be_bytes());
                    mac.update(spki);
                }
                // A distrust entry added since the ticket was issued must
                // not be skipped by resuming it. An empty list adds nothing,
                // so tickets of stores without one are unaffected.
                for entry in policy.roots.distrust_identities() {
                    mac.update(&[entry.tag()]);
                    mac.update(entry.digest());
                }
                // Likewise a CRL added since issuance: a resumed handshake
                // re-uses the issuing handshake's chain verification and
                // never consults the CRL store, so a ticket minted before a
                // revocation was published must stop opening. An empty
                // store adds nothing (pre-existing tickets unaffected).
                for digest in self.crls.digests() {
                    mac.update(b"crl");
                    mac.update(digest);
                }
            }
        }
        if let TicketDomain::Tls12(Some(name)) = self.domain {
            mac.update(b"sni");
            mac.update(&u32::try_from(name.len()).ok()?.to_be_bytes());
            mac.update(name.to_ascii_lowercase().as_bytes());
        }
        let mut bound = Zeroizing::new([0u8; 32]);
        bound.copy_from_slice(mac.finalize().as_ref());
        Some(bound)
    }

    /// A missing identity cannot satisfy mandatory client authentication.
    /// An X.509 leaf must still be in its validity window. A raw SPKI can
    /// pass Certificate::from_der's outer SEQUENCE check too, so discriminate
    /// on validity and require an exact current allowlist match otherwise.
    pub fn accepts_client(&self, leaf: Option<&[u8]>, clock: &TicketClock) -> bool {
        let Some(leaf) = leaf else {
            return !self.client_auth.is_some_and(|auth| auth.required);
        };
        match Certificate::from_der(leaf.to_vec())
            .ok()
            .and_then(|cert| cert.validity().ok())
        {
            Some(validity) => validity.accepts(
                self.verification_time
                    .unwrap_or(&Time::from_unix(clock.now)),
            ),
            None => crate::tls::conn::peer::RawKeyTrust::pins(self.raw_keys)
                .check(leaf)
                .is_ok(),
        }
    }
}

pub(super) const NONCE_LEN: usize = 12;
pub(super) const TAG_LEN: usize = AeadTag::LEN;

/// Both formats use nonce || ciphertext || tag with distinct associated
/// data. Keep the serialized secret in a wiping buffer even on RNG failure.
pub(super) fn seal<R: RngCore>(
    rng: &mut R,
    key: &crate::Zeroizing<[u8; 32]>,
    aad: &[u8],
    mut buf: Zeroizing<Vec<u8>>,
) -> Result<Vec<u8>, crate::tls::Error> {
    let mut nonce = [0u8; NONCE_LEN];
    rng.try_fill_bytes(&mut nonce)
        .map_err(crate::tls::Error::Entropy)?;
    let gcm = Gcm::new(Aes256::new(key));
    let tag = gcm.encrypt(Nonce96(nonce), aad, &mut buf);
    let mut ticket = Vec::with_capacity(NONCE_LEN + buf.len() + TAG_LEN);
    ticket.extend_from_slice(&nonce);
    ticket.extend_from_slice(&buf);
    ticket.extend_from_slice(&tag.0);
    Ok(ticket)
}

/// Wipe the decrypted copy on every exit, including a failed decode.
pub(super) fn open(
    key: &crate::Zeroizing<[u8; 32]>,
    aad: &[u8],
    ticket: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    if ticket.len() < NONCE_LEN + TAG_LEN {
        return None;
    }
    let nonce: &[u8; NONCE_LEN] = ticket[..NONCE_LEN].try_into().ok()?;
    let body = &ticket[NONCE_LEN..];
    let (ct, tag_slice) = body.split_at(body.len() - TAG_LEN);
    let tag: &[u8; TAG_LEN] = tag_slice.try_into().ok()?;
    let mut buf = Zeroizing::new(ct.to_vec());
    let gcm = Gcm::new(Aes256::new(key));
    gcm.try_decrypt(Nonce96(*nonce), aad, &mut buf, &AeadTag(*tag))
        .ok()?;
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::super::FixedClock;
    use super::*;

    #[test]
    fn ticket_domains_bind_required_and_distrust_and_recheck_identity() {
        let required = crate::tls::ClientAuth {
            roots: RootCertStore::new(),
            required: true,
        };
        let optional = crate::tls::ClientAuth {
            roots: RootCertStore::new(),
            required: false,
        };
        let mut distrusted = RootCertStore::new();
        distrusted.distrust_cert_sha256([3; 32]);
        let changed = crate::tls::ClientAuth {
            roots: distrusted,
            required: true,
        };
        let crls = CrlStore::new();
        let mut policy = TicketPolicy {
            domain: TicketDomain::Tls13,
            key: Some(&[1; 32]),
            client_auth: None,
            crls: &crls,
            raw_keys: &[],
            verification_time: None,
            clock: &FixedClock(Some(42)),
        };
        let tls13 = policy.seal_key().unwrap();
        for domain in [TicketDomain::Tls12(None), TicketDomain::Tls13] {
            policy.domain = domain;
            policy.client_auth = None;
            let anonymous = policy.seal_key().unwrap();
            if matches!(policy.domain, TicketDomain::Tls12(_)) {
                assert_ne!(*anonymous, *tls13);
            }
            policy.client_auth = Some(&optional);
            let clock = policy.clock().unwrap();
            assert!(policy.accepts_client(None, &clock));
            let optional_key = policy.seal_key().unwrap();
            assert_ne!(*optional_key, *anonymous);
            policy.client_auth = Some(&required);
            assert!(!policy.accepts_client(None, &clock));
            assert!(!policy.accepts_client(Some(&[0]), &clock));
            let required_key = policy.seal_key().unwrap();
            assert_ne!(*optional_key, *required_key);
            policy.client_auth = Some(&changed);
            assert_ne!(*required_key, *policy.seal_key().unwrap());
        }
        assert!(
            policy
                .clock()
                .unwrap()
                .early_data_limit(core::num::NonZeroU32::new(1))
                .is_some()
        );
        assert!(
            policy
                .clock()
                .unwrap()
                .early_data_limit(core::num::NonZeroU32::new(0))
                .is_none()
        );
        let pinned = Time::from_unix(100);
        policy.verification_time = Some(&pinned);
        let clock = policy.clock().unwrap();
        assert_eq!(clock.now, 42);
        assert!(
            clock
                .early_data_limit(core::num::NonZeroU32::new(1))
                .is_none()
        );
        policy.key = None;
        assert!(policy.clock().is_none());
    }
}
