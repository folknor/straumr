//! Keep the exact advertisement through authentication. A retry
//! changes the shares and appends a cookie, leaving all other bytes alone.
use crate::signature_registry::SignatureScheme;
use crate::tls::InternalFault;
use crate::tls::codec::{ClientHello, ClientRandom, ExtensionType, RawExtension, extension as ext};
use crate::tls::config::AlpnOffer;
use crate::tls::crypto::kex::tls13::PublicShare;
use crate::tls::opts::ClientCommon;
use crate::tls::plan::Advice;

use crate::tls::{Error, ProtocolVersion, RecordSizeLimit, ReferenceName};
use alloc::vec::Vec;

pub(super) enum Mode {
    Pinned12,
    Modern {
        versions: crate::tls::Versions,
        shares: RawExtension,
    },
}

pub(super) struct Proposal<'a> {
    pub suites: Vec<crate::tls::SupportedCipherSuite>,
    pub groups: crate::tls::plan::Groups,
    pub schemes: Vec<SignatureScheme>,
    pub advice: &'a Advice,
    pub common: &'a ClientCommon,
    pub name: Option<&'a ReferenceName>,
    pub mode: Mode,
}

pub(super) struct Advertisement {
    wire: ClientHello,
    pub(super) suites: Vec<crate::tls::SupportedCipherSuite>,
    pub(super) groups: crate::tls::plan::Groups,
    pub(super) schemes: Vec<SignatureScheme>,
    pub(super) alpn: AlpnOffer,
    pub(super) limit: Option<RecordSizeLimit>,
}
impl Proposal<'_> {
    pub(super) fn encode(self, random: ClientRandom) -> Result<(Vec<u8>, Advertisement), Error> {
        let Self {
            suites,
            groups,
            schemes,
            common,
            name,
            mode,
            advice,
        } = self;
        let mut extensions = Vec::new();
        if let Some(host) = sni_host_name(name) {
            extensions.push(ext::try_server_name(host)?);
        }
        extensions.push(ext::local_groups(groups.offered()));
        extensions.push(ext::signature_algorithms_list(&schemes));
        let mut old = true;
        let mut version = ProtocolVersion::TLSv1_2;
        if let Mode::Modern { versions, shares } = mode {
            old = versions == crate::tls::Versions::Both;
            version = ProtocolVersion::TLSv1_3;
            extensions.push(if old {
                ext::client_supported_versions_with_tls12()
            } else {
                ext::client_supported_versions()
            });
            extensions.push(shares);
        }
        extensions.extend(ext::certificate_schemes(advice.list()));
        if old {
            extensions.push(ext::ec_point_formats());
            // Preserve the distinct historical wire orders and the version-specific limit.
            let ems = ext::extended_master_secret_empty();
            let reneg = ext::renegotiation_info_empty();
            extensions.extend(if version == ProtocolVersion::TLSv1_2 {
                [reneg, ems]
            } else {
                [ems, reneg]
            });
        }
        extensions.extend(common.alpn_protocols.extension());
        if let Some(limit) = common.record_size_limit {
            extensions.push(ext::record_size_limit(limit, version));
        }
        if common.trust.auth().requests_ocsp() {
            extensions.push(ext::status_request_ocsp());
        }
        if version == ProtocolVersion::TLSv1_3 && common.trust.auth().requests_stapled_crl() {
            extensions.push(ext::stapled_crl_request());
        }
        let wire = ClientHello {
            legacy_version: ProtocolVersion::TLSv1_2.into(),
            random,
            session_id: Default::default(),
            cipher_suites: suites.iter().map(|s| s.wire()).collect(),
            extensions,
        };
        Ok((
            wire.try_encode()?,
            Advertisement {
                wire,
                suites,
                groups,
                schemes,
                alpn: common.alpn_protocols.clone(),
                limit: common.record_size_limit,
            },
        ))
    }
}
/// The `server_name` extension's host name for a connection to
/// `server_name`, or `None` when the ClientHello must omit the extension.
///
/// RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted in
/// HostName", so an IP-literal reference identity - still verified against
/// the certificate's iPAddress SAN entries - is never sent.
fn sni_host_name(server_name: Option<&ReferenceName>) -> Option<&str> {
    match server_name {
        Some(ReferenceName::Dns(name)) => Some(name.as_str()),
        Some(ReferenceName::Ip(_)) | None => None,
    }
}

impl Advertisement {
    pub(super) fn random(&self) -> ClientRandom {
        self.wire.random
    }
    pub(super) fn extensions(&self) -> &[RawExtension] {
        &self.wire.extensions
    }
    /// Without a new `share` the first ones are repeated as they are.
    pub(super) fn retry(
        mut self,
        share: Option<PublicShare>,
        cookie: Option<RawExtension>,
    ) -> Result<(Vec<u8>, Self), Error> {
        let slot = self
            .wire
            .extensions
            .iter_mut()
            .find(|e| e.0 == ExtensionType::KEY_SHARE)
            .ok_or(InternalFault::MissingKeyShare)?;
        if let Some(share) = share {
            *slot = ext::client_key_shares(&[share]);
        }
        self.wire.extensions.extend(cookie);
        Ok((self.wire.try_encode()?, self))
    }
}

#[cfg(test)]
impl Advertisement {
    pub(super) fn suites(&self) -> &[crate::tls::codec::CipherSuite] {
        &self.wire.cipher_suites
    }
    pub(super) fn offered(&self, ty: ExtensionType) -> bool {
        self.wire.extensions.iter().any(|e| e.0 == ty)
    }
}

/// Whoever confirms a limit has nothing of it but what is kept here, so that has to be what
/// the hello says.
#[cfg(test)]
#[test]
fn the_limit_that_is_kept_is_the_one_that_was_sent() {
    use super::{ClientConnection, ClientConnection12};
    use crate::tls::connection::tests::fixtures::{V12, V13, client_offering};
    use crate::tls::{RootCertStore, config::compile::CompiledClient};
    let mut rng = straumr_test_crypto::drbg(b"limits", b"nonce");
    let limits = [64, 512, 16384, 16385].map(|n| RecordSizeLimit::new(n).unwrap());
    for versions in [&[V12][..], &[V13], &[V13, V12]] {
        for limit in [None].into_iter().chain(limits.map(Some)) {
            let target = client_offering(versions, RootCertStore::new());
            let target = match limit {
                Some(limit) => target.record_size_limit(limit),
                None => target,
            };
            let target = target.build().unwrap();
            let engines = CompiledClient::clone(&target.engines);
            let name = target.server_name.clone();
            let offer = if versions == [V12] {
                let made = ClientConnection12::prepare(engines, name, &mut rng);
                made.unwrap().1.offer
            } else {
                let made = ClientConnection::prepare(engines, name, &mut rng);
                made.unwrap().1.offer
            };
            if limit.is_some() {
                assert_eq!(offer.limit, limit);
            }
            let sent = ext::find(offer.extensions(), ExtensionType::RECORD_SIZE_LIMIT);
            let sent = sent.map(|body| u16::from_be_bytes(body.try_into().unwrap()));
            let kept = offer.limit.map(|limit| limit.announced(versions[0]));
            assert_eq!(sent, kept, "{versions:?} {limit:?}");
        }
    }
}
