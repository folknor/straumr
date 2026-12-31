//! Keep the exact advertisement through authentication. A retry
//! changes the shares and appends a cookie, leaving all other bytes alone.
use crate::tls::InternalFault;
#[cfg(test)]
use crate::tls::codec::CipherSuite;
use crate::tls::codec::{
    ClientHello, ClientRandom, ExtensionType, RawExtension, SignatureScheme, extension as ext,
};
use crate::tls::config::AlpnOffer;
use crate::tls::opts::ClientCommon;
use crate::tls::plan::Advice;

use crate::tls::{Error, ProtocolVersion, RecordSizeLimit, ReferenceName};
use alloc::vec::Vec;

pub(super) enum Mode {
    Pinned12,
    Modern {
        versions: crate::tls::Versions,
        shares: RawExtension,
        #[cfg(test)]
        limit: Option<u16>,
    },
}

pub(super) struct Proposal<'a> {
    pub suites: Vec<crate::tls::SupportedCipherSuite>,
    #[cfg(test)]
    pub wire_suites: Option<Vec<CipherSuite>>,
    pub groups: Vec<crate::tls::NamedGroup>,
    pub schemes: Vec<SignatureScheme>,
    pub advice: &'a Advice,
    pub common: &'a ClientCommon,
    pub name: Option<&'a ReferenceName>,
    pub mode: Mode,
}

pub(super) struct Advertisement {
    wire: ClientHello,
    pub(super) suites: Vec<crate::tls::SupportedCipherSuite>,
    pub(super) groups: Vec<crate::tls::NamedGroup>,
    pub(super) schemes: Vec<SignatureScheme>,
    pub(super) alpn: AlpnOffer,
    pub(super) limit: Option<RecordSizeLimit>,
}
impl Proposal<'_> {
    pub(super) fn encode(self, random: ClientRandom) -> Result<(Vec<u8>, Advertisement), Error> {
        let Self {
            suites,
            #[cfg(test)]
            wire_suites,
            groups,
            schemes,
            common,
            name,
            mode,
            advice,
        } = self;
        let mut extensions = Vec::new();
        if let Some(host) = super::common::sni_host_name(name) {
            extensions.push(ext::try_server_name(host)?);
        }
        extensions.push(ext::local_groups(&groups));
        extensions.push(ext::signature_algorithms_list(&schemes));
        let mut old = true;
        let mut version = ProtocolVersion::TLSv1_2;
        #[cfg(test)]
        let mut override_limit = None;
        if let Mode::Modern {
            versions,
            shares,
            #[cfg(test)]
            limit,
        } = mode
        {
            old = versions == crate::tls::Versions::Both;
            version = ProtocolVersion::TLSv1_3;
            #[cfg(test)]
            {
                override_limit = limit;
            }
            extensions.push(if old {
                ext::client_supported_versions_with_tls12()
            } else {
                ext::client_supported_versions()
            });
            extensions.push(shares);
        }
        extensions.extend(ext::certificate_schemes(advice));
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
        let advertised = common.record_size_limit;
        #[cfg(test)]
        let advertised = match (advertised, override_limit) {
            (Some(_), Some(n)) => {
                RecordSizeLimit::checked(n.min(crate::tls::limits::MAX_RECORD_SIZE_LIMIT))
            }
            _ => advertised,
        };
        if let Some(limit) = common.record_size_limit {
            let field = ext::record_size_limit(limit, version);
            #[cfg(test)]
            let field = override_limit.map_or(field, ext::test_record_limit);
            extensions.push(field);
        }
        if common.trust.auth().requests_ocsp() {
            extensions.push(ext::status_request_ocsp());
        }
        if version == ProtocolVersion::TLSv1_3 && common.trust.auth().requests_stapled_crl() {
            extensions.push(ext::stapled_crl_request());
        }
        let cipher_suites = suites.iter().map(|s| s.wire()).collect();
        #[cfg(test)]
        let cipher_suites = wire_suites.unwrap_or(cipher_suites);
        let wire = ClientHello {
            legacy_version: ProtocolVersion::TLSv1_2.into(),
            random,
            session_id: Default::default(),
            cipher_suites,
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
                limit: advertised,
            },
        ))
    }
}
impl Advertisement {
    pub(super) fn random(&self) -> ClientRandom {
        self.wire.random
    }
    #[cfg(test)]
    pub(super) fn suites(&self) -> &[CipherSuite] {
        &self.wire.cipher_suites
    }
    #[cfg(test)]
    pub(super) fn offered(&self, ty: ExtensionType) -> bool {
        self.wire.extensions.iter().any(|e| e.0 == ty)
    }
    pub(super) fn extensions(&self) -> &[RawExtension] {
        &self.wire.extensions
    }
    pub(super) fn retry(
        mut self,
        shares: RawExtension,
        cookie: Option<RawExtension>,
    ) -> Result<(Vec<u8>, Self), Error> {
        let slot = self
            .wire
            .extensions
            .iter_mut()
            .find(|e| e.0 == ExtensionType::KEY_SHARE)
            .ok_or(InternalFault::MissingKeyShare)?;
        *slot = shares;
        self.wire.extensions.extend(cookie);
        Ok((self.wire.try_encode()?, self))
    }
}
