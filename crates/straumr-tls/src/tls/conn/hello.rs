//! The exact advertisement survives until the choice of version. A retry
//! changes the shares and appends a cookie, leaving all other bytes alone.
use crate::tls::InternalFault;
use crate::tls::codec::{
    CipherSuite, ClientHello, ExtensionType, NamedGroup, Random, RawExtension, SignatureScheme,
    extension as ext,
};
use crate::tls::config::AlpnOffer;
use crate::tls::opts::ClientCommon;
use crate::tls::plan::Advice;
use crate::tls::version::Version;
use crate::tls::{Error, ProtocolVersion, RecordSizeLimit, ReferenceName};
use alloc::vec::Vec;

pub(super) enum Mode {
    Pinned12,
    Modern {
        spanning: bool,
        shares: RawExtension,
        #[cfg(test)]
        limit: Option<u16>,
    },
}

pub(super) struct Proposal<'a> {
    pub suites: Vec<CipherSuite>,
    pub groups: Vec<NamedGroup>,
    pub schemes: Vec<SignatureScheme>,
    pub advice: &'a Advice,
    pub common: &'a ClientCommon,
    pub name: Option<&'a ReferenceName>,
    pub mode: Mode,
}

pub(super) struct Advertisement {
    wire: ClientHello,
    pub(super) groups: Vec<NamedGroup>,
    pub(super) schemes: Vec<SignatureScheme>,
    pub(super) alpn: AlpnOffer,
    pub(super) limit: Option<RecordSizeLimit>,
}
impl Proposal<'_> {
    pub(super) fn encode(self, random: Random) -> Result<(Vec<u8>, Advertisement), Error> {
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
        if let Some(host) = super::common::sni_host_name(name) {
            extensions.push(ext::try_server_name(host)?);
        }
        extensions.push(ext::supported_groups_list(&groups));
        extensions.push(ext::signature_algorithms_list(&schemes));
        let mut old = true;
        let mut version = Version::Tls12;
        #[cfg(test)]
        let mut override_limit = None;
        if let Mode::Modern {
            spanning,
            shares,
            #[cfg(test)]
            limit,
        } = mode
        {
            old = spanning;
            version = Version::Tls13;
            #[cfg(test)]
            {
                override_limit = limit;
            }
            extensions.push(if spanning {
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
            extensions.extend(if version == Version::Tls12 {
                [reneg, ems]
            } else {
                [ems, reneg]
            });
        }
        extensions.extend(common.alpn_protocols.extension());
        if let Some(limit) = common.record_size_limit {
            let field = ext::record_size_limit(limit, version);
            #[cfg(test)]
            let field = override_limit.map_or(field, ext::test_record_limit);
            extensions.push(field);
        }
        if common.requests_ocsp() {
            extensions.push(ext::status_request_ocsp());
        }
        if version == Version::Tls13 && common.request_stapled_crl {
            extensions.push(ext::stapled_crl_request());
        }
        let wire = ClientHello {
            legacy_version: ProtocolVersion::TLSv1_2.as_u16(),
            random,
            session_id: Default::default(),
            cipher_suites: suites,
            extensions,
        };
        Ok((
            wire.try_encode()?,
            Advertisement {
                wire,
                groups,
                schemes,
                alpn: common.alpn_protocols.clone(),
                limit: common.record_size_limit,
            },
        ))
    }
}
impl Advertisement {
    pub(super) fn random(&self) -> Random {
        self.wire.random
    }
    pub(super) fn suites(&self) -> &[CipherSuite] {
        &self.wire.cipher_suites
    }
    pub(super) fn offered(&self, ty: ExtensionType) -> bool {
        self.wire.extensions.iter().any(|e| e.0 == ty)
    }
    pub(super) fn extensions(&self) -> Vec<ExtensionType> {
        self.wire.extensions.iter().map(|e| e.0).collect()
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
