//! A decoded ClientHello can cross the opening stage before the engine
//! judges it. Keep the version result until the point where each path needs
//! it. Peeking only needs the routing fields. In particular a TLS 1.2 server
//! must never enforce TLS 1.3 extension dependencies.
use super::{ClientHello, ExtensionType as Ty, GroupCode, SignatureScheme, extension as ext};
use crate::tls::{
    Error, ExtensionRule, HandshakeMessage, ProtocolFault, ProtocolVersion, VersionFault,
};
use alloc::vec::Vec;

const THIS: HandshakeMessage = HandshakeMessage::ClientHello;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Compression {
    NullOnly,
    Mixed,
    MissingNull,
}

pub(crate) struct DecodedHello {
    pub(crate) hello: ClientHello,
    versions: Result<Option<Vec<super::VersionCode>>, Error>,
    compression: Compression,
}

/// TLS 1.2 also uses the list for certificate curves. An absent extension
/// imposes no restriction, whereas an all-unknown list allows no exchange.
pub(crate) struct Groups12(Option<Vec<GroupCode>>);
impl Groups12 {
    pub(crate) fn accepts(&self, g: crate::tls::groups::Group12) -> bool {
        self.0
            .as_ref()
            .is_none_or(|list| list.contains(&g.name().to_wire()))
    }
    pub(crate) fn admits_signing_curve(&self, curve: straumr_crypto::ec::CurveId) -> bool {
        self.0.as_ref().is_none_or(|list| {
            list.iter()
                .any(|&g| crate::tls::groups::signing_curve(g) == Some(curve))
        })
    }
}
impl ClientHello {
    pub(crate) fn signals_fallback(&self) -> bool {
        self.cipher_suites
            .contains(&super::CipherSuite::TLS_FALLBACK_SCSV)
    }
    pub(crate) fn signals_renegotiation(&self) -> bool {
        self.cipher_suites
            .contains(&super::CipherSuite::EMPTY_RENEGOTIATION_INFO_SCSV)
    }
    /// Keep the local parameters and use peer code points only for matching.
    pub(crate) fn choose_suite<V: Copy>(
        &self,
        candidates: &[crate::tls::crypto::SuiteParams<V>],
        order: crate::tls::Role,
    ) -> Option<crate::tls::crypto::SuiteParams<V>> {
        match order {
            crate::tls::Role::Client => self
                .cipher_suites
                .iter()
                .find_map(|s| candidates.iter().copied().find(|c| c.id.wire() == *s)),
            crate::tls::Role::Server => candidates
                .iter()
                .copied()
                .find(|c| self.cipher_suites.contains(&c.id.wire())),
        }
    }
}

impl DecodedHello {
    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        let (hello, compression) = ClientHello::decode_with_compression(body)?;
        let versions = ext::find(&hello.extensions, Ty::SUPPORTED_VERSIONS)
            .map(ext::parse_client_versions)
            .transpose();
        Ok(Self {
            hello,
            versions,
            compression: if compression == [0] {
                Compression::NullOnly
            } else if compression.contains(&0) {
                Compression::Mixed
            } else {
                Compression::MissingNull
            },
        })
    }

    fn versions(&self) -> Result<Option<&[super::VersionCode]>, Error> {
        self.versions
            .as_ref()
            .map(|v| v.as_deref())
            .map_err(Clone::clone)
    }

    pub(crate) fn offers_tls13(&self) -> Result<bool, Error> {
        Ok(self.versions()?.is_some_and(|v| {
            v.iter()
                .any(|code| code.supported() == Some(ProtocolVersion::TLSv1_3))
        }))
    }

    /// Check only after choosing TLS 1.3. TLS 1.2 permits other methods alongside null.
    pub(crate) fn check_legacy13(&self) -> Result<(), Error> {
        if self.hello.legacy_version.supported() != Some(ProtocolVersion::TLSv1_2) {
            return Err(ProtocolFault::LegacyVersion.into());
        }
        if self.compression != Compression::NullOnly {
            return Err(ProtocolFault::CompressionMethods.into());
        }
        Ok(())
    }

    pub(crate) fn check_version12(&self) -> Result<(), Error> {
        if self.hello.legacy_version.as_u16() < ProtocolVersion::TLSv1_2.as_u16() {
            return Err(VersionFault::ClientHello.into());
        }
        if self.compression == Compression::MissingNull {
            return Err(ProtocolFault::NoNullCompression.into());
        }
        if self.versions()?.is_some_and(|v| {
            !v.iter()
                .any(|code| code.supported() == Some(ProtocolVersion::TLSv1_2))
        }) {
            return Err(VersionFault::NoTls12Offered.into());
        }
        Ok(())
    }
}

/// Index the remaining extensions once. The wire decoder has already refused
/// duplicates, including unknown types. Decode bodies in stages so that a
/// malformed later extension cannot mask an earlier negotiation alert.
#[derive(Default)]
pub(crate) struct OfferedHello<'a> {
    sni: Option<&'a [u8]>,
    alpn: Option<&'a [u8]>,
    limit: Option<&'a [u8]>,
    status: Option<&'a [u8]>,
    signatures: Option<&'a [u8]>,
    groups: Option<&'a [u8]>,
    formats: Option<&'a [u8]>,
    renegotiation: Option<&'a [u8]>,
    ems: Option<&'a [u8]>,
    cookie: Option<&'a [u8]>,
    padding: Option<&'a [u8]>,
    early: Option<&'a [u8]>,
    psk: Option<&'a [u8]>,
    psk_last: bool,
    modes: Option<&'a [u8]>,
    shares: Option<&'a [u8]>,
    cert_signatures: Option<&'a [u8]>,
    crl: Option<&'a [u8]>,
}

pub(crate) struct KeyExchange {
    groups: Vec<GroupCode>,
    shares: Vec<(GroupCode, Vec<u8>)>,
}
#[derive(Clone, Copy)]
pub(crate) struct ClientShare<'a> {
    pub(crate) group: crate::tls::NamedGroup,
    pub(crate) bytes: &'a [u8],
}
pub(crate) enum Choice<'a> {
    Share(ClientShare<'a>),
    Retry(crate::tls::NamedGroup),
}
impl KeyExchange {
    pub(crate) fn select(&self, ours: &[crate::tls::NamedGroup]) -> Result<Choice<'_>, Error> {
        let group = ours
            .iter()
            .copied()
            .find(|g| self.groups.contains(&g.to_wire()))
            .ok_or(Error::NothingInCommon(crate::tls::Mismatch::Group))?;

        Ok(match self.shares.iter().find(|s| s.0 == group.to_wire()) {
            Some((_, bytes)) => Choice::Share(ClientShare { group, bytes }),
            None => Choice::Retry(group),
        })
    }
    pub(crate) fn after_retry(
        &self,
        expected: crate::tls::NamedGroup,
    ) -> Result<ClientShare<'_>, Error> {
        let [(wire, bytes)] = self.shares.as_slice() else {
            return Err(ProtocolFault::RetryShareCount.into());
        };
        if *wire != expected.to_wire() {
            return Err(ProtocolFault::RetryShareGroup.into());
        }

        Ok(ClientShare {
            group: expected,
            bytes,
        })
    }
}
impl<'a> OfferedHello<'a> {
    pub(crate) fn parse(ch: &'a ClientHello) -> Self {
        let mut fields = Self::default();
        for (ty, body) in &ch.extensions {
            let slot = match *ty {
                Ty::SERVER_NAME => &mut fields.sni,
                Ty::ALPN => &mut fields.alpn,
                Ty::RECORD_SIZE_LIMIT => &mut fields.limit,
                Ty::STATUS_REQUEST => &mut fields.status,
                Ty::SIGNATURE_ALGORITHMS => &mut fields.signatures,
                Ty::SUPPORTED_GROUPS => &mut fields.groups,
                Ty::EC_POINT_FORMATS => &mut fields.formats,
                Ty::RENEGOTIATION_INFO => &mut fields.renegotiation,
                Ty::EXTENDED_MASTER_SECRET => &mut fields.ems,
                Ty::COOKIE => &mut fields.cookie,
                Ty::PADDING => &mut fields.padding,
                Ty::EARLY_DATA => &mut fields.early,
                Ty::PRE_SHARED_KEY => &mut fields.psk,
                Ty::PSK_KEY_EXCHANGE_MODES => &mut fields.modes,
                Ty::KEY_SHARE => &mut fields.shares,
                Ty::SIGNATURE_ALGORITHMS_CERT => &mut fields.cert_signatures,
                Ty::STAPLED_CRL => &mut fields.crl,
                _ => continue,
            };
            *slot = Some(body);
        }
        fields.psk_last = ch
            .extensions
            .last()
            .is_some_and(|(ty, _)| *ty == Ty::PRE_SHARED_KEY);
        fields
    }

    pub(crate) fn server_name(&self) -> Result<Option<crate::tls::OfferedName>, Error> {
        self.sni
            .map(ext::parse_server_name)
            .transpose()
            .map(|name| name.flatten().map(crate::tls::OfferedName))
    }

    pub(crate) fn alpn(&self) -> Result<Option<Vec<crate::tls::config::AlpnName>>, Error> {
        self.alpn
            .map(|body| ext::parse_alpn(body, THIS))
            .transpose()
    }

    pub(crate) fn signatures(&self) -> Result<Option<Vec<SignatureScheme>>, Error> {
        self.signatures
            .map(|body| {
                ext::parse_signature_algorithms(body, THIS.extension(Ty::SIGNATURE_ALGORITHMS))
            })
            .transpose()
    }

    pub(crate) fn groups12(&self) -> Result<Groups12, Error> {
        self.groups().map(Groups12)
    }
    fn groups(&self) -> Result<Option<Vec<GroupCode>>, Error> {
        self.groups
            .map(|body| ext::parse_supported_groups(body, THIS))
            .transpose()
    }

    pub(crate) fn record_limit(&self) -> Result<Option<crate::tls::limits::PeerLimit>, Error> {
        self.limit
            .map(ext::parse_record_size_limit_server)
            .transpose()
    }

    pub(crate) fn ocsp(&self) -> Result<bool, Error> {
        self.status.map_or(Ok(false), ext::parse_status_request)
    }

    pub(crate) fn crl(&self) -> Result<bool, Error> {
        let Some(body) = self.crl else {
            return Ok(false);
        };
        ext::check_empty(body, THIS, Ty::STAPLED_CRL)?;
        Ok(true)
    }

    pub(crate) fn point_formats(&self) -> Result<bool, Error> {
        let Some(body) = self.formats else {
            return Ok(false);
        };
        ext::check_ec_point_formats(body, THIS)?;
        Ok(true)
    }

    pub(crate) fn renegotiation(&self) -> Result<bool, Error> {
        let Some(body) = self.renegotiation else {
            return Ok(false);
        };
        ext::check_renegotiation_info(body, THIS)?;
        Ok(true)
    }

    pub(crate) fn extended_master_secret(&self) -> Result<bool, Error> {
        let Some(body) = self.ems else {
            return Ok(false);
        };
        ext::check_empty(body, THIS, Ty::EXTENDED_MASTER_SECRET)?;
        Ok(true)
    }

    /// We never issue a cookie. Early data needs a PSK even when we decline both.
    pub(crate) fn early_data(&self) -> Result<bool, Error> {
        if self.cookie.is_some() {
            return Err(ProtocolFault::UnknownCookie.into());
        }
        if self.padding.is_some_and(|p| p.iter().any(|&x| x != 0)) {
            return Err(ProtocolFault::PaddingContent.into());
        }
        let Some(body) = self.early else {
            return Ok(false);
        };
        ext::check_empty(body, THIS, Ty::EARLY_DATA)?;
        if self.psk.is_none() {
            return Err(ProtocolFault::EarlyDataWithoutPsk.into());
        }
        Ok(true)
    }

    pub(crate) fn has_shares(&self) -> bool {
        self.shares.is_some()
    }

    pub(crate) fn check_psk_order(&self) -> Result<(), Error> {
        if self.psk.is_some() && !self.psk_last {
            return Err(ProtocolFault::PskOrder.into());
        }
        Ok(())
    }

    pub(crate) fn identities(&self) -> Result<Vec<ext::PskIdentity>, Error> {
        self.psk
            .map_or_else(|| Ok(Vec::new()), ext::check_client_pre_shared_key)
    }

    /// RFC 8446 §§4.2.8, 4.2.9, 9.2. Only a PSK-only offer can omit
    /// both groups and shares. An empty share list still allows a retry.
    pub(crate) fn key_exchange13(&self) -> Result<Option<KeyExchange>, Error> {
        let modes = self
            .modes
            .map(ext::parse_psk_key_exchange_modes)
            .transpose()?;
        let missing = |ty| Err(ProtocolFault::Extension(THIS, ty, ExtensionRule::Missing).into());
        if self.psk.is_some() && modes.is_none() {
            return missing(Ty::PSK_KEY_EXCHANGE_MODES);
        }
        if self.groups.is_some() && self.shares.is_none() {
            return missing(Ty::KEY_SHARE);
        }
        let exchange = if let Some(body) = self.shares {
            let Some(groups) = self.groups()? else {
                return missing(Ty::SUPPORTED_GROUPS);
            };
            let shares = ext::parse_client_key_shares(body)?;
            // Shares must be a subsequence. Repeated supported groups,
            // even unknown ones, do not license repeated shares.
            let mut supported = groups.iter();
            let mut seen = alloc::collections::BTreeSet::new();
            for (group, _) in &shares {
                if !seen.insert(group.codepoint()) {
                    return Err(ProtocolFault::DuplicateShare.into());
                }
                if !supported.any(|g| g == group) {
                    return Err(ProtocolFault::ShareOrder.into());
                }
            }
            Some(KeyExchange { groups, shares })
        } else {
            None
        };
        if let Some(body) = self.cert_signatures {
            let list = THIS.extension(Ty::SIGNATURE_ALGORITHMS_CERT);
            ext::parse_signature_algorithms(body, list)?;
        }
        const PSK_KE: u8 = 0;
        if exchange.is_none() && !(self.psk.is_some() && modes.is_some_and(|m| m.contains(&PSK_KE)))
        {
            return Err(ProtocolFault::NoKeyExchange.into());
        }
        Ok(exchange)
    }
}
