//! A decoded ClientHello can cross the version selector before the engine
//! judges it. Keep the version result until the point where each path needs
//! it. Peeking only needs the routing fields. In particular a TLS 1.2 server
//! must never enforce TLS 1.3 extension dependencies.
use super::{ClientHello, ExtensionType as Ty, NamedGroup, SignatureScheme, extension as ext};
use crate::tls::{Error, ProtocolVersion, RecordSizeLimit};
use alloc::{string::String, vec::Vec};

pub(crate) struct DecodedHello {
    pub(crate) hello: ClientHello,
    versions: Result<Option<Vec<ProtocolVersion>>, Error>,
    null: bool,
    only_null: bool,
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
            null: compression.contains(&0),
            only_null: compression == [0],
        })
    }

    fn versions(&self) -> Result<Option<&[ProtocolVersion]>, Error> {
        self.versions
            .as_ref()
            .map(|v| v.as_deref())
            .map_err(Clone::clone)
    }

    pub(crate) fn offers_tls13(&self) -> Result<bool, Error> {
        Ok(self
            .versions()?
            .is_some_and(|v| v.contains(&ProtocolVersion::TLSv1_3)))
    }

    /// Check only after choosing TLS 1.3. TLS 1.2 permits other methods alongside null.
    pub(crate) fn check_legacy13(&self) -> Result<(), Error> {
        if self.hello.legacy_version != ProtocolVersion::TLSv1_2.as_u16() || !self.only_null {
            return Err(Error::IllegalParameter);
        }
        Ok(())
    }

    pub(crate) fn check_version12(&self) -> Result<(), Error> {
        if self.hello.legacy_version < ProtocolVersion::TLSv1_2.as_u16() {
            return Err(Error::UnsupportedVersion);
        }
        if !self.null {
            return Err(Error::IllegalParameter);
        }
        if self
            .versions()?
            .is_some_and(|v| !v.contains(&ProtocolVersion::TLSv1_2))
        {
            return Err(Error::UnsupportedVersion);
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
    pub(crate) groups: Vec<NamedGroup>,
    pub(crate) shares: Vec<(NamedGroup, Vec<u8>)>,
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

    pub(crate) fn server_name(&self) -> Result<Option<String>, Error> {
        self.sni
            .map(ext::parse_server_name)
            .transpose()
            .map(Option::flatten)
    }

    pub(crate) fn alpn(&self) -> Result<Option<Vec<Vec<u8>>>, Error> {
        self.alpn.map(ext::parse_alpn).transpose()
    }

    pub(crate) fn signatures(&self) -> Result<Option<Vec<SignatureScheme>>, Error> {
        self.signatures
            .map(ext::parse_signature_algorithms)
            .transpose()
    }

    pub(crate) fn groups(&self) -> Result<Option<Vec<NamedGroup>>, Error> {
        self.groups.map(ext::parse_supported_groups).transpose()
    }

    pub(crate) fn record_limit(&self) -> Result<Option<RecordSizeLimit>, Error> {
        self.limit
            .map(ext::parse_record_size_limit_server)
            .transpose()
    }

    pub(crate) fn ocsp(&self) -> Result<bool, Error> {
        self.status.map_or(Ok(false), ext::parse_status_request)
    }

    pub(crate) fn crl(&self) -> Result<bool, Error> {
        if self.crl.is_some_and(|body| !body.is_empty()) {
            return Err(Error::Decode);
        }
        Ok(self.crl.is_some())
    }

    pub(crate) fn point_formats(&self) -> Result<bool, Error> {
        let Some(body) = self.formats else {
            return Ok(false);
        };
        if !ext::parse_ec_point_formats(body)?.contains(&0) {
            return Err(Error::IllegalParameter);
        }
        Ok(true)
    }

    pub(crate) fn renegotiation(&self) -> Result<bool, Error> {
        let Some(body) = self.renegotiation else {
            return Ok(false);
        };
        if !ext::parse_renegotiation_info(body)?.is_empty() {
            return Err(Error::HandshakeFailure);
        }
        Ok(true)
    }

    pub(crate) fn extended_master_secret(&self) -> Result<bool, Error> {
        self.ems
            .map(ext::parse_extended_master_secret)
            .transpose()
            .map(|v| v.is_some())
    }

    /// We never issue a cookie. Early data needs a PSK even when we decline both.
    pub(crate) fn early_data(&self) -> Result<bool, Error> {
        if self.cookie.is_some() || self.padding.is_some_and(|p| p.iter().any(|&x| x != 0)) {
            return Err(Error::IllegalParameter);
        }
        let Some(body) = self.early else {
            return Ok(false);
        };
        if !body.is_empty() {
            return Err(Error::Decode);
        }
        if self.psk.is_none() {
            return Err(Error::IllegalParameter);
        }
        Ok(true)
    }

    pub(crate) fn has_shares(&self) -> bool {
        self.shares.is_some()
    }

    pub(crate) fn check_psk_order(&self) -> Result<(), Error> {
        if self.psk.is_some() && !self.psk_last {
            return Err(Error::IllegalParameter);
        }
        Ok(())
    }

    pub(crate) fn identities(&self) -> Result<Vec<(Vec<u8>, usize)>, Error> {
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
        if self.psk.is_some() && modes.is_none() || self.groups.is_some() != self.shares.is_some() {
            return Err(Error::MissingExtension);
        }
        let exchange = if let Some(body) = self.shares {
            let groups = self.groups()?.ok_or(Error::MissingExtension)?;
            let shares = ext::parse_client_key_shares(body)?;
            // Shares must be a subsequence. Repeated supported groups,
            // even unknown ones, do not license repeated shares.
            let mut supported = groups.iter();
            let mut seen = alloc::collections::BTreeSet::new();
            for (group, _) in &shares {
                if !seen.insert(group.0) || !supported.any(|g| g == group) {
                    return Err(Error::IllegalParameter);
                }
            }
            Some(KeyExchange { groups, shares })
        } else {
            None
        };
        if let Some(body) = self.cert_signatures {
            ext::parse_signature_algorithms(body)?;
        }
        const PSK_KE: u8 = 0;
        if exchange.is_none() && !(self.psk.is_some() && modes.is_some_and(|m| m.contains(&PSK_KE)))
        {
            return Err(Error::MissingExtension);
        }
        Ok(exchange)
    }
}
