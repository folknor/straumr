//! Text enters issuance here, including text found inside caller-encoded SANs.
use super::{Error, Fault, GeneralName, fault::TextName};
use crate::ident::ReferenceName;
use alloc::{string::String, vec::Vec};

macro_rules! text_name {
    ($kind:ident) => {
        #[derive(Clone, PartialEq, Eq)]
        pub struct $kind(String);
        impl $kind {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl core::fmt::Debug for $kind {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(stringify!($kind))
            }
        }
        // Reader fixtures contain deliberately invalid spellings and constraint bases.
        #[cfg(any(test, feature = "test-support"))]
        impl From<&str> for $kind {
            fn from(text: &str) -> Self {
                Self(text.into())
            }
        }
        #[cfg(test)]
        impl From<String> for $kind {
            fn from(text: String) -> Self {
                Self(text)
            }
        }
    };
}
text_name!(DnsPattern);
text_name!(Mailbox);
text_name!(Uri);

impl DnsPattern {
    /// Normalize a concrete DNS host or a pattern with one whole wildcard label.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let suffix = crate::x509::presented::PresentedDns::split_pattern(text);
        let name = ReferenceName::parse(suffix.unwrap_or(text))
            .map_err(|_| Error::Malformed(Fault::HostName))?;
        let ReferenceName::Dns(dns) = name else {
            return Err(Error::Malformed(if suffix.is_some() {
                Fault::WildcardAddress
            } else {
                Fault::DnsNameIsAddress
            }));
        };
        let name = if suffix.is_some() {
            alloc::format!("*.{}", dns.as_str())
        } else {
            dns.into()
        };
        if !idna::uts46::verify_dns_length(&name, false) {
            return Err(Error::Malformed(Fault::HostName));
        }
        Ok(Self(name))
    }
    // A wildcard before an address can also come from a request's encoded SAN.
    // Keep that fault available to both the document reader and the issuer.
    pub(super) fn encoded(text: &str) -> Result<Self, Error> {
        let parsed = Self::parse(text)?;
        if !parsed
            .as_str()
            .eq_ignore_ascii_case(crate::ident::strip_trailing_dot(text))
        {
            return Err(Error::Malformed(Fault::HostName));
        }
        Ok(Self(text.into()))
    }
}
impl Mailbox {
    /// ASCII dot-atom local part and a DNS host. Quoted local parts and
    /// address literals are outside the issuance profile.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let bad = Error::Malformed(Fault::AltNameText(TextName::Email));
        let (local, domain) = text.split_once('@').ok_or(bad.clone())?;
        let atom = |c: u8| c.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&c);
        if !local
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(atom))
            || !domain.is_ascii()
            || !matches!(ReferenceName::parse(domain), Ok(ReferenceName::Dns(_)))
        {
            return Err(bad);
        }
        Ok(Self(text.into()))
    }
}
impl Uri {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let bad = Error::Malformed(Fault::AltNameText(TextName::Uri));
        let (scheme, rest) = text.split_once(':').ok_or(bad.clone())?;
        if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            || !scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))
            || rest.is_empty()
            || !rest.bytes().all(|c| c.is_ascii_graphic())
        {
            return Err(bad);
        }
        Ok(Self(text.into()))
    }
}

impl GeneralName {
    pub fn dns(name: &str) -> Result<Self, Error> {
        DnsPattern::parse(name).map(Self::Dns)
    }
    pub fn email(name: &str) -> Result<Self, Error> {
        Mailbox::parse(name).map(Self::Email)
    }
    pub fn uri(name: &str) -> Result<Self, Error> {
        Uri::parse(name).map(Self::Uri)
    }
    /// Parse, normalize and deduplicate DNS patterns and literal IP addresses.
    pub fn hosts(names: impl IntoIterator<Item = impl AsRef<str>>) -> Result<Vec<Self>, Error> {
        let mut result = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (index, host) in names.into_iter().enumerate() {
            super::ParseLimit::Hosts.check(index + 1)?;
            let host = host.as_ref();
            let pattern = crate::x509::presented::PresentedDns::split_pattern(host);
            let name = ReferenceName::parse(pattern.unwrap_or(host))
                .map_err(|_| Error::Malformed(Fault::HostName))?;
            if seen.insert((pattern.is_some(), name.clone())) {
                result.push(if pattern.is_some() {
                    Self::dns(host)?
                } else {
                    name.into()
                });
            }
        }
        Ok(result)
    }
}

impl From<ReferenceName> for GeneralName {
    fn from(host: ReferenceName) -> Self {
        match host {
            ReferenceName::Dns(name) => Self::Dns(DnsPattern(name.into())),
            ReferenceName::Ip(address) => Self::Ip(address),
        }
    }
}

text_name!(DnsBase);
text_name!(EmailBase);
text_name!(UriBase);

pub(super) fn host_base(text: &str) -> bool {
    let host = text.strip_prefix('.').unwrap_or(text);
    host.is_ascii() && matches!(ReferenceName::parse(host), Ok(ReferenceName::Dns(_)))
}

impl DnsBase {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.is_empty() || host_base(text) {
            Ok(Self(text.into()))
        } else {
            Err(Error::Malformed(Fault::HostName))
        }
    }
}
impl EmailBase {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.contains('@') {
            Mailbox::parse(text)?;
        } else if !host_base(text) {
            return Err(Error::Malformed(Fault::HostName));
        }
        Ok(Self(text.into()))
    }
}
impl UriBase {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if !host_base(text) {
            return Err(Error::Malformed(Fault::HostName));
        }
        Ok(Self(text.into()))
    }
}
