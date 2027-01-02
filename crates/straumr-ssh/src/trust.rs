//! Application supplied trust. Resolution selects candidate keys only.
//! Proof of possession belongs to the exchange, never to this store.
use crate::{
    limits,
    settings::{Scheme, Server},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use straumr_base::base64;

mod key;
mod scope;
pub use key::PublicKey;
pub use scope::Scope;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustError {
    Name,
    Limit,
    Marker,
    Fields,
    Encoding,
    Key,
    Empty,
    Unknown,
    Unsupported,
    Revoked,
    Mismatch,
}
#[derive(Debug, PartialEq, Eq)]
pub struct ImportError {
    pub line: usize,
    pub reason: TrustError,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Direct(usize),
    File { import: usize, line: usize },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Pin,
    Revocation,
    Authority,
    Certificate,
    Unsupported,
}
#[derive(Debug)]
pub struct Record {
    pub source: Source,
    pub disposition: Disposition,
    pub kind: String,
}

struct Entry {
    scope: Scope,
    key: Option<Arc<PublicKey>>,
    record: Record,
}
#[derive(Default)]
pub struct HostStore {
    entries: Vec<Entry>,
    imports: usize,
    bytes: usize,
    lines: usize,
    patterns: usize,
}
#[derive(Clone)]
pub struct HostTrust(Arc<HostStore>);

fn decode64(s: &[u8]) -> Result<Vec<u8>, TrustError> {
    let mut bytes = Vec::new();
    base64::decode(s.iter().copied(), |b| bytes.push(b)).map_err(|_| TrustError::Encoding)?;
    Ok(bytes)
}

impl HostStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.entries.iter().map(|e| &e.record)
    }
    pub fn pin(&mut self, scope: Scope, key: PublicKey) -> Result<(), TrustError> {
        self.direct(scope, key, Disposition::Pin)
    }
    pub fn revoke(&mut self, scope: Scope, key: PublicKey) -> Result<(), TrustError> {
        self.direct(scope, key, Disposition::Revocation)
    }
    fn direct(
        &mut self,
        scope: Scope,
        key: PublicKey,
        disposition: Disposition,
    ) -> Result<(), TrustError> {
        let kind = key.name().to_owned();
        self.entries.try_reserve(1).map_err(|_| TrustError::Limit)?;
        let record = Record {
            source: Source::Direct(self.entries.len() + 1),
            disposition,
            kind,
        };
        self.entries.push(Entry {
            scope,
            key: Some(Arc::new(key)),
            record,
        });
        Ok(())
    }
    /// Consumes even on error. A rejected file may have revoked an earlier pin.
    pub fn import_known_hosts(mut self, text: &[u8]) -> Result<Self, ImportError> {
        self.imports = self.imports.checked_add(1).ok_or(ImportError {
            line: 1,
            reason: TrustError::Limit,
        })?;
        for (index, raw) in text.split_inclusive(|&b| b == b'\n').enumerate() {
            let line = index + 1;
            self.bytes += raw.len();
            self.lines += 1;
            if self.bytes > limits::HOST_FILE
                || self.lines > limits::HOST_LINES
                || raw.len() > limits::HOST_LINE
            {
                return Err(ImportError {
                    line,
                    reason: TrustError::Limit,
                });
            }
            let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
            self.line(raw.strip_suffix(b"\r").unwrap_or(raw), line)
                .map_err(|reason| ImportError { line, reason })?;
        }
        Ok(self)
    }
    fn line(&mut self, raw: &[u8], line: usize) -> Result<(), TrustError> {
        if raw.contains(&0) || raw.contains(&b'\r') {
            return Err(TrustError::Fields);
        }
        let mut parts = raw
            .split(|b| matches!(b, b' ' | b'\t'))
            .filter(|s| !s.is_empty());
        let Some(first) = parts.next() else {
            return Ok(());
        };
        if first.starts_with(b"#") {
            return Ok(());
        }
        let mut field = || parts.next().ok_or(TrustError::Fields);
        let (marker, hosts) = match first {
            b"@revoked" => (Disposition::Revocation, field()?),
            b"@cert-authority" => (Disposition::Authority, field()?),
            [b'@', ..] => return Err(TrustError::Marker),
            s => (Disposition::Pin, s),
        };
        let mut remaining = limits::HOST_PATTERNS - self.patterns;
        let scope = Scope::parse(hosts, &mut remaining)?;
        self.patterns = limits::HOST_PATTERNS - remaining;
        let name = field()?;
        let blob = decode64(field()?)?;
        let purpose = match marker {
            Disposition::Pin | Disposition::Authority => key::Purpose::AllowOpaque,
            _ => key::Purpose::Strict,
        };
        let parsed = key::parse(&blob, purpose).map_err(|_| TrustError::Key)?;
        if name != parsed.name.as_bytes() {
            return Err(TrustError::Key);
        }
        let disposition = match marker {
            Disposition::Pin if parsed.certificate => Disposition::Certificate,
            Disposition::Pin if parsed.key.is_none() => Disposition::Unsupported,
            other => other,
        };
        let record = Record {
            source: Source::File {
                import: self.imports,
                line,
            },
            kind: parsed.name.into(),
            disposition,
        };
        self.entries.push(Entry {
            scope,
            key: parsed.key.map(Arc::new),
            record,
        });
        Ok(())
    }
    pub fn freeze(self) -> Result<HostTrust, TrustError> {
        if self
            .entries
            .iter()
            .all(|e| e.record.disposition == Disposition::Revocation)
        {
            return Err(TrustError::Empty);
        }
        Ok(HostTrust(Arc::new(self)))
    }
}

/// Owned snapshot of the matching public keys. The connection keeps only
/// these entries, including revocations, across key renewals.
pub struct Candidates {
    pins: BTreeMap<Arc<PublicKey>, Source>,
    revoked: BTreeSet<Arc<PublicKey>>,
}
impl HostTrust {
    pub fn resolve(&self, server: &Server) -> Result<Candidates, TrustError> {
        let name = scope::endpoint(server)?;
        let mut revoked = BTreeSet::new();
        let mut pins = BTreeMap::new();
        let mut known = false;
        for entry in &self.0.entries {
            if !entry.scope.matches(&name) {
                continue;
            }
            known = true;
            match (entry.record.disposition, entry.key.as_ref()) {
                (Disposition::Pin, Some(key)) => {
                    pins.entry(Arc::clone(key)).or_insert(entry.record.source);
                }
                // A known kind we never grant can stay metadata alone. Every
                // grantable kind must yield the same identity here as for a pin.
                (Disposition::Revocation, Some(key)) => {
                    revoked.insert(Arc::clone(key));
                }
                _ => {}
            }
        }
        pins.retain(|k, _| !revoked.contains(k));
        if pins.is_empty() {
            return Err(if !revoked.is_empty() {
                TrustError::Revoked
            } else if known {
                TrustError::Unsupported
            } else {
                TrustError::Unknown
            });
        }
        Ok(Candidates { pins, revoked })
    }
}
impl Candidates {
    pub fn schemes(&self) -> impl Iterator<Item = Scheme> + '_ {
        [Scheme::P384, Scheme::RsaSha512, Scheme::RsaSha256]
            .into_iter()
            .filter(|&s| self.pins.keys().any(|k| k.supports(s)))
    }
    /// Pin provenance alone never proves that the peer possesses the private key.
    pub fn source(&self, scheme: Scheme, key: &PublicKey) -> Result<Source, TrustError> {
        if self.revoked.contains(key) {
            return Err(TrustError::Revoked);
        }
        if !key.supports(scheme) {
            return Err(TrustError::Mismatch);
        }
        self.pins.get(key).copied().ok_or(TrustError::Mismatch)
    }
}

#[cfg(test)]
mod tests;
