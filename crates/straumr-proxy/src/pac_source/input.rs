//! Decode each script when the setting is made. Only checked values can reach an engine.
use super::{Backend, ScriptKind};
use crate::secret::SecretText;
use std::{ops::Deref, sync::Arc};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ScriptLocation(Arc<Location>);
#[derive(Debug, PartialEq, Eq, Hash)]
struct Location {
    spelling: SecretText,
    destination: Destination,
}
#[derive(Debug, PartialEq, Eq, Hash)]
enum Destination {
    Web,
    NativeFile,
    File(Arc<FilePath>),
}
#[derive(PartialEq, Eq, Hash)]
pub(crate) struct FilePath(std::path::PathBuf);
#[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
impl FilePath {
    pub(crate) fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl std::fmt::Debug for FilePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FilePath(..)")
    }
}
impl Drop for FilePath {
    fn drop(&mut self) {
        let bytes = std::mem::take(&mut self.0)
            .into_os_string()
            .into_encoded_bytes();
        drop(straumr_base::wipe::Zeroizing::new(bytes));
    }
}
impl Deref for ScriptLocation {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0.spelling
    }
}
impl ScriptLocation {
    pub(crate) fn web(&self) -> bool {
        matches!(self.0.destination, Destination::Web)
    }
    #[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
    pub(crate) fn file(&self) -> Option<Arc<FilePath>> {
        match &self.0.destination {
            Destination::File(path) => Some(Arc::clone(path)),
            Destination::NativeFile | Destination::Web => None,
        }
    }
    // A lease never names a local file. Require an actual authority, even where
    // the URL parser would repair missing or extra slashes.
    #[cfg(any(test, target_os = "macos", all(feature = "pac", not(windows))))]
    pub(crate) fn discovered(raw: &str) -> Option<Self> {
        Self::parse(raw, ScriptKind::Detect.backend()).filter(Self::web)
    }
    pub(super) fn parse(raw: &str, backend: Backend) -> Option<Self> {
        if raw.contains(|c: char| c.is_whitespace() || c.is_control()) {
            return None;
        }
        let native = matches!(backend, Backend::WinHttp | Backend::CfNetwork);
        let (scheme, rest) = raw.split_once(':')?;
        let destination = if scheme.eq_ignore_ascii_case("file") {
            let url = url::Url::parse(raw).ok()?;
            let path = url.to_file_path();
            drop(SecretText::from(String::from(url)));
            match path {
                Ok(path) => Destination::File(Arc::new(FilePath(path))),
                Err(()) if native => Destination::NativeFile,
                Err(()) => return None,
            }
        } else {
            // The path, query and fragment can contain tokens. Keep them out
            // of temporary authority buffers.
            let place = rest.strip_prefix("//")?;
            let host = place.split(['/', '?', '#', '\\']).next()?;
            if host.is_empty() || host.contains('@') {
                return None;
            }
            let url = url::Url::parse(&raw[..scheme.len() + 3 + host.len()]).ok()?;
            if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
                return None;
            }
            let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
            straumr_http_core::grammar::WebAuthority::parse(authority)?;
            let suffix = place[host.len()..].split('#').next()?;
            if !straumr_http_core::grammar::is_target_chars(suffix.as_bytes()) {
                // Some characters are encoded during URL parsing. Validate what
                // HTTP will actually send, including percent escapes.
                let parsed = url::Url::parse(raw).ok()?;
                let target = &parsed[url::Position::BeforePath..url::Position::AfterQuery];
                let valid = straumr_http_core::OriginForm::parse(target).is_some();
                drop(SecretText::from(String::from(parsed)));
                if !valid {
                    return None;
                }
            }
            Destination::Web
        };
        Some(Self(Arc::new(Location {
            spelling: raw.into(),
            destination,
        })))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ScriptText(Arc<SecretText>);
impl Deref for ScriptText {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}
impl ScriptText {
    pub(crate) fn checked(text: &str, backend: Backend) -> Option<Self> {
        #[cfg(feature = "pac")]
        if backend == Backend::Portable && text.len() > crate::tuning::pac::SCRIPT_BYTES {
            return None;
        }
        #[cfg(not(feature = "pac"))]
        let _ = backend;
        Some(Self(Arc::new(text.into())))
    }
}

/// A named script or a refusal that occupies its place after automatic discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PacSource {
    Location(ScriptLocation),
    Text(ScriptText),
    Unreadable,
    InvalidLocation,
    TooLong,
}
impl PacSource {
    pub fn url(raw: &str) -> Self {
        ScriptLocation::parse(raw, ScriptKind::Location.backend())
            .map_or(Self::InvalidLocation, Self::Location)
    }
    pub fn inline(raw: &str) -> Self {
        ScriptText::checked(raw, ScriptKind::Text.backend()).map_or(Self::TooLong, Self::Text)
    }
    #[cfg(any(test, unix, windows))]
    pub(crate) fn location(raw: &str) -> Option<Self> {
        (!raw.trim().is_empty()).then(|| Self::url(raw))
    }
}

#[cfg(test)]
impl From<&str> for ScriptLocation {
    fn from(raw: &str) -> Self {
        Self::parse(raw, ScriptKind::Location.backend()).unwrap()
    }
}
#[cfg(test)]
impl From<&str> for ScriptText {
    fn from(raw: &str) -> Self {
        Self::checked(raw, ScriptKind::Text.backend()).unwrap()
    }
}
