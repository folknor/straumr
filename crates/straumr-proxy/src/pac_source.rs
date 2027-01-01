//! What a PAC script is before it is asked: where it comes from, what was checked of it, and
//! which engine runs it on this system. How an engine runs it is in `pac`.
use crate::error::{LookupError as Error, PacFailureCause};
use std::sync::Arc;

mod input;
#[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
pub(crate) use input::FilePath;
pub use input::{PacSource, ScriptLocation, ScriptText};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptKind {
    Text,
    Location,
    Detect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Backend {
    Missing,
    Portable,
    WinHttp,
    CfNetwork,
}
impl ScriptKind {
    pub fn backend(self) -> Backend {
        ENGINES.backend(self)
    }
}

/// Only text can enter the portable cache on Windows.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum PortableSource {
    Text(ScriptText),
    #[cfg(any(test, not(windows)))]
    Location(ScriptLocation),
    #[cfg(any(test, not(windows)))]
    Detect,
}
#[cfg(all(feature = "pac", any(test, not(target_os = "macos"))))]
impl PortableSource {
    pub(crate) fn discovery(&self) -> crate::error::PacDiscovery {
        match self {
            Self::Text(_) => crate::error::PacDiscovery::Inline,
            #[cfg(any(test, not(windows)))]
            Self::Location(_) => crate::error::PacDiscovery::Named,
            #[cfg(any(test, not(windows)))]
            Self::Detect => crate::error::PacDiscovery::Wpad(None),
        }
    }
    pub(crate) fn failure(&self, cause: PacFailureCause) -> Error {
        self.discovery().failure(cause)
    }
}

#[derive(Clone)]
pub(crate) enum WinSource {
    Location(ScriptLocation),
    Detect,
}
impl std::fmt::Debug for WinSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Location(url) => f.debug_tuple("Location").field(url).finish(),
            Self::Detect => f.write_str("Detect"),
        }
    }
}
impl WinSource {
    /// Whether what follows the script in the settings is tried after this error of WinHTTP.
    ///
    /// A search that found nothing has no script that traffic could go past, and that is the
    /// normal state of a machine that is set to detect its settings. A script that has an
    /// address is passed over only if its server could not be connected to: its name can be
    /// unknown because no name server answers, and a download fails for many reasons.
    #[cfg(any(windows, test))]
    pub(crate) fn passed_over(&self, code: u32) -> bool {
        /// `ERROR_WINHTTP_CANNOT_CONNECT` and `ERROR_WINHTTP_CONNECTION_ERROR`.
        const NOT_CONNECTED: [u32; 2] = [12029, 12030];
        NOT_CONNECTED.contains(&code)
            || matches!(self, Self::Detect) && code == crate::error::WINHTTP_FOUND_NO_SCRIPT
    }

    #[cfg(any(windows, test))]
    pub(crate) fn discovery(&self) -> crate::error::PacDiscovery {
        match self {
            Self::Location(_) => crate::error::PacDiscovery::Named,
            Self::Detect => crate::error::PacDiscovery::Wpad(None),
        }
    }
    #[cfg(any(windows, test))]
    pub(crate) fn native_failure(&self, why: crate::error::NativePacFailure) -> Error {
        self.discovery().failure(PacFailureCause::Native(why))
    }
}

/// A place to get a script from.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    Apple(ScriptLocation),
    Detect,
    Location(ScriptLocation),
    Text(ScriptText),
}

/// As [`PacSource`](crate::PacSource) has it: a location can hold a login.
impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Apple(_) => "Apple(..)",
            Self::Detect => "Detect",
            Self::Location(_) => "Location(..)",
            Self::Text(_) => "Text(..)",
        })
    }
}

impl Source {
    pub fn kind(&self) -> ScriptKind {
        match self {
            Self::Text(_) => ScriptKind::Text,
            Self::Location(_) => ScriptKind::Location,
            Self::Apple(_) => ScriptKind::Detect,
            Self::Detect => ScriptKind::Detect,
        }
    }

    pub(crate) fn failure(&self, cause: impl Into<Arc<PacFailureCause>>) -> Error {
        self.discovery().failure(cause)
    }

    pub(crate) fn discovery(&self) -> crate::error::PacDiscovery {
        match self {
            Self::Location(_) => crate::error::PacDiscovery::Named,
            Self::Text(_) => crate::error::PacDiscovery::Inline,
            Self::Apple(_) => crate::error::PacDiscovery::Wpad(None),
            Self::Detect => crate::error::PacDiscovery::Wpad(None),
        }
    }
}
impl crate::error::PacDiscovery {
    pub(crate) fn failure(self, cause: impl Into<Arc<PacFailureCause>>) -> Error {
        Error::PacLookup {
            discovery: self,
            cause: cause.into(),
        }
    }
}
impl Source {
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn native_failure(&self, why: crate::error::NativePacFailure) -> Error {
        self.failure(crate::error::PacFailureCause::Native(why))
    }
}

/// A row supplies both the type of the engine and the constructor for
/// its input. Binding a script and inspecting a live source use the same row.
pub(crate) struct Engines {
    text: Binding<ScriptText>,
    location: Binding<ScriptLocation>,
    detect: Binding<()>,
}
const ENGINES: Engines = Engines::new(
    cfg!(target_os = "macos"),
    cfg!(windows),
    cfg!(feature = "pac"),
);
impl Engines {
    pub(crate) const fn new(apple: bool, windows: bool, pac: bool) -> Self {
        if apple {
            return Self {
                text: Binding::CfNetwork,
                location: Binding::CfNetwork,
                detect: Binding::CfNetwork,
            };
        }
        let text = if pac {
            Binding::Portable(PortableSource::Text)
        } else {
            Binding::Missing
        };
        if windows {
            return Self {
                text,
                location: Binding::WinHttp(WinSource::Location),
                detect: Binding::WinHttp(|()| WinSource::Detect),
            };
        }
        #[cfg(any(test, not(windows)))]
        if pac {
            return Self {
                text,
                location: Binding::Portable(PortableSource::Location),
                detect: Binding::Portable(|()| PortableSource::Detect),
            };
        }
        Self {
            text,
            location: Binding::Missing,
            detect: Binding::Missing,
        }
    }
    pub(crate) fn backend(&self, kind: ScriptKind) -> Backend {
        match kind {
            ScriptKind::Text => self.text.backend(),
            ScriptKind::Location => self.location.backend(),
            ScriptKind::Detect => self.detect.backend(),
        }
    }
}

#[derive(Debug)]
pub(crate) enum Bound<W, P> {
    Missing,
    WinHttp(W),
    CfNetwork,
    Portable(P),
}
type Binding<T> = Bound<fn(T) -> WinSource, fn(T) -> PortableSource>;
pub(crate) type Dispatch = Bound<WinSource, PortableSource>;
impl<W, P> Bound<W, P> {
    fn backend(&self) -> Backend {
        match self {
            Self::Missing => Backend::Missing,
            Self::WinHttp(_) => Backend::WinHttp,
            Self::CfNetwork => Backend::CfNetwork,
            Self::Portable(_) => Backend::Portable,
        }
    }
}
impl<T> Binding<T> {
    fn bind(&self, input: T) -> Dispatch {
        match self {
            Self::Missing => Dispatch::Missing,
            Self::WinHttp(make) => Dispatch::WinHttp(make(input)),
            Self::CfNetwork => Dispatch::CfNetwork,
            Self::Portable(make) => Dispatch::Portable(make(input)),
        }
    }
}
/// A source with the engine that runs it, which only [`Self::bind`] puts together.
#[derive(Debug)]
pub(crate) struct BoundSource {
    source: Source,
    dispatch: Dispatch,
}
impl BoundSource {
    pub(crate) fn bind(source: Source) -> Self {
        let dispatch = match &source {
            Source::Text(text) => ENGINES.text.bind(text.clone()),
            Source::Location(url) => ENGINES.location.bind(url.clone()),
            Source::Apple(_) => Dispatch::CfNetwork,
            Source::Detect => ENGINES.detect.bind(()),
        };
        Self { source, dispatch }
    }
    pub(crate) fn backend(&self) -> Backend {
        self.dispatch.backend()
    }
    pub(crate) fn dispatch(&self) -> &Dispatch {
        &self.dispatch
    }
    pub(crate) fn source(&self) -> &Source {
        &self.source
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DiscoveryCause;

    #[test]
    fn windows_passes_over_an_empty_search_and_no_script_that_has_an_address() {
        let named = WinSource::Location("http://w.test/p".into());
        for (code, search, script) in [
            (12180, true, false),
            (12029, true, true),
            (12030, true, true),
            // Not downloaded, which a 404 is too, name not resolved, and timeout.
            (12167, false, false),
            (12007, false, false),
            (12002, false, false),
        ] {
            assert_eq!(WinSource::Detect.passed_over(code), search, "{code}");
            assert_eq!(named.passed_over(code), script, "{code}");
        }
        let empty = crate::PacUnreachable::WinHttp(crate::error::WINHTTP_FOUND_NO_SCRIPT);
        assert_eq!(empty.diagnostic(), DiscoveryCause::Empty);
    }

    #[test]
    fn configured_locations_use_the_original_spelling_on_every_backend() {
        for backend in [Backend::WinHttp, Backend::CfNetwork, Backend::Portable] {
            assert!(ScriptLocation::parse("https://w.test/p%20x", backend).is_some());
            for raw in [
                "http://u:p@w.test/x",
                "http://w.test/p\nac",
                " http://w.test/p",
                "http://w.test/p\0",
            ] {
                assert!(ScriptLocation::parse(raw, backend).is_none(), "{raw:?}");
            }
        }
    }
}
