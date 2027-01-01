use super::*;
/// Where an invariant was found broken.
struct InvariantSite(&'static std::panic::Location<'static>);

fn source_name(path: &'static str) -> &'static str {
    path.rsplit(['/', '\\']).next().unwrap_or_default()
}

impl fmt::Debug for InvariantSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl InvariantSite {
    fn report(&self) {
        straumr_diagnostics::report!(crate::telemetry::Event::HttpInvariant {
            file: source_name(self.0.file()),
            line: self.0.line(),
        });
    }
}

impl fmt::Display for InvariantSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invariant failed at {}:{}:{}",
            source_name(self.0.file()),
            self.0.line(),
            self.0.column()
        )
    }
}

impl StdError for InvariantSite
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvariantSite {}

impl Error {
    /// What broke in this crate, without a caller or a peer at fault. The place is
    /// that of the call, so make it in a closure and do not pass the function.
    #[track_caller]
    pub(crate) fn invariant() -> Self {
        let site = InvariantSite(std::panic::Location::caller());
        site.report();
        Self::caused(Reason::Local(LocalKind::Invariant), Arc::new(site))
    }

    /// As [`Self::invariant`], for a refusal by the protocol engine that nothing
    /// outside this crate can bring about. The refusal is the source.
    #[track_caller]
    pub(crate) fn invariant_from(refusal: impl StdError + Send + Sync + 'static) -> Self {
        InvariantSite(std::panic::Location::caller()).report();
        Self::foreign(Reason::Local(LocalKind::Invariant), refusal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invariant_site_omits_build_directories() {
        for path in [
            "src/file.rs",
            "/home/person/src/file.rs",
            r"C:\person\src\file.rs",
            "file.rs",
        ] {
            assert_eq!(source_name(path), "file.rs");
        }
    }
}
