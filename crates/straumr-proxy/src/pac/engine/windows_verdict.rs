//! Interpret a WinHTTP result without calling the platform.
use crate::error::LookupResult as Result;
use crate::pac::Pac;
use crate::pac_source::WinSource as Source;

pub(super) fn failed(source: &Source, code: u32) -> Result<Pac> {
    if source.passed_over(code) {
        Ok(Pac::Unreachable(
            crate::error::PacUnreachable::WinHttp(code),
            Default::default(),
        ))
    } else {
        Err(source.native_failure(crate::error::NativePacFailure::WinHttp(code)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LookupError, NativePacFailure, PacFailureCause, PacUnreachable};
    #[test]
    fn only_an_empty_search_or_an_unreachable_server_allows_fallback() {
        for (code, search, script) in [
            (12180, true, false),
            (12029, true, true),
            (12030, true, true),
            (12167, false, false),
            (12007, false, false),
            (12002, false, false),
        ] {
            for (source, allowed) in [
                (Source::Detect, search),
                (Source::Location("http://w.test/p".into()), script),
            ] {
                let result = failed(&source, code);
                if allowed {
                    assert!(
                        matches!(result,Ok(Pac::Unreachable(PacUnreachable::WinHttp(c),_)) if c==code)
                    );
                } else {
                    assert!(
                        matches!(result,Err(LookupError::PacLookup{cause,..}) if matches!(*cause,PacFailureCause::Native(NativePacFailure::WinHttp(c)) if c==code))
                    );
                }
            }
        }
    }
}
