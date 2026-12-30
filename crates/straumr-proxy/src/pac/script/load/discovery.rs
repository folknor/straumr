//! WPAD candidate ordering and interpretation of named and guessed documents.
use super::super::{
    ENTRY_POINT,
    document::{FetchFailure, decode, fetch},
};
use super::{Cause, Judged, Loaded, Runtime, ScriptFailure, load_text};
use crate::{PacFetchFailure, PacUnreachable, TlsPolicy, pac::wpad};
use std::sync::Arc;
use straumr_time::Cutoff;
/// Somebody said that the script is there: the settings, the application or
/// the lease of this network.
pub(super) fn load_named(
    url: &crate::ScriptLocation,
    budget: &Cutoff,
    runtime: &Runtime,
    tls: &TlsPolicy,
) -> Loaded {
    match fetch(url, budget, tls, runtime) {
        Ok(document) => match decode(document.bytes) {
            Ok(text) => load_text(&text, budget, runtime),
            Err(why) => Loaded::failed(Cause::Fetch(why)),
        },
        Err(failure) => failure.into(),
    }
}
/// The first candidate that is not known to be absent decides, as script or as
/// error. A nearer one that could not be judged may have the script that this
/// machine is meant to use, and one behind it may say `DIRECT` instead.
///
/// So a guessed host that swallows what it is sent fails the lookup. It looks
/// the same whether it is the script's server behind a broken path or an
/// address of the office asked for from home.
pub(in crate::pac::script) fn search(
    candidates: impl IntoIterator<Item = wpad::Found>,
    budget: &Cutoff,
    runtime: &Runtime,
    tls: &TlsPolicy,
) -> Judged {
    use straumr_diagnostics::{DiscoveryAction, DiscoveryCause as Why, DiscoveryStage as Stage};
    let mut generation = crate::pac::Generation::default();
    for found in candidates {
        let (candidate, loaded) = match found {
            Err(why) => (None, Loaded::failed(Cause::Discovery(why))),
            Ok(candidate) => {
                let at = candidate.at();
                let loaded = match candidate.url() {
                    None => Loaded::failed(Cause::Fetch(PacFetchFailure::Location)),
                    Some(url) => match at {
                        crate::WpadCandidate::Lease { .. } => load_named(url, budget, runtime, tls),
                        crate::WpadCandidate::Guess { .. } => {
                            load_guessed(url, budget, runtime, tls)
                        }
                    },
                };
                (Some(at), loaded)
            }
        };
        let at = candidate.map(|at| match at {
            crate::WpadCandidate::Lease { index } => (Stage::LeaseFetch, index),
            crate::WpadCandidate::Guess { index } => (Stage::GuessFetch, index),
        });
        match &loaded {
            Loaded::Absent => continue,
            Loaded::Unreachable(_) => {
                generation.missed = at;
                continue;
            }
            Loaded::Script(_) => {}
            Loaded::Failed(error) => {
                let (stage, why) = match error.as_ref() {
                    Cause::Discovery(input) => (
                        match input {
                            crate::WpadFailure::Hostname(_) => Stage::Hostname,
                            crate::WpadFailure::Domain { .. } => Stage::Domain,
                            crate::WpadFailure::Lease(_) => Stage::LeaseRead,
                        },
                        Why::Input,
                    ),
                    other => (
                        at.map_or(Stage::Automatic, |a| a.0),
                        match other {
                            Cause::Fetch(fetch) => match fetch {
                                PacFetchFailure::Location => Why::Location,
                                PacFetchFailure::Deadline => Why::Deadline,
                                PacFetchFailure::File(_) => Why::File,
                                PacFetchFailure::Status(code) => {
                                    Why::Status(straumr_diagnostics::HttpStatusCode(code.as_u16()))
                                }
                                PacFetchFailure::Redirect { .. } => Why::Redirect,
                                PacFetchFailure::ContentCoding | PacFetchFailure::TooLong => {
                                    Why::Content
                                }
                                PacFetchFailure::Http(_) => Why::Http,
                            },
                            Cause::Native(_) => Why::Native,
                            Cause::Evaluate(_) => Why::Evaluation,
                            Cause::Unreachable(_) => Why::Unreachable,
                            Cause::Discovery(_) => unreachable!(),
                        },
                    ),
                };
                generation.tell(None, stage, at.map(|a| a.1), why, DiscoveryAction::Fail);
            }
        }
        return Judged {
            generation,
            retention: super::Retention::Keep,
            discovery: crate::PacDiscovery::Wpad(candidate),
            loaded,
        };
    }
    // Every candidate is judged, so the time does not matter any more.
    Judged {
        generation,
        retention: super::Retention::Keep,
        discovery: crate::PacDiscovery::Wpad(None),
        loaded: Loaded::Absent,
    }
}
/// Nobody said that there is a script at this address, so its host can have
/// nothing to do with one. `Absent` if it says so, or gives something
/// else, also at the end of a redirect: a host that takes every name sends
/// everybody to its front page.
fn load_guessed(
    url: &crate::ScriptLocation,
    budget: &Cutoff,
    runtime: &Runtime,
    tls: &TlsPolicy,
) -> Loaded {
    use straumr_http::StatusCode;
    let document = match fetch(url, budget, tls, runtime) {
        Ok(document) => document,
        // Every other status says no, not now or not to you, and not that
        // there is nothing.
        Err(FetchFailure::Failed(PacFetchFailure::Status(status)))
            if [
                StatusCode::NOT_FOUND,
                StatusCode::GONE,
                StatusCode::MISDIRECTED_REQUEST,
            ]
            .contains(&status) =>
        {
            return Loaded::Absent;
        }
        Err(failure) => return failure.into(),
    };
    let text = match decode(document.bytes) {
        Ok(text) => text,
        Err(why) => return Loaded::failed(Cause::Fetch(why)),
    };
    match load_text(&text, budget, runtime) {
        // `OK` runs and throws, and a typo makes a script no JavaScript, so
        // neither says which one is a script. The name of its function does.
        // What is missed is a broken script that nowhere spells that name.
        Loaded::Failed(why)
            if matches!(*why, Cause::Evaluate(ScriptFailure::DoesNotLoad { .. }))
                && !document.declared
                && !text.contains(ENTRY_POINT) =>
        {
            Loaded::Absent
        }
        loaded => loaded,
    }
}
impl From<FetchFailure> for Loaded {
    fn from(failure: FetchFailure) -> Self {
        match failure {
            FetchFailure::Unreachable(error) => {
                Self::Unreachable(PacUnreachable::Http(Arc::new(error)))
            }
            FetchFailure::Failed(why) => Self::failed(Cause::Fetch(why)),
        }
    }
}
