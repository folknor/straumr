//! Fetching named and discovered scripts on platforms without native PAC.
use super::super::ENTRY_POINT;
use super::{Cause, Judged, Loaded, Runtime, ScriptFailure, limits, load_text, own_error, ran_out};
use crate::{
    Error, FileFailure, PacFetchFailure, PacUnreachable, TlsPolicy,
    aside::{aside, bounded::read_within},
    pac::wpad::{self, Candidate},
};
use std::{sync::Arc, time::Duration};
use straumr_time::Cutoff;

// File reads retain their permit even if the lookup gives up.
static FILE_READS: async_lock::Semaphore = async_lock::Semaphore::new(limits::fetch::READERS);

/// Somebody said that the script is there: the settings, the application or
/// the lease of this network.
pub(super) fn load_named(url: &str, budget: &Cutoff, runtime: &Runtime, tls: &TlsPolicy) -> Loaded {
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
pub(super) fn search(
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
                let loaded = match candidate {
                    Candidate::Lease(place) if !wpad::fetchable(place.url()) => {
                        Loaded::failed(Cause::Fetch(PacFetchFailure::Location))
                    }
                    Candidate::Lease(place) => load_named(place.url(), budget, runtime, tls),
                    Candidate::Guess(place) => load_guessed(place.url(), budget, runtime, tls),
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
                                PacFetchFailure::Status(code) => Why::Status(code.as_u16()),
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
fn load_guessed(url: &str, budget: &Cutoff, runtime: &Runtime, tls: &TlsPolicy) -> Loaded {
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
/// UTF-8, or else Latin-1.
fn decode(bytes: Vec<u8>) -> Result<String, PacFetchFailure> {
    match String::from_utf8(bytes) {
        Ok(text) => Ok(text.trim_start_matches('\u{feff}').into()),
        Err(e) => {
            let bytes = e.into_bytes();
            let expanded = bytes.len() + bytes.iter().filter(|b| !b.is_ascii()).count();
            if expanded > limits::DECODED_SCRIPT_BYTES {
                return Err(PacFetchFailure::TooLong);
            }
            Ok(bytes.into_iter().map(char::from).collect())
        }
    }
}
#[test]
fn the_script_limit_also_applies_after_latin1_conversion() {
    let half = limits::DECODED_SCRIPT_BYTES / 2;
    assert_eq!(
        decode(vec![0xff; half]).unwrap().len(),
        limits::DECODED_SCRIPT_BYTES
    );
    assert!(matches!(
        decode(vec![0xff; half + 1]),
        Err(PacFetchFailure::TooLong)
    ));
}
struct Document {
    bytes: Vec<u8>,
    /// Whether the server says that it is a PAC script.
    declared: bool,
}
enum FetchFailure {
    /// There was no way to a server, or it hung up without a word.
    Unreachable(straumr_http::Error),
    Failed(PacFetchFailure),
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

/// The connector of a fetch, without its `check`. A policy that cannot be used would keep a
/// script from being fetched over plain HTTP, which needs none. Over TLS it fails before the dial.
struct Unchecked(crate::http::HttpConnector);
impl straumr_http::Connector for Unchecked {
    fn route<'a>(
        &'a self,
        origin: &'a straumr_http::OriginHost,
        deadline: &'a straumr_time::Cutoff,
    ) -> Option<straumr_http::Routing<'a>> {
        self.0.route(origin, deadline)
    }
    fn connect(&self, target: straumr_http::Target) -> straumr_http::Connect<'_> {
        self.0.connect(target)
    }
}

/// Only what is known to be no way to a script is `Unreachable`, since that
/// lets everyone who shares the cached result go past the script. The time is
/// not looked at again: a late wakeup could turn a server that refused into one
/// that was slow.
///
/// A server that ended the connection without a word is no way to a script. `hung_up` is what the
/// client knows of that, which no kind of error tells: half a head is an answer, and so is what a
/// server says before it is asked.
///
/// The error goes to the application, which is not told of any host.
fn judge(error: straumr_http::Error, hung_up: bool) -> FetchFailure {
    use straumr_http::ErrorKind;
    let ended = matches!(
        error.kind(),
        ErrorKind::Truncated | ErrorKind::Transport | ErrorKind::ConnectionClosed
    );
    // A server that answered said where to go on.
    let unreachable = !ran_out(&error)
        && !error.redirected()
        && (ended && hung_up || own_error(&error).is_some_and(Error::unreachable));
    let error = error.without_origin();
    if unreachable {
        FetchFailure::Unreachable(error)
    } else {
        FetchFailure::Failed(PacFetchFailure::Http(error))
    }
}

/// Nothing interrupts the read of a file whose server is gone, or of a pipe that
/// nobody writes to, so it runs on a thread that may be left behind.
fn read_file(path: std::path::PathBuf, budget: &Cutoff) -> Result<Vec<u8>, FileFailure> {
    let end = budget.clone();
    let mut bytes = aside(budget, &FILE_READS, move |_slot| {
        let file = std::fs::File::open(path).map_err(FileFailure::Open)?;
        Ok::<_, FileFailure>(read_within(file, limits::SCRIPT_BYTES, &end)?)
    })??;
    Ok(std::mem::take(&mut *bytes))
}

/// Fetch directly, without proxy credentials. `tls` is for every server on the way.
///
/// The application cannot fetch in place of this. Whether a script is out of reach, absent or
/// broken decides if traffic may go past it, and that is judged here from what the connections
/// did. A script that it has got itself it can give as text.
fn fetch(
    location: &str,
    budget: &Cutoff,
    tls: &TlsPolicy,
    runtime: &Runtime,
) -> Result<Document, FetchFailure> {
    use FetchFailure::Failed;
    use straumr_http::{
        BlockingClient, Config, DecodedBytes, ErrorKind, LimitKind, NonZeroDuration,
        ProtocolPolicy, Redirect, Replay, Request, SchemePolicy, http::header,
    };
    if budget.expired() {
        return Err(Failed(PacFetchFailure::Deadline));
    }
    let url = crate::pac::location(location, crate::pac::Backend::Portable)
        .ok_or(Failed(PacFetchFailure::Location))?;
    if url.scheme() == "file" {
        let path = url
            .to_file_path()
            .map_err(|()| Failed(PacFetchFailure::Location))?;
        let bytes = read_file(path, budget).map_err(|why| Failed(PacFetchFailure::File(why)))?;
        return Ok(Document {
            bytes,
            declared: false,
        });
    }
    let connector = crate::ProxyConnector::new(crate::Resolver::direct())
        .with_timeout(Duration::MAX)
        .with_origin_tls(tls.clone());
    let mut usual = Config::default();
    usual.dial.resolver = runtime.tuning.inputs.fetch.clone();
    // Give send_within the original cutoff and the client the same clock Arc.
    // Restarting the time left would add any delay before the request starts.
    //
    // Every field is named, so that a new one, such as another time limit, does not
    // compile until somebody has decided about it here.
    let client = BlockingClient::for_pac_script(Config {
        connector: Arc::new(Unchecked(crate::http::HttpConnector::new(connector))),
        clock: Some(Arc::clone(budget.clock())),
        // The budget is the only limit, also when it is long or off.
        connect_timeout: NonZeroDuration::MAX,
        head_timeout: Duration::MAX,
        idle_timeout: Duration::MAX,
        total_timeout: Duration::MAX,
        ping_interval: NonZeroDuration::MAX,
        ping_timeout: NonZeroDuration::MAX,
        // These two end no request that could go on: one lets a body begin, and the other
        // finds out that the host of the server is gone.
        continue_timeout: usual.continue_timeout,
        dial: usual.dial,
        redirects: Redirect::Follow(std::num::NonZeroUsize::new(limits::fetch::REDIRECTS).unwrap()),
        decoded_limit: DecodedBytes(limits::SCRIPT_BYTES as u64),
        idle_pool: None,
        protocol: ProtocolPolicy::Http1,
        replay: Replay::Never,
        scheme_policy: SchemePolicy::Any,
        decode: true,
        // HTTP asks for none, and whoever answers a search learns nothing from it.
        user_agent: None,
        addresses: usual.addresses,
        limits: usual.limits,
        max_connections_per_host: usual.max_connections_per_host,
        wire_limit: usual.wire_limit,
    })
    .map_err(|error| judge(error, false))?;
    let request = Request::get(location).map_err(|_| Failed(PacFetchFailure::Location))?;
    let response = client.send_within(request, budget).map_err(|error| {
        let hung_up = error.connection_ended_without_input();
        judge(error, hung_up)
    })?;
    // It says where to go on, and the client does not go there.
    let status = response.status;
    if let Some(refusal) = response.redirect_refused {
        return Err(Failed(PacFetchFailure::Redirect { status, refusal }));
    }
    if status != straumr_http::StatusCode::OK {
        return Err(Failed(PacFetchFailure::Status(status)));
    }
    // What the client decoded it does not list any more.
    let coded = response
        .headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .flat_map(|value| value.as_bytes().split(|b| *b == b','))
        .map(<[u8]>::trim_ascii)
        .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity"));
    if coded {
        return Err(Failed(PacFetchFailure::ContentCoding));
    }
    let declared = response
        .headers
        .get_all(header::CONTENT_TYPE)
        .iter()
        .filter_map(|value| value.as_bytes().split(|b| *b == b';').next())
        .any(|kind| {
            kind.trim_ascii()
                .eq_ignore_ascii_case(b"application/x-ns-proxy-autoconfig")
        });
    // Whatever happens now, there is a server and it has answered.
    let bytes = response.bytes().map_err(|error| {
        Failed(match error.kind() {
            ErrorKind::Limit(LimitKind::DecodedBody) => PacFetchFailure::TooLong,
            _ => PacFetchFailure::Http(error.without_origin()),
        })
    })?;
    Ok(Document { bytes, declared })
}

#[cfg(test)]
mod tests {
    use super::super::{Says, tests::verdict};
    use super::*;

    /// A connection that ends without an answer is no way to a server only if
    /// that is all there was to it.
    #[test]
    fn only_a_bare_failure_without_an_answer_is_unreachable() {
        use std::io::ErrorKind::*;
        use straumr_http::{Error as Http, ErrorKind, socket::DialError};
        const FAILED: &str = "failed";
        let verdict = |failure: FetchFailure| match &failure.into() {
            Loaded::Unreachable(why) => {
                assert!(matches!(why, PacUnreachable::Http(_)));
                "unreachable".into()
            }
            Loaded::Failed(why) if why.says() == Says::Time => "late".into(),
            Loaded::Failed(why) => {
                assert!(why.http().is_some());
                FAILED.into()
            }
            loaded => verdict(loaded),
        };
        // What a request makes of an end that was already on its way or still waiting.
        for kind in [
            ErrorKind::ConnectionClosed,
            ErrorKind::Truncated,
            ErrorKind::Transport,
        ] {
            assert_eq!(verdict(judge(Http::new(kind), true)), "unreachable");
            assert_eq!(verdict(judge(Http::new(kind), false)), FAILED);
        }
        assert_eq!(verdict(judge(Http::new(ErrorKind::Protocol), true)), FAILED);
        let late = Http::new(ErrorKind::TotalTimeout);
        assert_eq!(verdict(judge(late, true)), "late");

        let dial = |source| {
            let error = Error::Dial {
                target: crate::DialTarget::Origin,
                step: crate::DialStep::Connect,
                source,
            };
            // What an earlier route met does not count.
            let earlier = vec![crate::FailedRoute {
                route: crate::RouteTaken::Direct,
                error: Error::Closed,
            }];
            let error = crate::ConnectError::new(error, None, Arc::new(earlier));
            Http::with_source(ErrorKind::Connect, error)
        };
        for (error, expected) in [
            (
                dial(DialError::Unreachable(ConnectionRefused.into())),
                "unreachable",
            ),
            (
                dial(DialError::NoRoute(AddrNotAvailable.into())),
                "unreachable",
            ),
            // By the system, in a lookup with more time than that has patience.
            (dial(DialError::Silent(TimedOut.into())), "late"),
            // Also a local port that was taken, which says nothing about the
            // server.
            (dial(DialError::Local(AddrInUse.into())), FAILED),
            (Http::new(ErrorKind::TotalTimeout), "late"),
        ] {
            let shown = format!("{error:?}");
            assert_eq!(verdict(judge(error, false)), expected, "{shown}");
        }
    }
}
