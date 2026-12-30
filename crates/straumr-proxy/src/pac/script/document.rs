//! Direct document transport for PAC. No resolver or proxy connector is constructed.
use super::{Runtime, limits};
use crate::error::{dial, ran_out};
use crate::{
    FileFailure, PacFetchFailure, TlsPolicy,
    work::aside::{aside, bounded::read_within},
};
use std::{sync::Arc, time::Duration};
use straumr_time::Cutoff;
// File reads retain their permit even if the lookup gives up.
static FILE_READS: async_lock::Semaphore = async_lock::Semaphore::new(limits::fetch::READERS);

/// UTF-8, or else Latin-1.
pub(super) fn decode(bytes: Vec<u8>) -> Result<String, PacFetchFailure> {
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
pub(super) struct Document {
    pub(super) bytes: Vec<u8>,
    /// Whether the server says that it is a PAC script.
    pub(super) declared: bool,
}
pub(super) enum FetchFailure {
    /// There was no way to a server, or it hung up without a word.
    Unreachable(straumr_http::Error),
    Failed(PacFetchFailure),
}
/// The direct driver prepares TLS before dialing each secure hop. Defer
/// policy checks until then so a plain file or HTTP URL needs no trust roots.
struct DocumentConnector(straumr_http::Direct);
impl straumr_http::Connector for DocumentConnector {
    fn connect(&self, target: straumr_http::Target) -> straumr_http::Connect<'_> {
        self.0.connect(target)
    }
}

enum ResponseFailure {
    Silent(straumr_http::Error),
    Other(straumr_http::Error),
}
impl From<straumr_http::Error> for ResponseFailure {
    fn from(error: straumr_http::Error) -> Self {
        if error.connection_ended_without_input() {
            Self::Silent(error)
        } else {
            Self::Other(error)
        }
    }
}

/// Only what is known to be no way to a script is `Unreachable`, since that
/// lets everyone who shares the cached result go past the script. The time is
/// not looked at again: a late wakeup could turn a server that refused into one
/// that was slow.
///
/// A server that ended the connection without a word is no way to a script. Silence is what the
/// client knows of that, which no kind of error tells: half a head is an answer, and so is what a
/// server says before it is asked.
///
/// The error goes to the application, which is not told of any host.
fn judge(error: impl Into<ResponseFailure>) -> FetchFailure {
    use straumr_http::ErrorKind;
    let failure = error.into();
    let silent = matches!(&failure, ResponseFailure::Silent(error)
        if matches!(error.kind(), ErrorKind::Truncated | ErrorKind::Transport | ErrorKind::ConnectionClosed));
    let (ResponseFailure::Silent(error) | ResponseFailure::Other(error)) = failure;
    // A server that answered said where to go on.
    let unreachable = !ran_out(&error)
        && !error.redirected()
        && (silent
            || matches!(
                dial(&error),
                Some(
                    straumr_http::socket::DialError::Unreachable(_)
                        | straumr_http::socket::DialError::NoRoute(_)
                )
            ));
    let error = error.without_origin();
    if unreachable {
        FetchFailure::Unreachable(error)
    } else {
        FetchFailure::Failed(PacFetchFailure::Http(error))
    }
}

/// Nothing interrupts the read of a file whose server is gone, or of a pipe that
/// nobody writes to, so it runs on a thread that may be left behind.
fn read_file(
    path: Arc<crate::pac::input::FilePath>,
    budget: &Cutoff,
) -> Result<Vec<u8>, FileFailure> {
    let end = budget.clone();
    let mut bytes = aside(budget, &FILE_READS, move |_slot| {
        let file = std::fs::File::open(&path.0).map_err(FileFailure::Open)?;
        Ok::<_, FileFailure>(read_within(file, limits::SCRIPT_BYTES, &end)?)
    })??;
    Ok(std::mem::take(&mut *bytes))
}

/// Fetch directly, without proxy credentials. `tls` is for every server on the way.
///
/// The application cannot fetch in place of this. Whether a script is out of reach, absent or
/// broken decides if traffic may go past it, and that is judged here from what the connections
/// did. A script that it has got itself it can give as text.
pub(super) fn fetch(
    location: &crate::ScriptLocation,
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
    if !location.web() {
        let path = location.file().ok_or(Failed(PacFetchFailure::Location))?;
        let bytes = read_file(path, budget).map_err(|why| Failed(PacFetchFailure::File(why)))?;
        return Ok(Document {
            bytes,
            declared: false,
        });
    }
    let mut usual = Config::default();
    usual.dial.resolver = runtime.tuning.inputs.fetch.clone();
    // Give send_within the original cutoff and the client the same clock Arc.
    // Restarting the time left would add any delay before the request starts.
    //
    // Every field is named, so that a new one, such as another time limit, does not
    // compile until somebody has decided about it here.
    let client = BlockingClient::for_pac_script(Config {
        connector: Arc::new(DocumentConnector(straumr_http::Direct(tls.clone()))),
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
    .map_err(judge)?;
    let request = Request::get(location).map_err(|_| Failed(PacFetchFailure::Location))?;
    let response = client.send_within(request, budget).map_err(judge)?;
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
    use super::super::load::Loaded;
    use super::*;
    use crate::{PacUnreachable, error::Says};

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
                "unreachable"
            }
            Loaded::Failed(why) if why.says() == Says::Time => "late",
            Loaded::Failed(why) => {
                assert!(why.http().is_some());
                FAILED
            }
            _ => panic!("expected a transport failure"),
        };
        // What a request makes of an end that was already on its way or still waiting.
        for kind in [
            ErrorKind::ConnectionClosed,
            ErrorKind::Truncated,
            ErrorKind::Transport,
        ] {
            assert_eq!(
                verdict(judge(ResponseFailure::Silent(Http::new(kind)))),
                "unreachable"
            );
            assert_eq!(verdict(judge(Http::new(kind))), FAILED);
        }
        assert_eq!(
            verdict(judge(ResponseFailure::Silent(Http::new(
                ErrorKind::Protocol
            )))),
            FAILED
        );
        let late = Http::new(ErrorKind::TotalTimeout);
        assert_eq!(verdict(judge(ResponseFailure::Silent(late))), "late");

        let dial = |source| Http::from_dial(straumr_http::ConnectStage::Dial, source);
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
            assert_eq!(verdict(judge(error)), expected, "{shown}");
        }
    }
}
