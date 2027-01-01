//! Direct document transport for PAC. No resolver or proxy connector is constructed.
use super::{Runtime, limits};
use crate::error::{FileFailure, PacFetchFailure};
use crate::work::aside::{aside, bounded::read_within};
use std::sync::Arc;
use straumr_base::time::Cutoff;
use straumr_dial::TlsPolicy;

// File reads retain their permit even if the lookup gives up.
static FILE_READS: straumr_base::Capacity = straumr_base::Capacity::new(limits::fetch::READERS);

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
struct DocumentConnector(straumr_dial::Direct);
impl straumr_dial::Connector for DocumentConnector {
    fn connect(&self, target: straumr_dial::Target) -> straumr_dial::Connect<'_> {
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
    let failure = error.into();
    let silent = matches!(
        &failure, ResponseFailure::Silent(error)
            if error.kind().connection_loss() == Some(straumr_http::ConnectionLoss::Transport)
    );
    let (ResponseFailure::Silent(error) | ResponseFailure::Other(error)) = failure;
    // A server that answered said where to go on.
    let unreachable = !error.ran_out()
        && !error.redirected()
        && (silent || matches!(error.dial(), Some(straumr_dial::DialKind::Unreachable)));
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
    path: Arc<crate::pac_source::FilePath>,
    budget: &Cutoff,
) -> Result<Vec<u8>, FileFailure> {
    let end = budget.clone();
    let mut bytes = aside(budget, &FILE_READS, move |_slot| {
        let file = std::fs::File::open(path.path()).map_err(|e| FileFailure::Open(e.into()))?;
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
    location: &crate::pac_source::ScriptLocation,
    budget: &Cutoff,
    tls: &TlsPolicy,
    runtime: &Runtime,
) -> Result<Document, FetchFailure> {
    use FetchFailure::Failed;
    use straumr_http::{
        BlockingClient, Config, DecodedBytes, ErrorKind, LimitKind, Request, http::header,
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
    // Give send_within the original cutoff and the client the same clock Arc. Restarting the
    // time left would add any delay before the request starts.
    let config = Config::pac_script(
        straumr_base::Shared::new(Arc::new(DocumentConnector(straumr_dial::Direct(
            tls.clone(),
        )))),
        budget.clock().clone(),
        runtime.tuning.inputs.fetch.clone(),
        std::num::NonZeroUsize::new(limits::fetch::REDIRECTS).unwrap(),
        DecodedBytes(limits::SCRIPT_BYTES as u64),
    );
    let client = BlockingClient::for_purpose(config, straumr_http::ClientPurpose::PacScript)
        .map_err(judge)?;
    let request = Request::get(location)
        .build()
        .map_err(|_| Failed(PacFetchFailure::Location))?;
    let response = client.send_within(request, budget).map_err(judge)?;
    // It says where to go on, and the client does not go there.
    let status = response.status;
    if let Some(refusal) = response.redirect_refused {
        return Err(Failed(PacFetchFailure::Redirect { status, refusal }));
    }
    if status != straumr_http::StatusCode::OK {
        return Err(Failed(PacFetchFailure::Status(status)));
    }
    if matches!(response.coding, straumr_http::BodyCoding::Untouched(_)) {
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

    use super::super::load::Loaded;
    use super::*;
    use crate::{PacUnreachable, error::Says};

    /// A connection that ends without an answer is no way to a server only if
    /// that is all there was to it.
    #[test]
    fn only_a_bare_failure_without_an_answer_is_unreachable() {
        use std::io::ErrorKind::*;
        use straumr_dial::socket::DialError;
        use straumr_http::{Error as Http, Reason};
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
            Reason::ConnectionClosed,
            Reason::Truncated,
            Reason::Transport,
        ] {
            assert_eq!(
                verdict(judge(ResponseFailure::Silent(Http::new(kind.clone())))),
                "unreachable"
            );
            assert_eq!(verdict(judge(Http::new(kind))), FAILED);
        }
        assert_eq!(
            verdict(judge(ResponseFailure::Silent(Http::new(Reason::Wire(
                Arc::new(straumr_http::WireFailure::Http1(
                    straumr_http_core::HttpRule::UnexpectedData
                ))
            ))))),
            FAILED
        );
        let late = Http::new(Reason::TotalTimeout { waiting: None });
        assert_eq!(verdict(judge(ResponseFailure::Silent(late))), "late");

        let dial = |source| {
            Http::from(straumr_dial::ConnectError::from_dial(
                straumr_dial::ConnectorStage::Dial,
                source,
                straumr_base::time::Deadline::Never,
            ))
        };
        for (error, expected) in [
            (
                dial(DialError::Unreachable(ConnectionRefused.into())),
                "unreachable",
            ),
            (dial(DialError::NoRoute(AddrNotAvailable.into())), FAILED),
            (dial(DialError::UnknownName(Other.into())), FAILED),
            (dial(DialError::UnknownName(TimedOut.into())), FAILED),
            // The system stopped waiting for a peer.
            (dial(DialError::Silent(TimedOut.into())), "late"),
            // Also a local port that was taken, which says nothing about the
            // server.
            (dial(DialError::Local(AddrInUse.into())), FAILED),
            (Http::new(Reason::TotalTimeout { waiting: None }), "late"),
        ] {
            let shown = format!("{error:?}");
            assert_eq!(verdict(judge(error)), expected, "{shown}");
        }
    }
}
