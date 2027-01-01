//! Request evidence and errors that only the pooled client can produce.
use super::*;

/// A connection is known before admission, but only a successful begin
/// supplies reuse evidence and, for HTTP/2, a stream identifier.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Phase {
    Unsent,
    Dial(ClientConnection),
    Reserved(ClientConnection),
    Begun {
        connection: ClientConnection,
        reused: bool,
        stream: Option<StreamId>,
    },
}

/// What is known of the request that an error is about. The client makes it from
/// what it recorded of that very exchange, and `Unbuilt` for a request that
/// never got to a client.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Evidence {
    pub phase: Phase,
    pub dispatch: Dispatch,
    pub unprocessed: bool,
    pub redirected: bool,
    pub goaway: Option<PeerGoAway>,
    pub ended_without_input: bool,
}

impl Evidence {
    pub(crate) fn connection(&self) -> Option<ClientConnection> {
        match self.phase {
            Phase::Unsent => None,
            Phase::Dial(connection)
            | Phase::Reserved(connection)
            | Phase::Begun { connection, .. } => Some(connection),
        }
    }
    pub(crate) fn reused(&self) -> Option<bool> {
        if let Phase::Begun { reused, .. } = self.phase {
            Some(reused)
        } else {
            None
        }
    }

    pub(crate) fn unsent() -> Self {
        Self {
            phase: Phase::Unsent,
            dispatch: Dispatch::NotSent,
            unprocessed: true,
            redirected: false,
            goaway: None,
            ended_without_input: false,
        }
    }
    pub(crate) fn redirect(&mut self, dispatch: Dispatch) {
        self.dispatch = self.dispatch.max(dispatch).max(Dispatch::MaybeSent);
        self.unprocessed = false;
        self.redirected = true;
    }
    pub(crate) fn loss(&mut self, lost: &Error) {
        self.dispatch = self
            .dispatch
            .max(lost.dispatch().unwrap_or(Dispatch::MaybeSent));
        self.unprocessed &= lost.unprocessed();
    }
}

/// Why a request could not be made. Only what makes one gives this. It becomes an
/// [`Error`] that says that nothing was sent, which no error that exists already
/// can be turned into: that one could be about a request that was.
pub(crate) enum Unbuilt {
    Construction(crate::ConstructionError),
    Invalid(crate::BuildError),
    /// A header map cannot hold the field.
    HeaderMap,
    /// There was no random boundary for a multipart form.
    Random(straumr_base::entropy::EntropyError),
}
impl From<Unbuilt> for Error {
    fn from(why: Unbuilt) -> Self {
        let error = match why {
            Unbuilt::Construction(detail) => {
                let detail_rule = detail.rule();
                Self {
                    known: Some(Contained::new(Arc::new(Known::Construction(detail)))),
                    ..Self::invalid(detail_rule)
                }
            }
            Unbuilt::Invalid(why) => Self::invalid(why),
            Unbuilt::HeaderMap => Self::limit(LimitKind::HeaderMap),
            Unbuilt::Random(e) => Self::foreign(Reason::Local(LocalKind::Random), e),
        };
        // As of a call that failed before it had a connection.
        let evidence = Evidence::unsent();
        Self {
            call: Some(CallRecord::new(evidence)),
            ..error
        }
    }
}

#[derive(Clone)]
pub(super) struct CallRecord {
    origin: Option<Arc<url::Origin>>,
    pub(super) evidence: Evidence,
    pub(super) lost: Option<Arc<Vec<Error>>>,
}
impl CallRecord {
    fn new(evidence: Evidence) -> Box<Self> {
        Box::new(Self {
            origin: None,
            evidence,
            lost: None,
        })
    }
}

/// What the HTTP client observed while consuming the request body.
#[non_exhaustive]
#[derive(Clone)]
pub enum RequestBodyFailure {
    /// The reader panicked while the connection read from it.
    Panicked,
    /// The reader reported more bytes than its buffer holds. If it met such a count in a stream
    /// that it reads from itself, that is an error of the reader's and [`Self::Reader`].
    ImpossibleCount(straumr_base::BadCount),
    /// The body did not have the declared length. A reader's own error that holds such a
    /// mismatch is about something else, and is [`Self::Reader`].
    Length(crate::BodyMismatch),
    /// Inspect explicitly. The reader's error may contain private data.
    Reader(Held<io::Error>),
}

impl fmt::Debug for RequestBodyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Panicked => f.write_str("Panicked"),
            Self::ImpossibleCount(count) => f.debug_tuple("ImpossibleCount").field(count).finish(),
            Self::Length(mismatch) => f.debug_tuple("Length").field(mismatch).finish(),
            Self::Reader(error) => f
                .debug_tuple("Reader")
                .field(&straumr_base::Shown::new(&***error))
                .finish(),
        }
    }
}
impl fmt::Display for RequestBodyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Panicked => "the reader of the request body panicked",
            Self::ImpossibleCount(_) => {
                "request body reader returned more bytes than its buffer holds"
            }
            Self::Length(_) => "the request body did not have its declared length",
            Self::Reader(_) => "the reader of the request body failed",
        })
    }
}
impl StdError for RequestBodyFailure
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Panicked => None,
            Self::ImpossibleCount(count) => Some(count),
            Self::Length(mismatch) => Some(mismatch),
            Self::Reader(error) => Some(&***error),
        }
    }
}
impl straumr_base::QuotesNobody for RequestBodyFailure {}
impl RequestBodyFailure {
    /// The source of the [`Error`]: what the reader or the length said by itself, if that is an
    /// error already.
    pub(super) fn cause(&self) -> &(dyn StdError + 'static) {
        match self {
            Self::Length(mismatch) => mismatch,
            Self::Reader(error) => &***error,
            Self::Panicked | Self::ImpossibleCount(_) => self,
        }
    }
}

/// Where an invariant was found broken.
struct InvariantSite(&'static std::panic::Location<'static>);

fn source_name(path: &'static str) -> &'static str {
    path.rsplit(['/', '\\']).next().unwrap_or_default()
}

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
    /// Whether it answers for the requests that waited for the same dial. What
    /// is about the time of one request does not, and neither does what may be.
    pub(crate) fn is_shared(&self) -> bool {
        self.kind() != ErrorKind::TotalTimeout
            && (self.kind() != ErrorKind::ConnectTimeout
                || self.failure.limit() == Some(ConnectLimit::Connector))
    }

    /// The total timeout is over, and this is what was found with it. It is the
    /// cause, unless it is known to be about the same `end`.
    pub(crate) fn behind_total(self, end: Deadline) -> Self {
        if self.failure.limit() == Some(ConnectLimit::Deadline(end)) {
            return Self {
                failure: Arc::new(Reason::TotalTimeout {
                    waiting: match self.connector() {
                        Some(ConnectReason::Timeout { waiting, .. }) => *waiting,
                        _ => None,
                    },
                }),
                ..self
            };
        }
        Self {
            known: self.known.clone(),
            connect_stage: self.connect_stage,
            call: self
                .call
                .as_ref()
                .map(|call| CallRecord::new(call.evidence)),
            ..Self::caused(Reason::TotalTimeout { waiting: None }, Arc::new(self))
        }
    }

    pub(crate) fn limit(limit: LimitKind) -> Self {
        Self::new(crate::Reason::Limit(limit))
    }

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

    /// The peer said over TLS why it goes away.
    pub(crate) fn is_peer_alert(&self) -> bool {
        self.tls()
            .is_some_and(|(_, error)| error.peer_alert().is_some())
    }

    /// The upload stopped at `failure`, whose TLS is that of this connection.
    pub(crate) fn cut_short(failure: Option<&Self>) -> Self {
        let kind = Reason::UploadCutShort;
        match failure {
            None => Self::new(kind),
            Some(failure) => Self {
                known: failure.known.clone(),
                ..Self::caused(kind, Arc::new(failure.clone()))
            },
        }
    }

    pub(crate) fn request_body(failure: RequestBodyFailure) -> Self {
        Self::new(Reason::RequestBody(failure))
    }
    /// The reader of a request's body failed with this. Whatever is in there of TLS or of a
    /// request, also if a response gave it, is about another one, so nothing of it is taken over.
    pub(crate) fn reader(error: io::Error) -> Self {
        Self::request_body(RequestBodyFailure::Reader(Contained::new(Arc::new(error))))
    }
    pub(crate) fn impossible_count(count: straumr_base::BadCount) -> Self {
        Self::request_body(RequestBodyFailure::ImpossibleCount(count))
    }
    /// The reader never began, for want of a place or of a thread.
    #[cfg(feature = "blocking")]
    pub(crate) fn reader_refused(kind: LocalKind, error: io::Error) -> Self {
        Self::foreign(Reason::Local(kind), error)
    }

    /// A forward proxy speaks once the connection is there. The stage of an
    /// error it brings from elsewhere is not one of this request.
    pub(crate) fn closed(cause: Self) -> Self {
        Self::foreign(Reason::ConnectionClosed, cause)
    }
    pub(crate) fn interrupted_write(cause: Self) -> Self {
        Self::foreign(Reason::Transport, cause)
    }
    #[cfg(feature = "blocking")]
    pub(crate) fn thread(error: io::Error) -> Self {
        Self::foreign(Reason::Local(LocalKind::Thread), error)
    }
    pub(crate) fn forwarded(error: ConnectError) -> Self {
        Self::from_connector(error, None)
    }

    /// The client knows which dial this failure belongs to.
    pub(crate) fn of_dial(mut self, connection: ClientConnection) -> Self {
        let evidence = Evidence::unsent();
        self.call = Some(CallRecord::new(Evidence {
            phase: Phase::Dial(connection),
            ..evidence
        }));
        self
    }

    /// The end of the dial of this connection.
    pub(crate) fn dial_failed(&self, connection: ClientConnection) -> crate::telemetry::Event {
        crate::telemetry::Event::HttpDialFailed {
            connection,
            stage: self.connect_stage,
            cause: self.diagnostic(),
        }
    }

    /// The immediate body failure. A nested client error belongs to the reader.
    pub fn body_failure(&self) -> Option<&RequestBodyFailure> {
        match self.reason() {
            Reason::RequestBody(failure) => Some(failure),
            _ => None,
        }
    }

    /// The original URL parse or serialization error, when construction failed.
    /// The ordinary error chain retains only the safe request rule.
    pub fn construction(&self) -> Option<&crate::ConstructionError> {
        if let Known::Construction(detail) = self.known()? {
            Some(detail)
        } else {
            None
        }
    }

    /// The failure of a response as a reader, which `?` gets back from this.
    pub(crate) fn into_read(self) -> io::Error {
        self.into_io(Provenance::ResponseRead)
    }
}
impl Error {
    /// The failing hop's origin, excluding credentials, path and query. `None` for
    /// a request that could not be made: there was no hop.
    pub fn origin(&self) -> Option<&url::Origin> {
        self.call.as_ref()?.origin.as_deref()
    }

    /// The same failure without [`Self::origin`], for whoever passes it on to somebody
    /// who is not to learn where the request went. The [lost
    /// attempts](Self::lost_attempts) lose theirs too, and so does an error of this type
    /// that is the direct [`source`](std::error::Error::source), as a total timeout
    /// has it. What somebody else wrapped or wrote into a cause stays as it is.
    pub fn without_origin(mut self) -> Self {
        if let Some(call) = &mut self.call {
            call.origin = None;
        }
        if let Some(cause) = &mut self.source
            && let Some(inner) = cause.error().downcast_ref::<Self>()
        {
            cause.error = Contained::new(Arc::new(inner.clone().without_origin()));
        }
        if let Some(lost) = self.call.as_mut().and_then(|call| call.lost.as_mut()) {
            *lost = Arc::new(lost.iter().cloned().map(Self::without_origin).collect());
        }
        self
    }

    /// The HTTP/2 stream, once assigned. HTTP/1 has no stream identifier.
    pub fn stream(&self) -> Option<StreamId> {
        match self.call.as_ref()?.evidence.phase {
            Phase::Begun { stream, .. } => stream,
            _ => None,
        }
    }

    /// What this request is known to have come to replaces whatever the error
    /// says of another one: it can be the error of any request, handed in by a
    /// connector or a forward proxy. Only the connection whose dial it failed with stays, if it
    /// got no connection.
    pub(crate) fn of(
        mut self,
        origin: &Arc<url::Origin>,
        evidence: Evidence,
        lost: Option<Arc<Vec<Self>>>,
    ) -> Self {
        let mut evidence = evidence;
        if matches!(evidence.phase, Phase::Unsent)
            && let Some(Phase::Dial(connection)) = self.call.as_ref().map(|c| c.evidence.phase)
        {
            evidence.phase = Phase::Dial(connection);
        }
        self.call = Some(Box::new(CallRecord {
            origin: Some(Arc::clone(origin)),
            evidence,
            lost,
        }));
        self
    }

    /// How much of the request was sent that this error is about.
    ///
    /// Every error has it that comes from sending a request, from a
    /// `Response`, or from making a request: from the methods of
    /// `Request` and `Multipart` and those
    /// functions in `resume` that return one. Of a request that
    /// could not be made it is [`Dispatch::NotSent`].
    ///
    /// `None` is an error about no request that is known. It says neither that one
    /// was sent nor that none was, so do not take it for `NotSent`. The settings of
    /// a client have it, what reads a server's answer in `resume`,
    /// [`Self::new`], and an [`io::Error`] from elsewhere that `?` made into this
    /// type, such as from the file that a response was copied to: that request was
    /// answered.
    ///
    /// After a redirect this is the furthest that any request of the call came,
    /// at least [`Dispatch::MaybeSent`], since the first one was answered. A
    /// complete request can still have been refused: see [`Self::unprocessed`]. The
    /// [attempts that were lost](Self::lost_attempts) count too.
    pub fn dispatch(&self) -> Option<Dispatch> {
        self.call.as_ref().map(|known| known.evidence.dispatch)
    }

    /// Whether it is certain that nobody acted on the HTTP request: it could not be
    /// made, nothing of it was sent, or an HTTP/2 server gave its word that it did
    /// nothing with it. Never after a response of any kind, an interim one included, and so
    /// never after a redirect. False also means that it is not known.
    ///
    /// This speaks of the HTTP request only. A lookup, a `CONNECT` or a login
    /// at a proxy may have gone before it, and the reader of its body may have
    /// been read from. Whether the request would do better a second time is
    /// another question.
    ///
    /// It is about one request, or one call to send with its redirects. If an
    /// operation has several, and a later one could not be made, that says nothing
    /// about those before it. If the client made the request again, it
    /// is true only if it is certain of every attempt.
    pub fn unprocessed(&self) -> bool {
        self.call
            .as_ref()
            .is_some_and(|known| known.evidence.unprocessed)
    }

    /// Whether this request began on a connection from inventory or a handed-over dial. `None`
    /// if it never began on one, which it can also have been given from the pool, or if
    /// that is not known. After a lost attempt this is about the last one.
    ///
    /// `Some(true)` does not say that the server had closed the connection before the
    /// request came. A [`Truncated`](ErrorKind::Truncated) request can have been
    /// answered in part, up to a piece of the response's head, which no error tells of a
    /// connection that had been used before.
    /// `Replay::StaleConnection` does make that
    /// difference. For a new connection there is [`Self::connection_ended_without_input`].
    pub fn connection_reused(&self) -> Option<bool> {
        self.call.as_ref()?.evidence.reused()
    }

    /// Whether the connection of the request is known to have ended without having given HTTP
    /// anything: no answer to any request on it, no part of one, no frame of HTTP/2 and nothing
    /// that came unasked. A request that had not begun there can have this as well. It says that
    /// an address takes connections, and not that there is an HTTP server.
    ///
    /// False also means that it is not known. It is what had been settled when the request was done
    /// with the connection, so it is false for one that ran out of time, was refused while the client
    /// still looked for an answer, or failed with a write after which nothing more could be read,
    /// not even the end.
    ///
    /// It is about the stream of the [`Transport`](crate::Transport) alone. The TLS that this runs,
    /// or a proxy on the way, has said something before. Over TLS only an end that the peer has
    /// announced counts, and a connection that breaks does not. Of a connector that does not say in
    /// [`Transport::tls_peer`](crate::Transport::tls_peer) that it runs TLS, or whose stream has other
    /// errors than a socket, see [`Duplex`](crate::Duplex). After a redirect or a lost
    /// attempt it is about the last request.
    pub fn connection_ended_without_input(&self) -> bool {
        self.call
            .as_ref()
            .is_some_and(|known| known.evidence.ended_without_input)
    }

    /// The last `GOAWAY` that is known to have come on the HTTP/2 connection of the
    /// request before the request was over there: its code, and the highest stream
    /// that the peer may have acted on. A request that was still waiting to begin has
    /// it as well.
    ///
    /// A server that ends a connection for an error usually says so in this way and
    /// closes, and [`Self::source`](std::error::Error::source) has only what the
    /// close looked like from here. But it is a fact of the connection and not a
    /// verdict: the failure need not have come of it, and one with
    /// [`NO_ERROR`](h2::ErrorCode::NO_ERROR) announces an ordinary end. `None` also
    /// means that it is not known. After a redirect it is about the last request.
    #[cfg(feature = "h2")]
    pub fn peer_goaway(&self) -> Option<PeerGoAway> {
        self.goaway()
    }
    pub(super) fn goaway(&self) -> Option<PeerGoAway> {
        self.call.as_ref()?.evidence.goaway
    }

    /// The connection that the request was given a place on, whether or not it
    /// began there, or the one whose dial it failed with, its own or another request's that it
    /// waited for. The diagnostic events about that connection have the same, and no other
    /// connection of the process has its number. `None` if there was none, or if that is not
    /// known. After a redirect it is that of the last request.
    pub fn connection(&self) -> Option<ClientConnection> {
        self.call.as_ref()?.evidence.connection()
    }

    /// Whether an earlier hop already returned a redirect that was followed.
    pub fn redirected(&self) -> bool {
        self.call
            .as_ref()
            .is_some_and(|known| known.evidence.redirected)
    }

    /// The failures behind which this client made a request of the call again, for
    /// `Replay::StaleConnection`: one at most for the
    /// request and for every redirect that was followed, in that order. This error is
    /// not among them. Each speaks of its own attempt alone, so its
    /// [`unprocessed`](Self::unprocessed) says whether the server can have acted on that
    /// one. An attempt is here once the client has decided to make the next, also if
    /// that then got no connection.
    pub fn lost_attempts(&self) -> &[Self] {
        self.call
            .as_ref()
            .and_then(|call| call.lost.as_deref())
            .map_or(&[], Vec::as_slice)
    }
}

#[test]
fn debug_bounds_lost_attempts() {
    let mut error = Error::new(crate::Reason::ConnectionClosed);
    error.call = Some(Box::new(CallRecord {
        origin: None,
        evidence: Evidence::unsent(),
        lost: Some(Arc::new(vec![error.clone(); 1000])),
    }));
    assert_eq!(error.lost_attempts().len(), 1000);
    for text in [format!("{error:?}"), format!("{error:#?}")] {
        assert!(text.len() < 512 && text.contains("996"));
    }
}
