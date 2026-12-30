//! Shared event vocabulary and the fields included in a log line.
use super::*;

/// Outcome of closing a client transport after all requests have settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpShutdown {
    /// Finished all requested operations.
    Complete,
    /// Yielded the slot instead of waiting for a pending close.
    Yielded,
    /// The time allowance ended.
    Expired,
    /// Read the entire drain allowance.
    DrainLimit,
    /// A transport operation failed.
    Failed(std::io::ErrorKind),
}

macro_rules! events {
    ($($(#[$doc:meta])* $name:ident $({$($(#[$field_doc:meta])* $field:ident: $ty:ty,)*})?,)*) => {
        /// A diagnostic emitted by a member of the straumr family.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum Event {
            $($(#[$doc])* $name $({$($(#[$field_doc])* $field: $ty,)*})?,)*
        }

        impl Event {
            fn fields(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match self {
                    $(Self::$name $({$($field,)*})? => {
                        f.write_str(stringify!($name))?;
                        $($(write!(f,concat!(" ",stringify!($field),"={:?}"),$field)?;)*)?
                        Ok(())
                    })*
                }
            }
        }
    }
}

impl Event {
    /// The log adapter's single line of at most 512 bytes. Identity comes first so a long
    /// field cannot displace it. The observer always receives the complete event.
    pub fn line(&self) -> impl std::fmt::Display + '_ {
        straumr_base::Line(std::fmt::from_fn(move |f| {
            if let Some(subject) = self.subject() {
                write!(f, "{subject:?} ")?;
            }
            if let Some(id) = self.judgement()
                && self.subject() != Some(EventSubject::Judgement(id))
            {
                write!(f, "judgement={id} ")?;
            }
            self.fields(f)
        }))
    }
}

events! {
    /// Reports dropped by a bounded diagnostics queue.
    ReportsOmitted { count: usize, },
    /// The system timer keeper ended unexpectedly.
    TimerKeeperExited,
    /// Polling sleeps now wait in short steps after a start failure.
    TimerFallback,
    /// A replacement timer keeper has started.
    TimerRecovered { after: std::time::Duration, },
    /// A request for random bytes failed. The caller may recover or return an
    /// error.
    EntropyUnavailable,
    /// One rejected port, including the last if this address was given up.
    HttpPortRejected {
        attempt: crate::AddressAttempt,
        port_attempt: crate::PortAttempt,
        failure: SocketFailure,
        retry: bool,
    },
    /// A dial has begun to try another address of its host, beside the first or after it.
    HttpAlternateAddress {
        attempt: crate::AddressAttempt,
        ipv6: bool,
        /// The delay expired while an earlier attempt was still pending.
        staggered: bool,
    },
    /// An HTTP client has a connection to run HTTP on. No request need have begun on it. There
    /// is one [`HttpConnectionRetired`](Self::HttpConnectionRetired) with the same number when it
    /// is over.
    ///
    /// The two can arrive in the other order if the connection was opened in the lookup of a
    /// proxy, whose events come later. If that lookup panics, this one is lost.
    HttpConnectionOpened {
        connection: ClientConnection,
        /// What the client asked the connector for. With HTTP/2 here and HTTP/1.1 as the
        /// `protocol`, a server that was asked over TLS did not choose HTTP/2. A connector
        /// of the application's can have reasons of its own.
        preferred: HttpProtocol,
        /// What is spoken on it.
        protocol: HttpProtocol,
    },
    /// A connection of an HTTP client takes no more requests, and those that it had are over.
    ///
    /// Events of a client name the connection that they are about, from its dial on, with a number
    /// and with whose client it is. The `Error` of a request has the same.
    HttpConnectionRetired {
        connection: ClientConnection,
        protocol: HttpRetiredProtocol,
        /// So many requests began on it, those that were made again or came of a redirect
        /// included. Not every one need have been sent. All but the first used it again.
        requests: u64,
        end: HttpConnectionEnd,
    },
    /// A decoder rejected response bytes. Framing may still be incomplete.
    HttpDecodeRejected {
        exchange: HttpExchange,
        coding: HttpCoding,
        cause: HttpDecodeRejection,
    },
    /// A dial of a client's pool gave no connection. Told once for each, however many requests
    /// waited for it, and not for one that was given up. A connector can have told of the parts,
    /// as with [`ProxyRouteFailed`](Self::ProxyRouteFailed), so do not add those up with this.
    HttpDialFailed {
        /// The one that there would have been.
        connection: ClientConnection,
        /// `None` if the connector did not say.
        stage: Option<HttpDialStage>,
        cause: HttpFailure,
    },
    /// A request had waited for the dial of another one, and failed with it.
    HttpDialFailureReused {
        /// That of the dial.
        connection: ClientConnection,
    },
    HttpGoAway {
        connection: ClientConnection,
        /// The HTTP/2 error code that the peer gave.
        code: crate::H2ErrorCode,
    },
    /// The HTTP client broke an invariant of its own, at this place in its source.
    /// Only the source file name is retained, without any build directories.
    /// This is a bug in straumr. Please report it.
    HttpInvariant {
        file: &'static str,
        line: u32,
    },
    /// A host lookup has to wait, since as many as the client permits are under way.
    HttpLookupQueued {
        connection: ClientConnection,
    },
    /// The pool gave up an origin, since it may have no more of them. This is about the pool, and
    /// each connection that was still open tells of its own end.
    HttpOriginEvicted {
        purpose: ClientPurpose,
        /// So many were in the pool for it. Some can have been about to end already.
        connections: usize,
    },
    /// The client follows a redirect. One that it does not follow is the response of its request,
    /// which has the reason, and is not told here.
    HttpRedirect {
        /// The one that the redirect came over, and not that of the next request.
        connection: ClientConnection,
        cross_origin: bool,
    },
    /// The client is about to make a request again, since the pooled connection that it
    /// was given was gone. Only one that is set to do so does.
    HttpReplay {
        /// The one that was gone.
        connection: ClientConnection,
        /// How the first attempt failed.
        failure: HttpFailure,
    },
    /// A dial for the HTTP client or a WebSocket got a connection in time on which TLS with the
    /// origin is set up, directly or through a proxy. Once for each dial, and not again when the
    /// connection is used again. It need not come to a request: what is done with the connection
    /// after that can still fail, or nobody may want it any more. With TLS 1.3 the origin can still
    /// refuse the client's certificate.
    ///
    /// The server of a PAC script is the origin of the client that fetches it. The
    /// [purpose](ClientConnection::purpose) of the connection tells it from the origins of the
    /// application. TLS with a proxy on the way is told as
    /// [`ProxyTlsEstablished`](Self::ProxyTlsEstablished), and TLS that failed not here.
    HttpTlsEstablished {
        connection: ClientConnection,
        handshake: TlsHandshake,
    },
    /// No process was started, since as many of the family's are there as may be, or are
    /// waited for after a kill. Whoever wanted it has an error that says the same. This comes for
    /// each refusal.
    ProcessCapacity {
        limit: usize,
    },
    /// A process was told to end five seconds ago and is still there, as when it hangs in a file
    /// system whose server is away. Told once for each, and it is still waited for.
    ///
    /// This comes from a thread for what is found out about killed processes, as some
    /// [`ProcessStopFailed`](Self::ProcessStopFailed) do. At most 256 reports wait for it, including delayed reap failures.
    /// Overflow drops the oldest. Reporter refusals are counted separately.
    ProcessOutlivesKill {
        /// The kill was refused with this error, if any.
        refused: Option<std::io::ErrorKind>,
        owner: ProcessOwner,
        /// The number that the system gave the process.
        pid: crate::ProcessId,
        /// So many are waited for that were seen to outlive their kill, of every owner and this one
        /// included. No event says that one of them has ended after all.
        count: usize,
    },
    /// Reports omitted since the last delivery. Counts saturate at usize::MAX.
    ProcessReportsDropped {
        /// Earlier refusals. The latest is delivered as a thread start failure.
        reporter_refusals: usize,
        /// Evicted reports of processes still running after a kill.
        outlives_kill: usize,
        /// Evicted reports of failures to stop or reap processes.
        stop_failed: usize,
    },
    /// Ending a process failed. After a refused kill it can go on for as long as it likes. After
    /// a failed `Reap` nobody may know what became of it. One that fails long after the kill is
    /// reported as [`ProcessOutlivesKill`](Self::ProcessOutlivesKill) is.
    ProcessStopFailed {
        owner: ProcessOwner,
        /// The number that the system gave the process. Another one can have it by now.
        pid: crate::ProcessId,
        op: ProcessStopOp,
        kind: std::io::ErrorKind,
    },
    /// A proxy that had been marked down has answered, if only with a connection or a refusal,
    /// and goes behind no other one for that any more. Once for each answer that ends it,
    /// however often [`ProxyMarkedDown`](Self::ProxyMarkedDown) came before. There can be a
    /// mark without this, since only so many proxies are remembered, and if both happen at
    /// the same time this can arrive first.
    ProxyAnsweredAgain {
        route: ProxyRoute,
    },
    /// An entry of a list of hosts that need no proxy cannot be read. Told when the list is
    /// taken into use, for each of them. For settings that are read again it is told anew, for
    /// each, only if anything about these entries is not as it was.
    ProxyBypassEntrySkipped {
        list: ProxyBypassList,
        /// The list says who does use the proxy. With an entry that cannot be read, everybody
        /// does.
        reversed: bool,
        /// Among the entries that are not empty, from 0.
        index: crate::BypassIndex,
    },
    /// Once per cached outcome, or per settings snapshot and stage for native engines.
    /// An independent WPAD load knows its search stage but may serve several settings sources.
    ProxyDiscovery {
        generation: crate::DiscoveryGeneration,
        origin: Option<ProxySettingsOrigin>,
        stage: DiscoveryStage,
        /// Zero-based within the source, absent before a candidate exists.
        candidate: Option<crate::CandidateIndex>,
        cause: DiscoveryCause,
        action: DiscoveryAction,
    },
    /// A program that knows proxy settings said that it failed, and that was taken for
    /// having nothing to say. What comes after it decides, which can be to go direct.
    ProxyHelperFailed {
        pid: crate::ProcessId,
        helper: HelperInvocation,
        /// The exit code. `nmcli` ends with 8 if NetworkManager does not run.
        code: i32,
    },
    /// The program was not found, which was taken for the same.
    ProxyHelperMissing {
        helper: HelperInvocation,
    },
    /// A route has opened after others had failed. What the connection is for can still
    /// fail, such as TLS with the origin. A route that came first only because a proxy is
    /// passed over is not told of.
    ProxyFailedOver {
        route: ProxyRoute,
        /// So many routes failed before.
        failed: usize,
    },
    /// A login can make no further answer for its proxy, which has refused nothing.
    ProxyLoginExhausted { route: ProxyRoute, },
    /// Neither the proxy nor the wall clock provided a timestamp. The
    /// NTLM client used the Unix epoch.
    ProxyClockUnavailable,
    /// An open failed before it could attempt a route, possibly after
    /// earlier routes failed. Standalone settings and lookup calls are separate.
    ProxyLookupFailed {
        /// Absent for a route lookup before pool admission.
        connection: Option<ClientConnection>,
        cause: ProxyLookupFailure,
    },
    /// TLS with the origin failed over a route that was open. A policy that gives no session has
    /// no event of its own: nothing was tried then, and the caller has the error.
    ProxyOriginTlsFailed {
        route: ProxyRoute,
        cause: ProxyOriginTlsFailure,
    },
    /// A forwarded request received 407, even if returned as a response.
    /// A completed request need not have carried a login.
    ProxyForward407 {
        route: ProxyRoute,
        dispatch: ForwardDispatch,
    },
    /// The proxy could not be reached or did not answer. That is remembered for some minutes
    /// or until it answers, and proxies of the same list that are not down are preferred to it,
    /// unless a direct route is between them. Told when that begins
    /// for requests like the one that found out, and not for each that finds the same. It
    /// comes again if the proxy is still silent after that time, or for requests with more
    /// time.
    ProxyMarkedDown {
        route: ProxyRoute,
        cause: ProxyRouteFailure,
        /// No wait was long enough by itself, but several one after the other were. That
        /// counts for requests with about as much time for each route, or less.
        added_up: bool,
    },
    /// A PAC script was told less than it asked for, or was refused something. If it gave
    /// routes all the same, they can be others than it would give otherwise: many scripts
    /// take a name that cannot be looked up for one outside, and say `DIRECT`. Told once
    /// for each cause in one load of the script or one question to it, also if that failed.
    ProxyPacShortage {
        /// While the script was loaded, so that what it keeps from then can rest on this.
        loading: bool,
        cause: ProxyPacShortage,
    },
    /// A PAC script is not asked for this long.
    ProxyPacWorkerQuarantined {
        wait: std::time::Duration,
    },
    /// Quarantine has no expiry.
    ProxyPacWorkerRetired,
    /// The supplied clock panicked. The next login may proceed immediately.
    ProxyPasswordBackoffSkipped { route: ProxyRoute, },
    /// A password got no verdict, and is not sent again for this long.
    ProxyPasswordBackoff {
        route: ProxyRoute,
        wait: std::time::Duration,
    },
    ProxyPasswordRefused { route: ProxyRoute, },
    ProxyRouteFailed {
        route: ProxyRoute,
        cause: ProxyRouteFailure,
    },
    /// The settings of the system were read, and there is something new about them. The
    /// state says what kind of settings they are, and can be the same after a change.
    /// A source that could not be interpreted is a warning.
    ProxySettingsRead {
        news: ProxySettingsNews,
        state: ProxySettingsState,
    },
    /// The settings of the system could not be read. Each way to fail is told once
    /// until they are read again.
    ProxySettingsReadFailed {
        /// Whose settings, or `Application` if its own reader failed.
        origin: ProxySettingsOrigin,
        cause: ProxySettingsFailure,
    },
    /// While a tunnel was opened, the proxy of `route` was connected and no reply came from it
    /// for longer than `opened_by` then took to open a tunnel to the same target. That is
    /// remembered for this target, for which the other proxy can go first from now on. It
    /// does not say that the proxy is at fault, which is not marked down for it.
    ProxySilentForTarget {
        route: ProxyRoute,
        opened_by: ProxyRoute,
    },
    /// The connector has completed its side of TLS with an `https` proxy. Once for each such
    /// handshake, so several times for one route if a login needs a new connection.
    ///
    /// The route need not open. With TLS 1.3 the proxy can still refuse the client's certificate.
    /// It can refuse the login or the target, the time can be over, or another route can be used.
    /// This comes in no certain order with the events of other routes, nor with a
    /// [`ProxyRouteFailed`](Self::ProxyRouteFailed) of its own, and can arrive after the route was
    /// given up or the dial has ended.
    ProxyTlsEstablished {
        route: ProxyRoute,
        handshake: TlsHandshake,
    },
    ProxySspiCleanupFailed { operation:SspiCleanup, status:i32, },
    /// No qualified host name was available for a domain search.
    ProxyWpadHostUnknown,
    /// Another thread was at work with the same RSA key, so this operation made a blinding
    /// pair of its own. That is slower and as safe.
    RsaBlindingCacheBusy,
    /// A private operation with an RSA key gave a wrong result: the key is damaged
    /// in memory, or this machine miscomputed. Nothing of it was released. If
    /// `recovered`, a second computation without the CRT was right, which takes
    /// about four times as long. Reported for every such operation.
    RsaFault {
        recovered: bool,
    },
    /// This listener accepts nobody any more. The others go on, and the server
    /// ends with the last one.
    ///
    /// Events of a server have its number, which is unique in the process and counts from
    /// one. [`ServerListening`](Self::ServerListening) says what it listens on. `None` means no
    /// server of straumr's, as for a stream that the application has accepted itself.
    ServerAcceptFailed {
        server: Option<ServerId>,
        listener: crate::ListenerId,
        kind: std::io::ErrorKind,
    },
    /// This listener could not accept, and tries again. Once per streak, whose end is
    /// [`ServerRecovered`](Self::ServerRecovered).
    ServerAcceptRetry {
        server: Option<ServerId>,
        listener: crate::ListenerId,
        kind: std::io::ErrorKind,
    },
    ServerAccepted {
        connection: ServerConnection,
    },
    ServerDrained {
        reason: crate::DrainReason,
        server: Option<ServerId>,
        survivors: usize,
    },
    /// The channel for the events of a server was full, so its reader has missed some. Told
    /// for the first one, and then each time that their number has doubled.
    ServerEventsDropped {
        server: Option<ServerId>,
        /// So many were lost for that reason, by this server, or by the one `EventSink` and its
        /// clones if there is no server.
        total: u64,
    },
    ServerFailed {
        stream: Option<crate::StreamId>,
        connection: ServerConnection,
        cause: ServerCause,
        phase: ServerPhase,
        kind: std::io::ErrorKind,
    },
    /// This connection was told to make room for a peer that waits. There is one for each that
    /// was, however many were chosen at once.
    ServerEvicted {
        connection: ServerConnection,
    },
    /// The certificate that a TLS acceptor was given to serve is out of its time, or will be soon.
    /// The clock of this host can be what is wrong. Told when the acceptor gets it or when a
    /// handshake begins, once for each `stage` for as long as the acceptor keeps it.
    ServerIdentityAges {
        generation: crate::IdentityGeneration,
        stage: ServerIdentityStage,
        /// Both endpoints are signed seconds from 1970-01-01 UTC.
        not_before: i128,
        not_after: i128,
    },
    /// A server is ready to accept on this listener. There is one for each that it has.
    ServerListening {
        server: Option<ServerId>,
        listener: crate::ListenerId,
        transport: ServerTransport,
        security: ServerSecurity,
    },
    /// A panic interrupted the poller. The server retries with the same pending batch.
    ServerPollPanicked { server: Option<ServerId>, },
    /// The server's worker pool could not start a thread. Once per streak.
    ServerNoThread { server: Option<ServerId>, kind: std::io::ErrorKind, },
    /// The system does not watch the socket of a parked connection. Once per streak: this is the
    /// connection that began it.
    ServerPollRegistrationFailed {
        connection: ServerConnection,
        kind: std::io::ErrorKind,
    },
    /// The operating system failed to remove a socket watch.
    ServerPollRemovalFailed {
        connection: ServerConnection,
        kind: std::io::ErrorKind,
    },
    /// A Unix socket bind or cleanup could not lock the path. Without the lock
    /// only a free name can be bound and cleanup skips removal. `WouldBlock` means that somebody
    /// has held it for too long, anything else that it cannot be had in this
    /// directory.
    ServerPathLockUnavailable {
        binding: crate::BindingId,
        operation: PathOperation,
        kind: std::io::ErrorKind,
    },
    /// The listener loop is ending.
    ServerPollWaitFatal {
        server: Option<ServerId>,
        kind: std::io::ErrorKind,
    },
    /// The wait will be retried. Once per streak, whose end is
    /// [`ServerRecovered`](Self::ServerRecovered).
    ServerPollWaitFailed {
        server: Option<ServerId>,
        waits_for: ServerWaitsFor,
        kind: std::io::ErrorKind,
    },
    ServerLingerLimit {
        connection: ServerConnection,
    },
    ServerPanicked {
        stream: Option<crate::StreamId>,
        connection: ServerConnection,
        phase: ServerPhase,
    },
    /// What had failed has succeeded again. `from` says which streak of failures this ends.
    ServerRecovered {
        server: Option<ServerId>,
        from: ServerStreak,
        /// From the first failure to this success. It need not have been out of order for
        /// all of that: a listener has a success to show only once somebody connects.
        since_first_failure: std::time::Duration,
    },
    /// There was no room for a request, or a stream of HTTP/2, which was turned away for it.
    /// Told once for each. What the client got can be another answer.
    ServerRefused {
        stream: Option<crate::StreamId>,
        connection: ServerConnection,
        cause: ServerRefusal,
    },
    /// There was no place for this peer.
    ServerRejected {
        reason: AdmissionRejection,
        connection: ServerConnection,
        /// So many were turned away by this server, this one included.
        total: u64,
    },
    /// A request took longer than `App::request_timeout` gives it. The connection is that on
    /// which the server got the request, also if a layer has put another request in its place.
    /// One that was made in the process has neither a server nor, mostly, a connection number.
    ServerRequestTimeout {
        stream: Option<crate::StreamId>,
        connection: ServerConnection,
    },
    /// The file of a Unix socket is still there although its server has ended.
    ServerSocketCleanupFailed {
        binding: crate::BindingId,
        kind: std::io::ErrorKind,
    },
    ServerStopping {
        server: Option<ServerId>,
        forced: bool,
    },
    /// A waiting handler has no wake descriptor and looks for the end of its client at an interval.
    /// Once per streak, whose end is [`ServerRecovered`](Self::ServerRecovered). The total counts
    /// every such wait.
    ServerHandlerSampling {
        server: Option<ServerId>,
        reason: HandlerWaitFailure,
        total: u64,
    },
    ServerStubWaiting {
        server: Option<ServerId>,
        phase: StubPhase,
        active: u32,
    },
    ServerStubFailed {
        connection: ServerConnection,
        phase: ServerPhase,
        cause: ServerCause,
        kind: std::io::ErrorKind,
    },
    ServerStubUnmatched {
        connection: ServerConnection,
    },
    /// The task of a connection has panicked outside of anything that is told as
    /// [`ServerPanicked`](Self::ServerPanicked).
    ServerTaskPanicked {
        connection: ServerConnection,
    },
    /// A listener of a server has set up TLS with a client, within the time for the handshake and
    /// for the connection. Once for each such connection, before the server handles any request. It
    /// need not come to a request. A client certificate that was presented has passed the checks of
    /// the server by then.
    ///
    /// A handshake that failed or came too late has no such event. Neither has one that the
    /// application ran itself, in the hook of `tcp_with` for one. If it calls `Acceptor::accept`,
    /// `accept_async` or `accept_http2` for that, `HandshakeInfo::diagnostic()` of `Info::handshake`
    /// gives the same.
    ServerTlsEstablished {
        connection: ServerConnection,
        handshake: TlsHandshake,
    },
    /// The server refused to close a file.
    ///
    /// Every event of a session has its number, which is unique in the process and counts from
    /// one. The session says it too, and so does an error that ended one.
    SftpCloseRefused {
        session: SessionId,
        request: crate::RequestId,
        status: crate::SftpStatusCode,
        abandoned: bool,
    },
    /// Temporary upload name generation failed before any remote change.
    SftpUploadEntropyUnavailable { session: SessionId, },
    /// The caller collected a bounded change history with these omissions.
    SftpChangesForgotten {
        session: SessionId,
        count: u64,
    },
    /// `ssh` has taken a host key that it did not know.
    SftpHostKeyAccepted {
        session: SessionId,
    },
    /// `ssh` has warned that the connection has no post-quantum key exchange, so that whoever
    /// records it may be able to read it one day.
    ///
    /// Without this event nothing is known: an older `ssh` does not warn, and neither does one
    /// whose options or configuration choose the key exchange or turn the warning off.
    SftpKeyExchangeWarned {
        session: SessionId,
    },
    /// A driver finished opening a usable session.
    SftpStarted {
        session: SessionId,
    },
    /// The first end of a session, including an opening that failed or was given up.
    SftpEnded {
        session: SessionId,
        reason: SftpEnd,
    },
    /// The session asked the system to kill its process. A refusal is reported separately
    /// as [`ProcessStopFailed`](Self::ProcessStopFailed). The process may still be running.
    SftpProcessStopRequested {
        session: SessionId,
        /// The number that the system gave the process.
        pid: crate::ProcessId,
    },
    /// A child exited unsuccessfully after the server answered all requests.
    SftpUnsuccessfulExit {
        session: SessionId,
        code: Option<i32>,
        signal: Option<i32>,
    },
    /// A background worker went away while it still had work.
    SftpWorkerLost {
        session: SessionId,
        role: ThreadRole,
    },
    SftpPipeFailed {
        session: SessionId,
        op: SftpPipeOp,
        kind: std::io::ErrorKind,
    },
    /// Closing a session was not finished in the time that it may take, and the session has ended
    /// all the same. Every request had its answer by then. A process that still runs is told to
    /// end.
    SftpShutdownTimedOut {
        session: SessionId,
        timeout: std::time::Duration,
    },
    /// An interrupted upload may have left its temporary file on the server.
    SftpUploadTemporaryRetained {
        session: SessionId,
        upload: crate::ChangeId,
        /// The client knows the temporary file remains.
        confirmed: bool,
    },
    /// The system refused a thread. What needed it fails or goes on without, which its
    /// own error or event says.
    ThreadStartFailed {
        role: ThreadRole,
        kind: std::io::ErrorKind,
    },
    /// Best effort close after retirement. A farewell also sends final protocol output.
    HttpTransportClosed {
        connection: ClientConnection,
        farewell: bool,
        outcome: HttpShutdown,
    },
    /// A configured HTTP trust load. Queueing is reported after settlement so a
    /// synchronous observer can use the same policy. No source paths are exposed.
    HttpRootLoad {
        queued: bool,
        retry: bool,
        failure: Option<std::io::ErrorKind>,
    },
    /// A caller joined an unfinished trust load, possibly one abandoned by its leader.
    HttpRootJoined { abandoned: bool, },
    /// A caller found the waiting list of an unfinished trust load full, so its request failed.
    /// The load goes on for those who wait.
    HttpRootJoinRefused {
        kind: std::io::ErrorKind,
    },
    /// So many of the compiled-in roots cannot be used and are not trusted.
    TlsBundledRootsSkipped {
        count: usize,
    },
    /// A certificate that the peer sent beside its own cannot be an issuer. The peer may be
    /// accepted without it.
    ///
    /// This is a detail of a judgement, as [`TlsPathRejected`](Self::TlsPathRejected) and
    /// [`TlsCrlSkipped`](Self::TlsCrlSkipped) are. All events about one judgement of a peer
    /// have its number, and the details also that of the search for a path that they are from:
    /// a verifier of the application's can have the peer checked again, against other roots
    /// and lists. A handshake judges its peer once. The numbers say nothing else, and those of
    /// a judgement and of a search are never the same.
    TlsCertificateRejected {
        judgement: JudgementId,
        search: SearchId,
        /// In the chain as the peer sent it.
        index: ChainIndex,
        cause: CertificateRejection,
    },
    /// A try to use a revocation list came to nothing. The same list can count for another
    /// issuer of that name, and it may have shown before that a certificate is revoked.
    TlsCrlSkipped {
        judgement: JudgementId,
        search: SearchId,
        child_index: Option<ChainIndex>,
        /// Zero-based within the search, shared with path rejections.
        issuer: IssuerOrdinal,
        list: TlsCrl,
        cause: CrlRejection,
    },
    /// This search had more to tell than it may. Each different detail is told once, and no
    /// more than 32 of them. A [`TlsPeerRefused`](Self::TlsPeerRefused) is never left out for that.
    TlsDetailOmitted {
        judgement: JudgementId,
        search: SearchId,
    },
    /// So many files or entries of the system's trust store cannot be used. What
    /// only they vouch for is not trusted.
    TlsInstalledRootsSkipped {
        count: usize,
        load: TlsRootLoad,
    },
    /// A configuration was built that hands the secrets of its connections to a key
    /// log. Whoever has them can read the traffic.
    TlsKeyLogEnabled {
        role: TlsRole,
    },
    /// A line of a key log was lost, or the log takes no more of them. Told when the failure is
    /// not that of the line before.
    TlsKeyLogFailed {
        sink: KeyLogId,
        failure: KeyLogFailure,
    },
    /// A candidate path was given up at the certificate at `child_index` in the peer's
    /// chain, which would have come below a trust anchor (`anchor`) or below another
    /// certificate of that chain. The fault can lie with either of the two, or with
    /// another certificate below, and may have been found before the two were
    /// compared. A certificate that is trusted as itself is its own anchor, and there is
    /// nothing below. Other paths may still succeed.
    TlsPathRejected {
        judgement: JudgementId,
        search: SearchId,
        child_index: ChainIndex,
        anchor: bool,
        /// Zero-based within the search.
        issuer: IssuerOrdinal,
        cause: CertificateRejection,
    },
    /// A handshake judged the certificate of its peer and refused it, whoever did: the
    /// built-in verification, the system or a verifier of the application's. This is the end
    /// of the judgement and says the same as the error, whose `CertificateError::judgement`
    /// is this number. It can come after the handshake was given up, and then no error does.
    TlsPeerRefused {
        judgement: JudgementId,
        /// Of this side. A client refused a server.
        role: TlsRole,
        cause: CertificateRejection,
        /// The alert that tells the peer.
        alert: TlsAlertCode,
        /// The certificate that the failed check was about, in the chain as the peer sent it, if
        /// it was one of those. It need not be the one to replace: a signature can fail for the
        /// issuer that was tried.
        index: Option<ChainIndex>,
        /// The entry of that chain whose stapled OCSP response led to this.
        ocsp_index: Option<OcspIndex>,
    },
    /// Windows or macOS trusts a server by itself, and a try to learn from this stapled OCSP
    /// response whether a certificate of the path is revoked came to nothing. The system has it
    /// too, and what it makes of it decides. The built-in verification would refuse a server for
    /// it. This is a detail too, and `search` is the number of the checks after the verdict.
    TlsStapleSkipped {
        judgement: JudgementId,
        search: SearchId,
        /// The entry that the response came with, in the chain as the server sent it.
        index: OcspIndex,
        child_index: ChainIndex,
        /// Issuer key within the platform search, if available.
        issuer: Option<IssuerOrdinal>,
        cause: StapleRejection,
    },
    /// What the platform adapter could supply or recover.
    TlsSystemDetail {
        judgement: JudgementId,
        detail: TlsSystemDetail,
    },
    /// What Windows or macOS had decided about a peer that is refused. If it had accepted,
    /// a rule of this stack refuses.
    TlsSystemVerdict {
        judgement: JudgementId,
        verdict: TlsSystemVerdict,
    },
    /// A handshake found no thread for a verifier that blocks, since too many are at work
    /// already. Told for the first one, and after that for the first that comes a minute or more
    /// after this was told.
    TlsVerifierLimitReached {
        limit: TlsVerifierLimit,
        /// So many were refused for this limit since the event before, this one included.
        refused: u64,
        /// The time since that event, if there was one.
        since: Option<std::time::Duration>,
    },
    /// A handshake found no thread to wait for its signer. Told as often as
    /// [`TlsVerifierLimitReached`](Self::TlsVerifierLimitReached), and with the same numbers.
    TlsSignerWaitLimitReached {
        refused: u64,
        since: Option<std::time::Duration>,
    },
    /// An optional keepalive Ping could not be allocated. The connection stays open.
    WsPingAllocationFailed { connection: ConnectionId, },
    /// The original failure or refusal still determines the caller's result.
    WsCleanupIncomplete { connection: ConnectionId, outcome: WsCleanup, },
    /// A mask refill failed on a live connection.
    WsEntropyUnavailable { connection: ConnectionId, },
    /// Reports beyond the fixed per-turn storage of the Tokio driver.
    WsReportsOmitted { debug: usize, warnings: usize, },
    /// The closing handshake, or the output behind it, took longer than it may.
    ///
    /// Events of a WebSocket have the number of its connection: the one that the client dialled
    /// or the HTTP server accepted, or a new one if nobody gave it one. The connection says it
    /// too. Overflow is counted separately in WsReportsOmitted.
    WsCloseTimeout {
        connection: ConnectionId,
    },
    /// The engine failed the connection, once, even if a driver returns an
    /// earlier I/O error. Transport deadlines are reported separately.
    WsFailed {
        connection: ConnectionId,
        role: WsRole,
        cause: WsFailure,
    },
    /// One negative policy check, whether or not a response was sent.
    WsRefused {
        connection: ConnectionId,
        cause: WsRefusal,
    },
    WsPongSuppressed {
        connection: ConnectionId,
    },
    WsRefusalWriteFailed {
        connection: ConnectionId,
        kind: std::io::ErrorKind,
    },
    WsWriteTimeout {
        connection: ConnectionId,
    },
}
